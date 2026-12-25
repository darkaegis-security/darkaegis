//! Local, advisory-only watches over the agent's retained digest observations.
use crate::{
    client::query_digest,
    follow_up::{Store, display_date, printable},
};
use darkaegis_events::normalized_sha256;
use darkaegis_protocol::{DigestPage, DigestQuery};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

mod cli;
pub(crate) use cli::run;

const CAPACITY: usize = 32;
const HOUR: u64 = 3_600_000;
const INVALID: &str = "Invalid local watch file. No changes made.";
type Result<T> = std::result::Result<T, String>;

pub(crate) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .map_err(|_| "System time unavailable.".to_owned())
}

pub(crate) fn digest(value: &str) -> Result<String> {
    normalized_sha256(value)
        .ok_or_else(|| "Enter one complete SHA-256 (64 hexadecimal characters).".into())
}

pub(crate) fn search(sha256: String, through_ms: u64) -> DigestQuery {
    DigestQuery {
        sha256,
        from_ms: 0,
        through_ms,
        uid: None,
        kind: None,
        limit: 16,
        before: None,
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Watch {
    pub sha256: String,
    pub source: String,
    pub reason: String,
    pub created_ms: u64,
    pub expires_ms: u64,
}

impl Watch {
    pub fn new(hash: &str, source: &str, reason: &str, lifetime: u64, now: u64) -> Result<Self> {
        if !(1..=8760).contains(&lifetime) {
            return Err("Choose 1–8760 hours for a watch.".into());
        }
        let watch = Self {
            sha256: digest(hash)?,
            source: source.trim().into(),
            reason: reason.trim().into(),
            created_ms: now,
            expires_ms: now.checked_add(lifetime * HOUR).ok_or(INVALID)?,
        };
        if !watch.valid() {
            return Err(
                "Enter a source (1–120 bytes) and a reason (1–500 bytes) on one line.".into(),
            );
        }
        Ok(watch)
    }

    fn valid(&self) -> bool {
        let text = |t: &str, max| {
            !t.is_empty() && t.trim() == t && t.len() <= max && t.chars().all(printable)
        };
        normalized_sha256(&self.sha256).as_deref() == Some(&self.sha256)
            && text(&self.source, 120)
            && text(&self.reason, 500)
            && self.created_ms > 0
            && (1..=8760 * HOUR).contains(&self.expires_ms.saturating_sub(self.created_ms))
    }

    pub fn query(&self, at: u64) -> DigestQuery {
        search(
            self.sha256.clone(),
            at.min(self.expires_ms.saturating_sub(1)),
        )
    }

    pub fn state(&self, at: u64, last: Option<u64>) -> &'static str {
        if at >= self.expires_ms {
            "Expired"
        } else if last.is_some_and(|ms| (self.created_ms..self.expires_ms).contains(&ms)) {
            "Watch hit"
        } else if last.is_some() {
            "Prior match"
        } else {
            "Watching"
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WatchFile {
    version: u8,
    watches: Vec<Watch>,
}

fn decode(bytes: Option<Vec<u8>>) -> Result<Vec<Watch>> {
    let Some(bytes) = bytes else {
        return Ok(vec![]);
    };
    let file: WatchFile = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    let mut seen = std::collections::HashSet::new();
    if file.version != 1
        || file.watches.len() > CAPACITY
        || file
            .watches
            .iter()
            .any(|w| !w.valid() || !seen.insert(&w.sha256))
    {
        return Err(INVALID.into());
    }
    Ok(file.watches)
}

pub(crate) fn list(socket: &Path) -> Result<Vec<Watch>> {
    decode(Store::read_watches(socket)?)
}

pub(crate) fn update(socket: &Path, watch: &Watch, remove: bool) -> Result<()> {
    if !watch.valid() {
        return Err(INVALID.into());
    }
    Store::edit_watches(socket, |bytes| {
        let mut watches = decode(bytes)?;
        let found = watches.iter().find(|w| w.sha256 == watch.sha256);
        if remove {
            if found != Some(watch) {
                return Err("Watch changed. Refresh before removing it.".into());
            }
            watches.retain(|w| w != watch);
        } else {
            if found.is_some() {
                return Err("Already listed. Remove the previous watch first.".into());
            }
            if watches.len() >= CAPACITY {
                return Err("32 local watches saved. Remove one first.".into());
            }
            watches.insert(0, watch.clone());
        }
        serde_json::to_vec(&WatchFile {
            version: 1,
            watches,
        })
        .map_err(|_| INVALID.into())
    })
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Summary {
    pub watch: Watch,
    pub state: &'static str,
    pub last_match_ms: Option<u64>,
    pub comparable: bool,
    pub incomplete: bool,
    pub error: Option<String>,
}

pub(crate) fn summaries(socket: &Path) -> Result<Vec<Summary>> {
    let at = now()?;
    let mut failure = None;
    Ok(list(socket)?
        .into_iter()
        .map(|watch| {
            let mut query = watch.query(at);
            query.limit = 1;
            let mut comparable = false;
            let mut incomplete = true;
            let mut last = None;
            if failure.is_none() {
                match query_digest(socket, &query) {
                    Ok(p) => {
                        last = p.hits.first().map(|h| h.cursor.observed_ms);
                        comparable = p.comparable;
                        incomplete = p.history_read_failed
                            || p.history_indexing
                            || p.history_skipped != 0
                            || p.finding_read_failed
                            || !p.history.enabled
                            || !p.history.active
                            || p.history.dropped_events != 0
                            || p.image_candidates > p.measured_images;
                    }
                    Err(e) => failure = Some(e),
                }
            }
            Summary {
                state: watch.state(at, last),
                watch,
                last_match_ms: last,
                comparable,
                incomplete,
                error: failure.clone(),
            }
        })
        .collect())
}

pub(crate) fn lines(page: &DigestPage, watch: Option<&Watch>) -> Vec<String> {
    let mut result = Vec::new();
    let history = &page.history;
    if page.hits.is_empty() {
        result.push(
            if !page.comparable {
                "No comparable digests in this scope. Coverage unavailable."
            } else {
                "No match in the available digest evidence."
            }
            .into(),
        );
    }
    result.push(format!("Image measurement {} · {} of {} candidates since startup · {} retained decisions with hashes, {} without",
        if page.measurement_enabled {"on"} else {"off"},page.measured_images,page.image_candidates,page.decisions_with_hash,page.decisions_without_hash));
    if let Some(o) = page.omissions {
        let reasons = [
            (o.inspection, "image unavailable"),
            (o.queue_full, "queue full"),
            (o.unverified, "identity unverified"),
            (o.oversized, "over 16 MiB"),
            (o.read_budget, "at the 32 MiB/s read limit"),
            (o.incomplete, "read incomplete or changed"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect::<Vec<_>>();
        if !reasons.is_empty() {
            result.push(format!(
                "Unmeasured since startup · {}",
                reasons.join(" · ")
            ));
        }
    }
    result.push(if !history.enabled {
        format!("Event history off · recent 1,024 measurements in memory only · {} evicted · resets on restart",page.recent_evicted)
    } else {
        format!("Event history {} · up to {} h · {} pending · {} dropped · {} evicted · only indexed evidence is searchable",
            if history.active {"active"} else {"inactive"},history.retention_hours,history.pending_events,history.dropped_events,history.evicted_events)
    });
    if page.history_indexing {
        result
            .push("Earlier interpreter records still indexing. Refresh to check progress.".into());
    }
    if page.history_skipped != 0 {
        result.push(format!(
            "{} earlier interpreter records could not be indexed.",
            page.history_skipped
        ));
    }
    if page.history_read_failed {
        result.push("Event history unavailable. Only retained permissions were checked.".into());
    }
    if page.finding_read_failed {
        result.push("Some related findings could not be read.".into());
    }
    for hit in &page.hits {
        let number = |v: Option<u32>| v.map_or_else(|| "unknown".to_owned(), |id| id.to_string());
        let period = match watch {
            Some(w) if hit.cursor.observed_ms < w.created_ms => "Prior match · ",
            Some(_) => "During watch · ",
            None => "",
        };
        result.push(format!(
            "{period}{} · {} · PID {} · UID {} · GID {}",
            display_date(hit.cursor.observed_ms),
            hit.kind.label(),
            number(hit.pid),
            number(hit.uid),
            number(hit.gid)
        ));
        result.push(format!(
            "  {}",
            hit.path.as_deref().unwrap_or("Measured path unavailable")
        ));
        if let Some(reason) = &hit.reason {
            result.push(format!("  Reason  {reason}"));
        }
        result.push(format!("  Source  {}", hit.cursor.source));
        for finding in &hit.findings {
            result.push(format!(
                "  {} · dactl alerts show {}",
                finding.rule, finding.alert_id
            ));
        }
        if hit.more_findings {
            result.push("  More findings share this source.".into());
        }
    }
    result
        .into_iter()
        .map(|s| s.chars().filter(|c| printable(*c)).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watch_is_advisory_retrospective_and_expires_exclusively() {
        let w = Watch::new(&"A".repeat(64), "Operator", "Review image", 1, 1000).unwrap();
        assert_eq!(w.sha256, "a".repeat(64));
        assert_eq!(w.state(1001, Some(999)), "Prior match");
        assert_eq!(w.state(1001, Some(1001)), "Watch hit");
        assert_eq!(w.state(w.expires_ms, Some(w.expires_ms)), "Expired");
        assert_eq!(w.query(w.expires_ms + 1000).through_ms, w.expires_ms - 1);
        let duplicate = WatchFile {
            version: 1,
            watches: vec![w.clone(), w.clone()],
        };
        assert!(decode(Some(serde_json::to_vec(&duplicate).unwrap())).is_err());
        assert!(Watch::new(&w.sha256, "", "x", 1, 1000).is_err());
        assert!(Watch::new(&w.sha256, "feed", "x\ny", 1, 1000).is_err());
        assert!(Watch::new(&w.sha256, "feed", "x", 0, 1000).is_err());
    }
}
