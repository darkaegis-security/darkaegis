//! Owner-only search. The optional journal remains the only durable event store.
use super::RuntimeStatus;
use darkaegis_common::config::EventHistoryConfig;
use darkaegis_events::Event;
use darkaegis_protocol::{
    DigestHit, DigestKind, DigestOmissions, DigestPage, DigestQuery, PROTOCOL_VERSION, Response,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, atomic::Ordering};

const RECENT: usize = 1024;

#[derive(Default)]
struct Recent {
    entries: VecDeque<(String, Arc<DigestHit>)>,
    evicted: u64,
}

#[derive(Default)]
pub(super) struct Omissions(Mutex<DigestOmissions>);

impl Omissions {
    pub(super) fn record(&self, reason: darkaegis_telemetry::linux::ImageMeasurementSkip) {
        use darkaegis_telemetry::linux::ImageMeasurementSkip::*;
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let counter = match reason {
            ReadBudget => &mut counts.read_budget,
            Oversized => &mut counts.oversized,
            Unverified => &mut counts.unverified,
            Incomplete => &mut counts.incomplete,
        };
        *counter = counter.saturating_add(1);
    }
}

#[derive(Default)]
struct Retained {
    hits: Vec<DigestHit>,
    comparable: bool,
    evicted: u64,
    indexing: bool,
    skipped: u64,
}

pub(super) struct Index {
    pub(super) omissions: Arc<Omissions>,
    config: EventHistoryConfig,
    owner: u32,
    recent: Mutex<Recent>,
    search: Mutex<()>,
}

impl Index {
    pub(super) fn new(config: &EventHistoryConfig, owner: u32) -> Self {
        Self {
            config: config.clone(),
            owner,
            recent: Mutex::default(),
            omissions: Arc::default(),
            search: Mutex::default(),
        }
    }

    pub(super) fn observe(&self, event: &Event) {
        if self.config.enabled {
            return;
        }
        let (Some(d), Some(hit)) = (event.digest_evidence(), DigestHit::from_event(event)) else {
            return;
        };
        let entry = (d.sha256.to_owned(), Arc::new(hit));
        let mut state = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if state.entries.len() == RECENT {
            state.entries.pop_front();
            state.evicted = state.evicted.saturating_add(1);
        }
        state.entries.push_back(entry);
    }

    fn retained(&self, q: &DigestQuery) -> Result<Retained, String> {
        if !self.config.enabled {
            let mut found = Vec::new();
            let mut comparable = false;
            let state = self
                .recent
                .lock()
                .map_err(|_| "recent measurements unavailable")?;
            for (hash, hit) in &state.entries {
                if q.comparable(hit) {
                    comparable = true;
                    if hash == &q.sha256 && q.selects(hit) {
                        found.push(Arc::clone(hit));
                    }
                }
            }
            let evicted = state.evicted;
            drop(state);
            return Ok(Retained {
                hits: found.iter().map(|h| (**h).clone()).collect(),
                comparable,
                evicted,
                ..Default::default()
            });
        }
        let image = match q.kind {
            None => None,
            Some(DigestKind::Executed) => Some(true),
            Some(DigestKind::InterpreterRead) => Some(false),
            Some(_) => return Ok(Retained::default()),
        };
        #[cfg(not(feature = "local-alert-sqlite"))]
        {
            let _ = (self.owner, image);
            Err("retention unavailable in build".into())
        }
        #[cfg(feature = "local-alert-sqlite")]
        {
            use darkaegis_storage::event_history::{DigestSearch, Journal};
            let journal = Journal::read_only(
                &self.config.path,
                self.owner,
                self.config.max_bytes,
                self.config.retention_hours,
            )?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let (comparable, events) = journal.digest_search(
                DigestSearch {
                    sha256: &q.sha256,
                    range: (q.from_ms, q.through_ms),
                    uid: q.uid,
                    image,
                    before: q
                        .before
                        .as_ref()
                        .map(|c| (c.observed_ms, c.source.as_str())),
                    limit: q.limit + 1,
                },
                now,
            )?;
            let (indexing, skipped) = if image.is_some() {
                (false, 0)
            } else {
                journal.digest_progress()?
            };
            Ok(Retained {
                hits: events.iter().filter_map(DigestHit::from_event).collect(),
                comparable,
                indexing,
                skipped,
                ..Default::default()
            })
        }
    }
}

impl RuntimeStatus {
    pub(super) fn digest_omissions(&self) -> Option<DigestOmissions> {
        self.signal_context.executable_sha256.then(|| {
            let mut counts = *self
                .indicators
                .omissions
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            counts.inspection = self
                .signal_context_executable_image_enrichment_failures
                .load(Ordering::Relaxed);
            counts.queue_full = self
                .signal_context_executable_image_queue_events_dropped
                .load(Ordering::Relaxed);
            counts
        })
    }

    pub(super) fn hunt_digest(&self, q: &DigestQuery) -> Result<Response, String> {
        if !q.valid() {
            return Err("Provide a full SHA-256, valid time range and 1–32 results.".into());
        }
        let _guard = self
            .indicators
            .search
            .try_lock()
            .map_err(|_| "Local digest search busy. Retry shortly.")?;
        let retained = self.indicators.retained(q);
        let history_read_failed = retained.is_err();
        let Retained {
            mut hits,
            comparable,
            evicted: recent_evicted,
            indexing: history_indexing,
            skipped: history_skipped,
        } = retained.unwrap_or_default();
        let (decisions, decisions_with_hash, decisions_without_hash, permissions) =
            self.protection.digests(q);
        hits.extend(
            decisions
                .iter()
                .map(DigestHit::from_permission)
                .filter(|hit| q.selects(hit)),
        );
        hits.sort_unstable_by(|a, b| b.cursor.cmp(&a.cursor));
        hits.dedup_by(|a, b| a.cursor == b.cursor);
        let mut more = hits.len() > usize::from(q.limit);
        hits.truncate(usize::from(q.limit));
        let mut finding_read_failed = false;
        let mut bytes = 0;
        let mut rows = Vec::new();
        for mut hit in hits {
            finding_read_failed |= self.alerts.digest_findings(&mut hit).is_err();
            bytes += serde_json::to_vec(&hit)
                .map_err(|_| "Could not encode digest evidence.")?
                .len()
                + 1;
            if bytes > 52 * 1024 {
                if rows.is_empty() {
                    return Err("One digest record exceeds the local response limit.".into());
                }
                more = true;
                break;
            }
            rows.push(hit);
        }
        let next = if more {
            rows.last().map(|h| h.cursor.clone())
        } else {
            None
        };
        Ok(Response::DigestHunt(Box::new(DigestPage {
            protocol_version: PROTOCOL_VERSION,
            sha256: q.sha256.clone(),
            hits: rows,
            next,
            comparable: comparable || permissions,
            measurement_enabled: self.signal_context.executable_sha256,
            image_candidates: self
                .signal_context_executable_image_candidates_observed
                .load(Ordering::Relaxed),
            measured_images: self.executable_digests.load(Ordering::Relaxed),
            omissions: self.digest_omissions(),
            history_indexing,
            history_skipped,
            history: self.event_history.status(),
            history_read_failed,
            recent_evicted,
            decisions_with_hash,
            decisions_without_hash,
            finding_read_failed,
        })))
    }
}
