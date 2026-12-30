//! Private, local pointers to retained alerts. No verdicts, raw events or
//! response actions are stored here. Only an operator can associate receipts.
use darkaegis_events::{SecurityAlert, source_event_boot_session_id};
use darkaegis_protocol::{ProcessResponseTarget, Request};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

mod cli;
mod store;
pub(crate) use cli::run;
pub(crate) use store::Store;

type Result<T> = std::result::Result<T, String>;
pub(crate) const NOTE_LIMIT: usize = 500;
const RECEIPT_LIMIT: usize = 16;
const DIFFERENT: &str =
    "The retained finding does not match this bookmark. Refusing to substitute another alert.";

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect()
}
fn fingerprint<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_vec(value)
        .map(|v| digest(&v))
        .map_err(|_| "Cannot identify the original record.".into())
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
pub(crate) fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}
pub(crate) fn printable(c: char) -> bool {
    !c.is_control()
        && !matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
}
pub(crate) fn display_date(ms: u64) -> String {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000) else {
        return "Time unavailable".into();
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Process,
    Network,
}
impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Network => "network",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reference {
    pub kind: Kind,
    pub request_id: String,
    request_fingerprint: String,
}
impl Reference {
    fn valid(&self) -> bool {
        id(&self.request_id) && valid_digest(&self.request_fingerprint)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bookmark {
    pub alert_id: String,
    pub rule_id: String,
    pub observed_ms: u64,
    pub updated_ms: u64,
    fingerprint: String,
    pub note: String,
    pub links: Vec<Reference>,
}

impl Bookmark {
    fn valid(&self) -> bool {
        id(&self.alert_id)
            && id(&self.rule_id)
            && valid_digest(&self.fingerprint)
            && self.note.len() <= NOTE_LIMIT
            && self.note.chars().all(printable)
            && self.links.len() <= RECEIPT_LIMIT
            && self.links.iter().enumerate().all(|(index, r)| {
                r.valid()
                    && !self.links[..index]
                        .iter()
                        .any(|p| p.kind == r.kind && p.request_id == r.request_id)
            })
    }
    pub fn verify(&self, alert: &SecurityAlert) -> Result<()> {
        if self.alert_id == alert.alert_id
            && self.rule_id == alert.rule_id
            && self.observed_ms == alert.timestamp_unix_ms
            && self.fingerprint == fingerprint(alert)?
        {
            Ok(())
        } else {
            Err(DIFFERENT.into())
        }
    }
    pub fn save(alert: &SecurityAlert, prior: Option<&Self>, note: Option<&str>) -> Result<Self> {
        alert
            .validate()
            .map_err(|_| "A validated full finding is required.")?;
        let mut row = if let Some(original) = prior {
            original.verify(alert)?;
            original.clone()
        } else {
            Self {
                alert_id: alert.alert_id.clone(),
                rule_id: alert.rule_id.clone(),
                observed_ms: alert.timestamp_unix_ms,
                updated_ms: 0,
                fingerprint: fingerprint(alert)?,
                note: String::new(),
                links: vec![],
            }
        };
        if let Some(note) = note {
            if note.len() > NOTE_LIMIT || !note.chars().all(printable) {
                return Err(
                    "Use a single line of at most 500 UTF-8 bytes for a handoff note.".into(),
                );
            }
            row.note = note.trim().into();
        }
        row.updated_ms = crate::process_response::now_ms();
        Ok(row)
    }
    pub fn link(&mut self, reference: &Reference) -> Result<()> {
        if self
            .links
            .iter()
            .any(|r| r.kind == reference.kind && r.request_id == reference.request_id)
        {
            return Err("Receipt ID already linked. Review the existing reference.".into());
        }
        if self.links.len() >= RECEIPT_LIMIT || !reference.valid() {
            return Err("Invalid receipt or 16 links already saved.".into());
        }
        self.links.push(reference.clone());
        self.updated_ms = crate::process_response::now_ms();
        Ok(())
    }
    pub fn unlink(&mut self, kind: &Kind, key: &str) -> Result<()> {
        let i = self
            .links
            .iter()
            .position(|r| r.kind == *kind && r.request_id == key)
            .ok_or("Receipt is not linked.")?;
        self.links.remove(i);
        self.updated_ms = crate::process_response::now_ms();
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Candidate {
    pub reference: Reference,
    #[serde(skip)]
    pub projected: Option<darkaegis_evidence::Record>,
    pub action: String,
    pub actor_uid: u32,
    pub outcome: String,
    pub requested_ms: u64,
    pub updated_ms: u64,
}
impl Candidate {
    pub fn summary(&self) -> String {
        format!(
            "{} · {} · {} · UID {} · {}",
            self.reference.kind.label(),
            self.action,
            self.outcome,
            self.actor_uid,
            display_date(self.updated_ms)
        )
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Receipts {
    pub items: Vec<Candidate>,
    pub gaps: Vec<String>,
}

fn exact_process(alert: &SecurityAlert, boot: &str) -> Option<ProcessResponseTarget> {
    let pid = alert.process.pid;
    let start = alert.process.start_time_monotonic_ns?;
    if pid <= 1 || start == 0 {
        return None;
    }
    Some(ProcessResponseTarget {
        boot_session_id: boot.into(),
        generation_domain: alert.process.generation_domain,
        pid,
        start_time_monotonic_ns: start,
    })
}
impl Receipts {
    fn accept(&mut self, c: Candidate) {
        if c.reference.valid() && id(&c.outcome) {
            self.items.push(c);
        } else {
            self.gaps.push("Invalid receipt omitted.".into());
        }
    }
    pub fn resolve(&self, reference: &Reference) -> Option<&Candidate> {
        self.find(&reference.kind, &reference.request_id)
            .ok()
            .filter(|c| c.reference == *reference)
    }
    pub fn find(&self, kind: &Kind, key: &str) -> Result<&Candidate> {
        let mut choices = self
            .items
            .iter()
            .filter(|c| c.reference.kind == *kind && c.reference.request_id == key);
        let c = choices
            .next()
            .ok_or("No matching retained response for this finding.")?;
        if choices.next().is_some() {
            return Err("Ambiguous response ID.".into());
        }
        Ok(c)
    }
    pub fn read(socket: &Path, alert: &SecurityAlert, only: Option<&Kind>) -> Result<Self> {
        Self::read_for_export(socket, alert, only, None)
    }

    pub(crate) fn read_for_export(
        socket: &Path,
        alert: &SecurityAlert,
        only: Option<&Kind>,
        options: Option<darkaegis_evidence::Disclosure>,
    ) -> Result<Self> {
        fn project(
            value: &impl Serialize,
            id: &str,
            kind: &str,
            at: u64,
            options: Option<darkaegis_evidence::Disclosure>,
        ) -> Result<Option<darkaegis_evidence::Record>> {
            let Some(d) = options else { return Ok(None) };
            let source =
                serde_json::to_value(value).map_err(|_| "Cannot project local receipt.")?;
            let mut record =
                darkaegis_evidence::Record::new("response_history", kind, id, "local", Some(at));
            darkaegis_evidence::response(&mut record, &source, d);
            Ok(Some(record))
        }
        let mut receipts = Self::default();
        let Some(boot) = source_event_boot_session_id(&alert.event_id) else {
            receipts.gaps.push(
                "No confirmed source boot for this finding. Receipt matching unavailable.".into(),
            );
            return Ok(receipts);
        };
        if only != Some(&Kind::Network) {
            if let Some(target) = exact_process(alert, boot) {
                match crate::client::process_response(
                    socket,
                    Request::ProcessResponseHistory {
                        target: Some(target.clone()),
                    },
                ) {
                    Ok(history) => {
                        for row in history.history {
                            if row.request.preview.target != target {
                                continue;
                            }
                            let reference = Reference {
                                kind: Kind::Process,
                                request_id: row.request.id.clone(),
                                request_fingerprint: fingerprint(&(
                                    &row.request,
                                    row.actor_uid,
                                    row.requested_unix_ms,
                                ))?,
                            };
                            receipts.accept(Candidate {
                                projected: project(
                                    &row,
                                    &reference.request_id,
                                    "process_response",
                                    row.updated_unix_ms,
                                    options,
                                )?,
                                reference,
                                actor_uid: row.actor_uid,
                                action: format!("{:?}", row.request.action),
                                outcome: row.outcome,
                                requested_ms: row.requested_unix_ms,
                                updated_ms: row.updated_unix_ms,
                            });
                        }
                    }
                    Err(_) => receipts
                        .gaps
                        .push("Local process-response history unavailable.".into()),
                }
            } else {
                receipts
                    .gaps
                    .push("Exact process generation unavailable.".into());
            }
        }
        if only != Some(&Kind::Process) {
            match crate::client::network_isolation(socket, Request::NetworkIsolationHistory) {
                Ok(history) => {
                    for row in history.history {
                        if row.request.preview.target.boot_session_id != boot {
                            continue;
                        }
                        let reference = Reference {
                            kind: Kind::Network,
                            request_id: row.request.id.clone(),
                            request_fingerprint: fingerprint(&(
                                &row.request,
                                row.actor_uid,
                                row.requested_unix_ms,
                            ))?,
                        };
                        receipts.accept(Candidate {
                            projected: project(
                                &row,
                                &reference.request_id,
                                "network_response",
                                row.updated_unix_ms,
                                options,
                            )?,
                            reference,
                            actor_uid: row.actor_uid,
                            action: format!("{:?}", row.request.action),
                            outcome: row.outcome,
                            requested_ms: row.requested_unix_ms,
                            updated_ms: row.updated_unix_ms,
                        });
                    }
                }
                Err(_) => receipts
                    .gaps
                    .push("Local network-response history unavailable.".into()),
            }
        }
        receipts
            .items
            .sort_by_key(|c| std::cmp::Reverse(c.updated_ms));
        Ok(receipts)
    }
}
