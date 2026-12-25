//! Owner-only exact file digest lookup. No policy mutation or file reads.
use crate::{EventHistoryStatus, ProtectionAction, ProtectionDecision, ProtectionKernelResponse};
use darkaegis_events::{Event, ProcessIdentity};
use serde::{Deserialize, Serialize};

/// Confirmed actions remain distinct from permission requests and audit verdicts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestKind {
    /// Successful exec with a verified main-image measurement.
    Executed,
    /// Verified runtime read an input. The digest describes the runtime.
    InterpreterRead,
    /// Confirmed enforce-mode kernel denial.
    Blocked,
    /// Confirmed permission grant without an execution claim.
    Allowed,
    /// Audit-mode decision allowing the pending operation.
    WouldBlock,
    /// No confirmed grant or denial was recorded.
    Unconfirmed,
}

impl DigestKind {
    /// Short display text preserving the strength of evidence.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Executed => "Executed",
            Self::InterpreterRead => "Interpreter read (runtime hash)",
            Self::Blocked => "Execution blocked",
            Self::Allowed => "Permission granted",
            Self::WouldBlock => "Would block (audit)",
            Self::Unconfirmed => "Response unconfirmed",
        }
    }
}

/// Stable tie-breaker when different observations have the same wall clock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct DigestCursor {
    /// Source wall clock in Unix milliseconds.
    pub observed_ms: u64,
    /// Exact event or local decision ID.
    pub source: String,
}

/// Exact digest and optional time, identity and action filters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestQuery {
    /// Canonical lowercase file content SHA-256.
    pub sha256: String,
    /// Inclusive lower time bound in Unix milliseconds.
    pub from_ms: u64,
    /// Inclusive upper time bound in Unix milliseconds.
    pub through_ms: u64,
    /// Real UID when available, independent of file ownership.
    pub uid: Option<u32>,
    /// Type of measured observation or permission response.
    pub kind: Option<DigestKind>,
    /// Requested number of observations, from one to 32.
    pub limit: u16,
    /// Exclusive continuation for older evidence.
    pub before: Option<DigestCursor>,
}

impl DigestQuery {
    /// Validate identity, limits and cursor before querying local history.
    pub fn valid(&self) -> bool {
        darkaegis_events::normalized_sha256(&self.sha256).as_deref() == Some(&self.sha256)
            && self.from_ms <= self.through_ms
            && self.through_ms <= i64::MAX as u64
            && (1..=32).contains(&self.limit)
            && self.before.as_ref().is_none_or(|c| {
                c.observed_ms <= i64::MAX as u64
                    && (1..=512).contains(&c.source.len())
                    && !c.source.chars().any(char::is_control)
            })
    }

    /// Does the record have comparable evidence in the requested scope?
    pub fn comparable(&self, hit: &DigestHit) -> bool {
        (self.from_ms..=self.through_ms).contains(&hit.cursor.observed_ms)
            && self.kind.is_none_or(|kind| hit.kind == kind)
            && self.uid.is_none_or(|uid| Some(uid) == hit.uid)
    }

    /// Apply both scope and cursor to a candidate.
    pub fn selects(&self, hit: &DigestHit) -> bool {
        self.comparable(hit) && self.before.as_ref().is_none_or(|c| hit.cursor < *c)
    }
}

/// Source-linked local finding reference.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestFinding {
    /// Retained alert ID, suitable for local detail lookup.
    pub alert_id: String,
    /// Human-readable rule name.
    pub rule: String,
}

/// One measured source. A finding is a link, never another execution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestHit {
    /// Time and source ID of this observation.
    pub cursor: DigestCursor,
    /// Type of measured observation or permission response.
    pub kind: DigestKind,
    /// Recorded boot identity, if available.
    pub boot: Option<String>,
    /// Successful runtime identity, absent on permission attempts.
    pub process: Option<ProcessIdentity>,
    /// Observed or reported PID without generation inference.
    pub pid: Option<u32>,
    /// Real UID when available, independent of file ownership.
    pub uid: Option<u32>,
    /// Primary GID if observed.
    pub gid: Option<u32>,
    /// Escaped measured name, absent when unavailable.
    pub path: Option<String>,
    /// Original successful runtime source ID, if applicable.
    pub exec_event_id: Option<String>,
    /// Decision reason when applicable.
    pub reason: Option<String>,
    /// Exact source-linked retained findings.
    pub findings: Vec<DigestFinding>,
    /// Additional findings may exist beyond the embedded list.
    pub more_findings: bool,
}

impl DigestHit {
    /// Project only digest-bearing canonical observations.
    pub fn from_event(event: &Event) -> Option<Self> {
        let d = event.digest_evidence()?;
        Some(Self {
            cursor: DigestCursor {
                observed_ms: d.observed_unix_ns / 1_000_000,
                source: d.event_id.into(),
            },
            kind: if matches!(event, Event::ExecutableImage(_)) {
                DigestKind::Executed
            } else {
                DigestKind::InterpreterRead
            },
            boot: Some(event.host().boot_session_id.clone()),
            process: Some(event.process_identity()),
            pid: Some(event.process_identity().pid),
            uid: d.actor.map(|a| a.0),
            gid: d.actor.and_then(|a| a.1),
            path: d.path.map(|p| p.escaped_display()),
            exec_event_id: Some(d.exec_event_id.into()),
            reason: None,
            findings: vec![],
            more_findings: false,
        })
    }

    /// Classify the decision using the acknowledged kernel response.
    pub fn permission_kind(d: &ProtectionDecision) -> DigestKind {
        match (
            d.kernel_response,
            d.requested_action,
            d.disposition.as_str(),
        ) {
            (ProtectionKernelResponse::Confirmed, ProtectionAction::Deny, "blocked")
                if d.mode == "enforce" =>
            {
                DigestKind::Blocked
            }
            (ProtectionKernelResponse::Confirmed, ProtectionAction::Allow, "would_block") => {
                DigestKind::WouldBlock
            }
            (ProtectionKernelResponse::Confirmed, ProtectionAction::Allow, "allowed") => {
                DigestKind::Allowed
            }
            _ => DigestKind::Unconfirmed,
        }
    }

    /// Read a local permission decision without inventing a process generation.
    pub fn from_permission(d: &ProtectionDecision) -> Self {
        let kind = Self::permission_kind(d);
        let context = d.context.as_ref();
        let actor = context.and_then(|c| c.actor.as_ref());
        Self {
            cursor: DigestCursor {
                observed_ms: d.observed_unix_ms,
                source: d.decision_id.clone(),
            },
            kind,
            boot: d.boot_session_id.clone(),
            process: None,
            pid: d.reported_pid,
            uid: actor.map(|a| a.user.id),
            gid: actor.map(|a| a.group.id),
            path: context
                .and_then(|c| c.executable_path.as_ref())
                .map(|p| p.escaped_display()),
            exec_event_id: None,
            reason: Some(d.reason.clone()),
            findings: vec![],
            more_findings: false,
        }
    }
}

/// Cumulative reasons a main image had no digest since this agent started.
/// In-flight workers can make their sum temporarily differ from the number
/// of candidates minus measurements. These are not counts for a hunt window.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestOmissions {
    /// The existing inspection queue was full.
    pub queue_full: u64,
    /// The live image could not be inspected, including a process that exited.
    pub inspection: u64,
    /// Missing or inconsistent proof that the pinned file was executed.
    pub unverified: u64,
    /// The file exceeds the per-image limit.
    pub oversized: u64,
    /// The collector's read allowance is exhausted for this interval.
    pub read_budget: u64,
    /// The read failed, timed out or produced an unstable measurement.
    pub incomplete: u64,
}

/// Evidence page with explicit local coverage and omission information.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestPage {
    /// Server protocol revision.
    pub protocol_version: u32,
    /// Canonical lowercase file content SHA-256.
    pub sha256: String,
    /// Matching evidence, newest first.
    pub hits: Vec<DigestHit>,
    /// Cursor for the next page, absent on the last page.
    pub next: Option<DigestCursor>,
    /// At least one comparable digest in this time, kind and user scope.
    pub comparable: bool,
    /// Current opt-in to main image measurement.
    pub measurement_enabled: bool,
    /// Execs eligible for image inspection since startup.
    pub image_candidates: u64,
    /// Verified measurements emitted since startup.
    pub measured_images: u64,
    /// Coverage breakdown when main image measurement is selected.
    pub omissions: Option<DigestOmissions>,
    /// Previously retained runtime observations are still being indexed.
    pub history_indexing: bool,
    /// Historical records the optional upgrade index could not validate.
    pub history_skipped: u64,
    /// Current journal health, loss counters and retention settings.
    pub history: EventHistoryStatus,
    /// Committed historical observations could not be checked.
    pub history_read_failed: bool,
    /// Recent memory-only observations evicted since startup.
    pub recent_evicted: u64,
    /// Retained permission decisions carrying a file digest.
    pub decisions_with_hash: u32,
    /// Retained permission decisions without a usable file digest.
    pub decisions_without_hash: u32,
    /// Some associated alert records could not be read.
    pub finding_read_failed: bool,
}
