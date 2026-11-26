//! Optional, bounded local event history.
use crate::AlertProcessFilter;
use darkaegis_events::Event;
use serde::{Deserialize, Serialize};

/// Cumulative recording omissions. Retention eviction is counted separately.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventHistoryLosses {
    /// Events refused because bounded queue/in-flight capacity was exhausted.
    pub queue_full: u64,
    /// Metadata still exceeded the record budget after private argv removal.
    pub record_too_large: u64,
    /// A supplied observation failed canonical validation or encoding.
    pub invalid_record: u64,
    /// Accepted pending events lost when the writer failed.
    pub writer_failure: u64,
    /// New events arriving while the configured writer was unavailable.
    pub writer_unavailable: u64,
    /// Earlier aggregate-only losses; their causes cannot be reconstructed.
    pub unclassified: u64,
    /// Total omission count last successfully committed to the local journal.
    /// Counts above this value may be lost if the process cannot persist them.
    pub persisted_total: u64,
}

/// Effective local persistence and retention; no sensitive event bodies.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventHistoryStatus {
    /// Operator opted into persistence. False means volatile process history.
    pub enabled: bool,
    /// Writer currently accepts observations; failure never disables detection.
    pub active: bool,
    /// Configured total database and sidecar byte ceiling.
    pub max_bytes: u64,
    /// Maximum age; the byte cap can shorten this window.
    pub retention_hours: u64,
    /// Current database/sidecar bytes at the latest transaction or read.
    pub disk_bytes: u64,
    /// Records currently retained, across agent runs and boots.
    pub retained_events: u64,
    /// Oldest commit-time observation still retained.
    pub oldest_unix_ms: Option<u64>,
    /// Newest commit-time observation still retained.
    pub newest_unix_ms: Option<u64>,
    /// Accepted observations waiting for the next bounded durable batch.
    pub pending_events: u64,
    /// Observations omitted by the history queue or per-record size limit.
    pub dropped_events: u64,
    /// Causes and persisted boundary. Absent in older stored health snapshots.
    #[serde(default)]
    pub losses: EventHistoryLosses,
    /// Latest durable-append call duration in this agent run, in milliseconds.
    #[serde(default)]
    pub last_write_ms: u64,
    /// Slowest durable-append call in this run; not a historical loss count.
    #[serde(default)]
    pub max_write_ms: u64,
    /// Records expired by the configured age or size policy.
    pub evicted_events: u64,
    /// Prior sessions missing a clean close; uncommitted loss is possible.
    pub unclean_shutdowns: u64,
    /// Stable writer failure, if any; no raw paths or event contents.
    pub last_error: Option<String>,
}

/// One bounded retained canonical observation.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HistoryEvent {
    /// Host-local persistent sequence, unchanged by an agent restart.
    pub sequence: u64,
    /// Validated canonical body, preserving original boot/domain/birth.
    pub event: Event,
}

/// Owner-only keyset page for one exact historical process scope.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventHistoryResponse {
    /// Matched local protocol.
    pub protocol_version: u32,
    /// Effective history mode and coverage bounds.
    pub status: EventHistoryStatus,
    /// Original selection, never replaced by a currently live PID.
    pub process: Option<AlertProcessFilter>,
    /// Records in newest-first local ingestion order.
    pub events: Vec<HistoryEvent>,
    /// Exclusive sequence cursor for the next older page.
    pub next_before: Option<u64>,
    /// Last bounded session boundaries; collection was unavailable between runs.
    pub sessions: Vec<HistorySession>,
}

/// Agent run boundaries distinguish restart gaps from empty query results.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HistorySession {
    /// Session start, in Unix milliseconds.
    pub started_unix_ms: u64,
    /// Clean end if observed; absent means current or interrupted session.
    pub ended_unix_ms: Option<u64>,
    /// Whether the writer drained accepted events and committed its close.
    pub clean: bool,
}
