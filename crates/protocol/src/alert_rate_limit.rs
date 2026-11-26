//! Bounded alert-recording coverage diagnostics, never response authority.
use darkaegis_events::AlertSeverity;
use serde::{Deserialize, Serialize};

/// Why a validated finding was withheld from alert sinks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertLimitCause {
    /// Repeated same-scope observations exceeded their allowance.
    RepeatScope,
    /// One exact actor consumed its allowance.
    ActorQuota,
    /// The bounded real-finding host allowance is exhausted.
    HostBudget,
    /// Unattributed/legacy findings consumed their shared allowance.
    UnattributedBudget,
    /// Fixed tracking capacity is exhausted; active entries are never evicted.
    TrackingCapacity,
    /// Administrative diagnostics consumed their independent allowance.
    DiagnosticQuota,
}

/// Cumulative omissions since this agent process started.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertLimitCounts {
    /// Same-repeat-scope omissions.
    pub repeat_scope: u64,
    /// Exact actor quota omissions.
    pub actor_quota: u64,
    /// Total host budget omissions.
    pub host_budget: u64,
    /// Unknown actor lane omissions.
    pub unattributed_budget: u64,
    /// Bounded tracking capacity omissions.
    pub tracking_capacity: u64,
    /// Administrative diagnostic omissions.
    pub diagnostic_quota: u64,
}

/// Exact sampled actor. Birth is decimal text to avoid browser integer rounding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertLimitActor {
    /// Original canonical boot scope.
    pub boot_session_id: String,
    /// Explicit exact-generation source contract.
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Operating-system process ID.
    pub pid: u32,
    /// Nonzero canonical unsigned decimal source birth time.
    pub start_time_monotonic_ns: String,
}
impl AlertLimitCounts {
    /// Saturating total; restart is the only lifetime reset.
    pub fn total(&self) -> u64 {
        [
            self.repeat_scope,
            self.actor_quota,
            self.host_budget,
            self.unattributed_budget,
            self.tracking_capacity,
            self.diagnostic_quota,
        ]
        .into_iter()
        .fold(0_u64, u64::saturating_add)
    }
}

/// One of at most four recent withheld-scope samples; not complete evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertLimitSample {
    /// Binding quota for these sampled omissions.
    pub cause: AlertLimitCause,
    /// Product rule identifier, without arbitrary journal text.
    pub rule_id: String,
    /// Original severity, unchanged by recording admission.
    pub severity: AlertSeverity,
    /// Exact observed actor, absent for legacy or unknown observations.
    pub process: Option<AlertLimitActor>,
    /// Primary source citation; never an action capability.
    pub source_event_id: Option<String>,
    /// Escaped, bounded target preview. Identity uses the full original bytes.
    pub target: Option<String>,
    /// Whether the target preview was shortened.
    pub target_truncated: bool,

    /// Observer wall clock for the first omission retained in this sample.
    pub first_observed_unix_ms: u64,
    /// Observer wall clock for the most recent sampled omission; may step back.
    pub last_observed_unix_ms: u64,
    /// Omissions represented while this scope stayed in the bounded sample cache.
    pub sampled_omissions: u64,
}

/// Current admission window and lifetime coverage omissions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRateLimitStatus {
    /// Monotonic budget window length.
    pub window_seconds: u32,
    /// Time until allowance renewal, independent of source/wall timestamps.
    pub remaining_ms: u64,
    /// Maximum emissions for one repeat scope.
    pub repeat_limit: u32,
    /// Ordinary emissions per exact actor.
    pub actor_limit: u32,
    /// Absolute actor emissions including severity escalation headroom.
    pub actor_absolute_limit: u32,
    /// Ordinary host emissions before reserved headroom.
    pub host_regular_limit: u32,
    /// Absolute real-finding host limit.
    pub host_absolute_limit: u32,
    /// Shared allowance for unattributed findings.
    pub unattributed_limit: u32,
    /// Separate administrative diagnostic allowance.
    pub diagnostic_limit: u32,
    /// Real findings admitted in this window; sink failure is reported separately.
    pub admitted: u32,
    /// Administrative diagnostics admitted in this window.
    pub diagnostics_admitted: u32,
    /// Validated findings withheld in this window.
    pub withheld: u64,
    /// Authoritative cause totals since agent process start.
    pub omissions: AlertLimitCounts,
    /// Incomplete bounded examples, possibly from an earlier window.
    pub recent_samples: Vec<AlertLimitSample>,
}
impl AlertRateLimitStatus {
    /// Refuse oversized or internally inconsistent health diagnostics.
    pub fn valid(&self) -> bool {
        self.window_seconds == 60 && self.remaining_ms <= 60_000
            && self.repeat_limit == 5 && self.actor_limit == 64
            && self.actor_absolute_limit == 68 && self.host_regular_limit == 192
            && self.host_absolute_limit == 256 && self.unattributed_limit == 32
            && self.diagnostic_limit == 5 && self.admitted <= self.host_absolute_limit
            && self.diagnostics_admitted <= self.diagnostic_limit
            && self.withheld <= self.omissions.total() && self.recent_samples.len() <= 4
            && self.recent_samples.iter().all(|s| {
                !s.rule_id.is_empty() && s.rule_id.len() <= 128
                    && s.rule_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    && s.sampled_omissions > 0
                    && s.source_event_id.as_ref().is_none_or(|v| !v.is_empty()
                        && v.len() <= 768 && !v.chars().any(char::is_control))
                    && s.target.as_ref().is_none_or(|v| v.chars().count() <= 160
                        && !v.chars().any(char::is_control))
                    && (!s.target_truncated || s.target.is_some())


                    && s.process.as_ref().is_none_or(|p| p.pid != 0
                        && p.start_time_monotonic_ns.parse::<u64>().ok().filter(|v| *v != 0)
                            .map(|v| v.to_string()).as_ref() == Some(&p.start_time_monotonic_ns)
                        && p.generation_domain == darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
                        && darkaegis_events::valid_boot_session_id(&p.boot_session_id)
                        && s.source_event_id.as_ref().is_some_and(|id|
                            darkaegis_events::source_event_boot_session_id(id) == Some(p.boot_session_id.as_str())))
            })
    }
}
