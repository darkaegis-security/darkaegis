//! Bounded local identity evidence queries; never signal or policy authority.
use super::*;
/// Minimized identity observer health, without names, credentials or account inventories.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IdentityContextStatus {
    /// Independently opted-in log and session observation.
    #[serde(default)]
    pub authentication: crate::authentication::Status,
    /// Operator opted in to identity observations.
    pub configured: bool,
    /// The optional bounded worker is available.
    pub active: bool,
    /// Source-host local user/group mapping is enabled.
    pub account_names: bool,
    /// Separately timed exact live process reads are enabled.
    pub process_snapshots: bool,
    /// Requests admitted to the bounded worker queue.
    pub jobs_admitted: u64,
    /// Complete canonical context observations published.
    pub events_normalized: u64,
    /// Requests omitted because the worker queue was full.
    pub queue_drops: u64,
    /// Live snapshots not established; event-proven identifiers can still be retained.
    pub snapshots_unavailable: u64,
    /// Optional live reads omitted by the configured rate limit.
    pub snapshots_rate_limited: u64,
    /// Invalid/unavailable observer completions.
    pub source_failures: u64,
    /// Current number of bounded in-memory observations.
    pub retained_observations: usize,
    /// Memory observations evicted by count or byte limits.
    pub cache_evictions: u64,
    /// Stable source failure code, with no account/path contents.
    pub last_error: Option<String>,
}
/// Read-only query for original retained context of exactly one process identity.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IdentityContextResponse {
    /// Paired local protocol version.
    pub protocol_version: u32,
    /// Exact original boot/domain/PID/birth requested by the caller.
    pub process: AlertProcessFilter,
    /// Optional source state and loss counters.
    pub status: IdentityContextStatus,
    /// Newest first, at most four observations and 48 KiB of context bodies.
    pub contexts: Vec<darkaegis_events::IdentityContextEvent>,
    /// Further matching in-memory observations were omitted by the response bound.
    pub truncated: bool,
}
