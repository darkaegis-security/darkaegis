//! Minimized optional original-notification actor coverage.
use serde::{Deserialize, Serialize};
/// Scalar source health; no native proof, paths, arguments or kernel pointers.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileActorSourceStatus {
    /// Existing filesystem and exact-generation consent requests this source.
    pub configured: bool,
    /// Optional delivery witness is attached and its counters readable.
    pub active: bool,
    /// Bounded notification-read attempts since agent start.
    pub read_requests: u64,
    /// Whole reads whose witness count/order/identity matched actual bytes.
    pub verified_reads: u64,
    /// Unavailable/mismatched witness reads; original pidfd proof remains usable.
    pub refused_reads: u64,
    /// Exact original actor recovered when its notification omitted a pidfd.
    pub recovered_events: u64,
    /// Read starts, notifications, bound births, unavailable birth, source errors,
    /// tracking refusals, completed reads and invalid read shapes.
    pub kernel_counters: Option<[u64; 8]>,
    /// Stable capability failure code; never an arbitrary local diagnostic.
    pub last_error: Option<String>,
}
impl FileActorSourceStatus {
    /// Accept only minimized known capability errors and coherent activity.
    pub fn valid(&self) -> bool {
        (!self.active
            || (self.configured && self.kernel_counters.is_some() && self.last_error.is_none()))
            && (self.configured
                || (!self.active && self.kernel_counters.is_none() && self.last_error.is_none()))
            && self.last_error.as_deref().is_none_or(|v| {
                matches!(
                    v,
                    "file_actor_object_missing"
                        | "file_actor_attach_unavailable"
                        | "file_actor_health_unavailable"
                )
            })
    }
}
