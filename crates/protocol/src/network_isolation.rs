//! Explicit, finite network containment in the agent's network namespace.
use serde::{Deserialize, Serialize};

/// One boot and pinned network namespace, never a caller-selected namespace.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkIsolationTarget {
    /// Actual kernel boot UUID.
    pub boot_session_id: String,
    /// Exact device/inode pair encoded without browser rounding.
    pub namespace_id: String,
}
/// Minimized status. Unknown kernel state is not reported as released.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkIsolationStatus {
    /// Configuration allows new restrictions.
    pub enabled: bool,
    /// Native preconditions permit inspect/isolate.
    pub available: bool,
    /// An owned rule set can be released, independently of new-action consent.
    pub release_available: bool,
    /// Last confirmed kernel membership; None means unconfirmed.
    pub active: Option<bool>,
    /// disabled, ready, isolated, expired, unavailable or unconfirmed.
    pub state: String,
    /// Stable non-sensitive failure code.
    pub degraded_reason: Option<String>,
    /// Last kernel verification, not just a successful command submission.
    pub verified_unix_ms: Option<u64>,
    /// Approximate deadline from the kernel's rounded remaining timeout.
    pub lease_expires_unix_ms: Option<u64>,
    /// Last observed remaining duration, adjusted by native monotonic time.
    pub remaining_seconds: Option<u32>,
    /// Explicitly configured default duration.
    pub default_lease_seconds: u32,
    /// Maximum duration of each separately authorized lease.
    pub max_lease_seconds: u32,
    /// Number of explicit management exceptions; addresses remain owner-only.
    pub management_rule_count: u32,
    /// Revision bound to previews and outstanding actions.
    pub generation: u64,
    /// Last retained outcome; receipt details remain owner-only.
    pub last_outcome: Option<String>,
    /// Owner-only policy fingerprint; omitted from minimized health.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub policy_sha256: String,
}
/// Owner inspection, checked again before changing kernel state.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkIsolationPreview {
    /// Exact current boot/namespace.
    pub target: NetworkIsolationTarget,
    /// Native current revision.
    pub generation: u64,
    /// Effective local configuration fingerprint.
    pub policy_sha256: String,
    /// New restrictions are currently permitted.
    pub ready: bool,
    /// Stable explanation if new restriction is unavailable.
    pub refusal: Option<String>,
    /// Active lease request, when present.
    pub lease_id: Option<String>,
    /// Explicit management paths, excluding packet contents.
    pub management_allow: Vec<String>,
    /// Paths in an existing owned rule set, retained even after configuration changes.
    pub active_management_allow: Vec<String>,
    /// Inspection time and finite confirmation window.
    pub observed_unix_ms: u64,
    /// A stale preview cannot start or renew isolation.
    pub expires_unix_ms: u64,
}
/// Explicit restriction/renewal or recovery, never automatic policy dispatch.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkIsolationAction {
    /// Start a finite lease, or explicitly renew the currently inspected lease.
    Isolate,
    /// Remove only the verified owned table.
    Release,
}
/// A single idempotent, operator-confirmed action.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkIsolationRequest {
    /// Bounded opaque idempotency key.
    pub id: String,
    /// Explicit action, with no policy-authorized origin.
    pub action: NetworkIsolationAction,
    /// Fresh boot/namespace/configuration and lease binding.
    pub preview: NetworkIsolationPreview,
    /// Finite duration; zero for release.
    pub lease_seconds: u32,
    /// Printable operator justification, 1–500 bytes.
    pub reason: String,
    /// Local operator. BehaviorPolicy is refused.
    pub origin: crate::ProcessResponseOrigin,
    /// Dispatch deadline.
    pub expires_unix_ms: u64,
}
/// Snapshot of verified isolation drop rules. Renewals share the same counters.
/// The decimal strings preserve 64-bit kernel counters in browser clients.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IsolationPacketCounts {
    /// Time the rules were read, before deletion for a release.
    pub sampled_unix_ms: u64,
    /// Packets dropped by the input hook.
    pub inbound: String,
    /// Packets dropped by the output hook.
    pub outbound: String,
    /// Packets dropped by the forward hook.
    pub forwarded: String,
}
/// The confirmed start or renewal of a lease subsequently observed to expire.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IsolationConfirmation {
    /// True if this action extended an existing lease.
    pub renewed: bool,
    /// Time of the original confirmed outcome.
    pub observed_unix_ms: u64,
    /// Kernel verification detail for that observation.
    pub detail: Option<String>,
    /// Durability of the original confirmed outcome.
    pub outcome_durable: bool,
    /// Packet sample at confirmation, when supported.
    pub packet_counts: Option<IsolationPacketCounts>,
}
/// Durable intent and observed kernel outcome.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkIsolationRecord {
    /// Original enforcement evidence retained when a later read observes expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<IsolationConfirmation>,
    /// Absent for older rules and when their counters could not be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_counts: Option<IsolationPacketCounts>,
    /// The observed outcome was committed locally; false remains visible after a storage failure.
    pub outcome_durable: bool,
    /// A kernel mutation was attempted; None preserves uncertainty after an interrupted intent.
    pub attempted: Option<bool>,
    /// Original operator action.
    pub request: NetworkIsolationRequest,
    /// Kernel-authenticated owner-socket peer.
    pub actor_uid: u32,
    /// requested, isolated, renewed, released, expired, refused or unconfirmed.
    pub outcome: String,
    /// Stable explanation; no firewall command can be submitted through it.
    pub detail: Option<String>,
    /// Confirmed kernel state after the operation, or unknown.
    pub active: Option<bool>,
    /// Exact journal revision allocated before dispatch.
    pub generation: u64,
    /// Approximate lease deadline observed in the kernel.
    pub lease_expires_unix_ms: Option<u64>,
    /// Initial intent and most recent outcome times.
    pub requested_unix_ms: u64,
    /// Last recorded observation.
    pub updated_unix_ms: u64,
}
/// Native response with local preview and receipts.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkIsolationResponse {
    /// Bounded owner-only backend diagnostic; retained for local investigation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
    /// Matched protocol.
    pub protocol_version: u32,
    /// Minimized status.
    pub status: NetworkIsolationStatus,
    /// Explicit inspection only.
    pub preview: Option<NetworkIsolationPreview>,
    /// One requested action's receipt.
    pub record: Option<NetworkIsolationRecord>,
    /// Bounded owner-only history.
    pub history: Vec<NetworkIsolationRecord>,
}

impl NetworkIsolationResponse {
    /// Preserve the response shape for clients that did not request packet evidence.
    pub fn without_packet_counts(mut self) -> Self {
        for row in self.history.iter_mut().chain(self.record.iter_mut()) {
            row.packet_counts = None;
            row.confirmation = None;
        }
        self
    }
}
