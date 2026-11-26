//! Service-scoped audit observations. They never represent blocked execution.
use darkaegis_events::ProcessIdentity;
use serde::{Deserialize, Serialize};

/// Metadata phase only; never a unit path, bus payload or action authorization.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceVerificationStage {
    /// Protected local broker connection and authentication.
    Connection,
    /// Resolve and authenticate the actual system manager owner.
    ManagerOwner,
    /// Resolve the requested loaded unit.
    UnitLookup,
    /// Selected unit properties, excluding arguments/environment.
    UnitProperties,
    /// Selected service properties.
    ServiceProperties,
    /// Repeat activation/main-process checks before accepting the read.
    ActivationCheck,
}
/// Bounded classification; raw D-Bus descriptions/messages are never exported.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceVerificationFailureKind {
    /// Complete read or individual call exceeded its deadline.
    Timeout,
    /// An established transport closed or reset.
    Disconnected,
    /// The requested service or manager owner is absent.
    MissingService,
    /// The broker or manager denied access.
    AccessDenied,
    /// The broker/manager did not have the required protected identity.
    PeerMismatch,
    /// A reply or property could not be decoded.
    InvalidReply,
    /// Activation/main-process identity changed within a read.
    ActivationChanged,
    /// Metadata is malformed, oversized or missing required identity.
    InvalidMetadata,
    /// Endpoint or identity verification is otherwise unavailable.
    Unavailable,
    /// Another explicit method error; never blindly retried.
    OtherMethodError,
}
/// Historical failed read attempt; a later successful read does not erase it.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceVerificationFailure {
    /// Phase at failure, not private message data.
    pub stage: ServiceVerificationStage,
    /// Stable failure class.
    pub kind: ServiceVerificationFailureKind,
    /// Wall time when available; never response authority.
    pub observed_unix_ms: Option<u64>,
}
/// Process-lifetime diagnostic counters, independent of actual service readiness.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceVerificationStatus {
    /// Complete verification requests, including finding/action rechecks.
    pub checks: u64,
    /// Requests that actually started a second fully authenticated read.
    pub retries: u64,
    /// Complete reads recovered on their second attempt.
    pub recovered_checks: u64,
    /// Requests that ended unavailable after all permitted attempts.
    pub failed_checks: u64,
    /// Consecutive failed complete requests.
    pub consecutive_failures: u64,
    /// Fixed maximum number of complete attempts per request.
    pub max_attempts: u8,
    /// Complete per-attempt deadline in milliseconds.
    pub attempt_timeout_ms: u16,
    /// Delay before the one allowed retry.
    pub retry_delay_ms: u16,
    /// Last failed attempt, retained after recovery.
    pub last_failure: Option<ServiceVerificationFailure>,
    /// Last complete successful metadata read, when wall time is available.
    pub last_success_unix_ms: Option<u64>,
}
impl Default for ServiceVerificationStatus {
    fn default() -> Self {
        Self {
            checks: 0,
            retries: 0,
            recovered_checks: 0,
            failed_checks: 0,
            consecutive_failures: 0,
            max_attempts: 3,
            attempt_timeout_ms: 500,
            retry_delay_ms: 25,
            last_failure: None,
            last_success_unix_ms: None,
        }
    }
}
impl ServiceVerificationStatus {
    /// Validate bounded counters/contract without treating history as live proof.
    pub fn valid(&self) -> bool {
        self.max_attempts == 3
            && self.attempt_timeout_ms == 500
            && self.retry_delay_ms == 25
            && self.retries <= self.checks.saturating_mul(2)
            && self.recovered_checks <= self.retries
            && self
                .recovered_checks
                .checked_add(self.failed_checks)
                .is_some_and(|n| n <= self.checks)
            && self.consecutive_failures <= self.failed_checks
            && self.last_failure.is_some() == (self.retries > 0 || self.failed_checks > 0)
            && self
                .last_failure
                .as_ref()
                .is_none_or(|f| f.observed_unix_ms.is_none_or(|t| t > 0))
            && self.last_success_unix_ms.is_none_or(|t| t > 0)
    }
}

/// Bounded workload audit health; no arguments or file contents.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadAuditStatus {
    /// Optional minimized metadata-read diagnostics; not current action authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_verification: Option<ServiceVerificationStatus>,
    /// Optional minimized behavioral response policy health (protocol 93 onward).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior_policy: Option<crate::BehaviorPolicyStatus>,
    /// off or audit.
    pub mode: String,
    /// Configured system service.
    pub service_unit: String,
    /// Operator revision.
    pub policy_version: u64,
    /// Number of explicitly selected allowed network-chain roots; no paths.
    #[serde(default, skip_serializing_if = "zero_u16")]
    pub approved_network_roots: u16,
    /// Explicit service permission only; effective mode/source health still gate action.
    #[serde(default, skip_serializing_if = "not_opted_in")]
    pub ssh_payload_response_opt_in: bool,
    /// A live main process and service identity are currently verified.
    pub active: bool,
    /// Stable explanation when identity or collection is unavailable.
    pub degraded_reason: Option<String>,
    /// Verified child-image assessments.
    pub assessed: u64,
    /// Images matching explicit allowed identities.
    pub allowed: u64,
    /// Images matching explicit exception identities.
    pub excepted: u64,
    /// Verified identities outside both lists, observed without enforcement.
    pub violations: u64,
    /// In-scope candidates that could not be verified.
    pub unavailable: u64,
    /// Most recent stable reason for an unverifiable in-scope observation.
    pub last_unavailable_reason: Option<String>,
    /// Observations lost from the bounded audit queue or pending join.
    pub dropped: u64,
    /// Required network/file sources are configured; actual collector health is separate.
    #[serde(default)]
    pub behavior_sources_available: bool,
    /// Bounded unapproved-child incident roots retained in this agent run.
    #[serde(default)]
    pub behavior_tracked: u64,
    /// Completed network/write/execute correlations, not confirmed malware or blocks.
    #[serde(default)]
    pub behavior_findings: u64,
    /// Incident roots aged out of the five-minute correlation window.
    #[serde(default)]
    pub behavior_expired: u64,
    /// Buffer evictions and invalidated incident state; visible correlation gaps.
    #[serde(default)]
    pub behavior_losses: u64,
    /// Read-only live-target checks made when a completed behavior finding fires.
    #[serde(default)]
    pub behavior_response_reviews: u64,
    /// Passed live checks at finding time; never a current action authorization.
    #[serde(default)]
    pub behavior_response_reviewable: u64,
    /// Completed findings whose target/policy/coverage could not support review.
    #[serde(default)]
    pub behavior_response_refused: u64,
    /// Most recent finding-time result; contains no paths or process identifiers.
    #[serde(default)]
    pub last_behavior_response_reason: Option<String>,
}
fn zero_u16(value: &u16) -> bool {
    *value == 0
}
fn not_opted_in(value: &bool) -> bool {
    !*value
}

/// Owner-only read-only review at finding time. No signal was sent or authorized.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadBehaviorReview {
    /// Canonical completed-chain trigger.
    pub trigger_event_id: String,
    /// Successful exec epoch cited by the finding.
    pub exec_event_id: String,
    /// Retained kernel boot, never substituted with the current boot.
    pub boot_session_id: String,
    /// Exact finding subject.
    pub process: ProcessIdentity,
    /// Service-scoped operator policy revision.
    pub policy_version: u64,
    /// Observed systemd activation.
    pub invocation_id: String,
    /// Local review time; this is historical evidence, not a live preview.
    pub observed_unix_ms: u64,
    /// reviewable_at_finding or refused; neither sends a signal.
    pub outcome: String,
    /// Stable eligibility/refusal reason.
    pub reason: String,
}

/// One local workload observation with exact process/image citations.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct WorkloadAuditRecord {
    /// Canonical pinned image observation.
    pub image_event_id: String,
    /// Canonical successful execution, joined by boot, generation and exec time.
    pub exec_event_id: String,
    /// Host boot.
    pub boot_session_id: String,
    /// Observed subject.
    pub process: ProcessIdentity,
    /// Verified live parent chain ending at the systemd main process.
    pub ancestry: Vec<ProcessIdentity>,
    /// System service and nonreusable activation identity.
    pub service_unit: String,
    /// systemd activation ID.
    pub invocation_id: String,
    /// Policy revision.
    pub policy_version: u64,
    /// Bounded path of the live image; no command arguments.
    pub executable: String,
    /// allowed, exception or violation; never blocked.
    pub outcome: String,
    /// Explicit configured exception reason, if applicable.
    pub exception_reason: Option<String>,
    /// Local assessment time.
    pub observed_unix_ms: u64,
}

/// Owner queries include bounded records.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct WorkloadAuditResponse {
    /// Explicit selected profile; None preserves the legacy default scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Named profile summaries only; detailed decisions require a scoped owner query.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<WorkloadProfileSummary>,
    /// Owner-only bounded durable policy decisions, available locally.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub behavior_decisions: Vec<crate::BehaviorPolicyDecision>,
    /// Matched IPC version.
    pub protocol_version: u32,
    /// Audit health and known gaps.
    pub status: WorkloadAuditStatus,
    /// At most eight records.
    pub recent: Vec<WorkloadAuditRecord>,
    /// At most eight owner-only finding-time reviews; available to the local operator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_reviews: Vec<WorkloadBehaviorReview>,
}

/// Bounded per-service status, for local health reporting.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadProfileSummary {
    /// Stable configured profile ID.
    pub id: String,
    /// Minimized service and policy health; contains no decision records.
    pub status: WorkloadAuditStatus,
}
