//! Scoped post-execution policy health and owner-only durable decisions.
use crate::ProtectionMode;
use darkaegis_events::ProcessIdentity;
use serde::{Deserialize, Serialize};

/// Qualified behavioral policy identifiers, shared by source and local journal.
pub const BEHAVIOR_NETWORK_EXECUTION: &str = "DA-WORKLOAD-NETWORK-WRITE-EXECUTION";
/// An unapproved verified-service execution successfully wrote process state.
pub const BEHAVIOR_PROCESS_WRITE: &str = "DA-WORKLOAD-PROCESS-WRITE";
/// A selected approved execution connected outbound then confirmed a cross-process write.
pub const BEHAVIOR_APPROVED_PROCESS_WRITE: &str = "DA-WORKLOAD-APPROVED-NETWORK-PROCESS-WRITE";
/// A selected approved interpreter confirmed script/input evidence and subsequently wrote another process.
pub const BEHAVIOR_INTERPRETER_PROCESS_WRITE: &str = "DA-WORKLOAD-INTERPRETER-PROCESS-WRITE";
/// A separately selected approved program completed a confirmed cross-process write, with no input provenance claim.
pub const BEHAVIOR_SELECTED_PROCESS_WRITE: &str = "DA-WORKLOAD-SELECTED-PROCESS-WRITE";
/// An unapproved verified-service execution created suspicious executable memory.
pub const BEHAVIOR_EXECUTABLE_MEMORY: &str = "DA-WORKLOAD-EXECUTABLE-MEMORY";
/// A verified unapproved execution uses a pinned image with zero links.
pub const BEHAVIOR_UNLINKED_EXECUTION: &str = "DA-WORKLOAD-UNLINKED-EXECUTION";
/// Attributed persistence write; operation-time execution proof is not available.
pub const BEHAVIOR_PERSISTENCE_WRITE: &str = "DA-WORKLOAD-PERSISTENCE-WRITE";
/// Exact operation-time native mutation proof for explicitly selected persistence paths.
pub const BEHAVIOR_PERSISTENCE_MUTATION: &str = "DA-WORKLOAD-PERSISTENCE-MUTATION";

/// Exact native size-change/removal proof under independent default-Off permission.
pub const BEHAVIOR_FILE_TAMPERING: &str = "DA-WORKLOAD-FILE-TAMPERING";

/// Minimized policy health; counters describe retained decisions, not all history.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BehaviorPolicyStatus {
    /// Independent default-Off response to qualified selected file mutations.
    pub persistence_mutation_enabled: bool,
    /// Independent permission for selected regular-file truncation/removal.
    pub file_tampering_enabled: bool,
    /// The original response class is enabled in legacy profiles.
    #[serde(default = "legacy_network_response_enabled")]
    pub network_execution_enabled: bool,
    /// Explicitly opted-in response classes; detections remain independent.
    pub process_write_enabled: bool,
    /// Executable-memory response has its own opt-in.
    pub executable_memory_enabled: bool,
    /// Unlinked executable-image response is independent from memory mappings.
    pub unlinked_execution_enabled: bool,
    /// A separate default-Off permission; approval alone never enables this class.
    pub approved_process_write_enabled: bool,
    /// Independent default-Off qualified interpreter/process-write restriction.
    pub interpreter_process_write_enabled: bool,
    /// Independent selected-program write restriction; omitted while disabled for old-health compatibility.
    #[serde(skip_serializing_if = "disabled")]
    pub selected_process_write_enabled: bool,
    /// Explicitly configured signal selection; never inferred from severity.
    pub action: crate::ProcessTerminationAction,
    /// Owner-only staged policy fingerprint; available locally.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub policy_fingerprint: String,
    /// Effective independently selected mode.
    pub mode: ProtectionMode,
    /// Operator policy revision.
    pub policy_version: u64,
    /// Persisted mode revision, used to reject stale mode requests.
    pub mode_generation: u64,
    /// The existing service profile and native mode store support local control.
    pub control_available: bool,
    /// Audit/Enforce is configured and its durable stores are usable.
    pub active: bool,
    /// Stable reason for unavailable policy; detection continues.
    pub degraded_reason: Option<String>,
    /// Maintenance lease currently exempts this service from automatic response.
    pub exception_active: bool,
    /// Configured absolute expiry, if a maintenance lease exists.
    pub exception_expires_unix_ms: Option<u64>,
    /// Number of retained journal rows; age/capacity limits are separate.
    pub retained_decisions: u64,
    /// Last persistent sequence; expired records do not reset it.
    pub total_decisions: u64,
    /// Audit decisions that passed eligibility.
    pub would_terminate: u64,
    /// Decisions covered by the maintenance lease.
    pub excepted: u64,
    /// Refused or rate-limited decisions.
    pub refused: u64,
    /// A kernel signal acknowledgement was recorded.
    pub signal_sent: u64,
    /// Exit was positively observed after dispatch.
    pub exit_confirmed: u64,
    /// Interrupted intents and acknowledged signals without confirmed exit.
    pub unconfirmed: u64,
    /// Most recent retained outcome.
    pub last_outcome: Option<String>,
    /// Stable machine reason; no operator maintenance text is exported.
    pub last_reason: Option<String>,
}
fn legacy_network_response_enabled() -> bool {
    true
}
fn disabled(value: &bool) -> bool {
    !*value
}

/// Owner-only decision; a requested action may be uncertain after a crash.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BehaviorPolicyDecision {
    /// Signal selected at decision time. Old durable decisions used SIGTERM.
    #[serde(default)]
    pub action: crate::ProcessTerminationAction,
    /// Qualified rule and service scope at the time of the decision.
    pub rule_id: String,
    /// Original configured service; later config edits do not rewrite this.
    pub service_unit: String,
    /// Typed causal citations, retained even if the alert/event bodies expire.
    pub evidence_steps: Vec<darkaegis_events::AlertEvidenceStep>,
    /// Host-local persistent ordering.
    pub sequence: u64,
    /// Exact execution-epoch deduplication key.
    pub id: String,
    /// Completed correlation trigger and successful exec citation.
    pub trigger_event_id: String,
    /// Canonical exec citation.
    pub exec_event_id: String,
    /// Original boot and exact process generation.
    pub boot_session_id: String,
    /// Finding subject; no PID substitution.
    pub process: ProcessIdentity,
    /// Original kernel execution epoch.
    #[serde(with = "crate::process_response::decimal")]
    pub exec_epoch: u64,
    /// Original service activation.
    pub invocation_id: String,
    /// Policy version and fingerprint at decision time.
    pub policy_version: u64,
    /// Fingerprint of the staged policy/configuration.
    pub policy_sha256: String,
    /// Mode revision used for dispatch.
    pub mode_generation: u64,
    /// Effective mode at decision time.
    pub mode: ProtectionMode,
    /// Local decision observation time.
    pub observed_unix_ms: u64,
    /// Last durable outcome update.
    pub updated_unix_ms: u64,
    /// audit, excepted, refused, requested, exited, exit_unconfirmed or rejected.
    pub outcome: String,
    /// Stable decision reason.
    pub reason: String,
    /// Owner-supplied maintenance justification, kept local.
    pub exception_reason: Option<String>,
    /// The kernel acknowledged SIGTERM.
    pub signal_sent: bool,
    /// The held original process was observed exiting.
    pub exit_confirmed: bool,
    /// A durable dispatch was attempted; counts conservatively against limits.
    pub dispatch_attempted: bool,
    /// Links to the existing native process-response receipt.
    pub response_id: Option<String>,
}
