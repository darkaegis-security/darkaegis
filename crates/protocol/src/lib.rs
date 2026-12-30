//! Versioned interfaces for local agent control.

use darkaegis_behavior::{
    HostBaselineAssessment, HostBaselineDimension, HostBaselineInspection, HostBaselineSnapshot,
    HostFileBaselineAssessment, HostNetworkBaselineAssessment, ProcessGraphPage,
    ProcessGraphSnapshot, SecuritySignalContext,
};
use darkaegis_events::{
    AlertEvidenceRole, AlertSeverity, BehaviorCategory, Event, EventTimestamp, EvidenceStrength,
    LinuxProcessFaultMetadata, ProcessFaultCause, ProcessFaultKind, ProcessIdentity, SecurityAlert,
};
use darkaegis_features::ProcessFeatureVector;
use serde::{Deserialize, Serialize};

/// Local control protocol version.
pub const PROTOCOL_VERSION: u32 = 123;

pub mod authentication;
pub mod quarantine;

pub mod coverage;
mod indicators;
pub use indicators::*;

mod file_actor;
pub use file_actor::FileActorSourceStatus;

mod alert_rate_limit;
pub use alert_rate_limit::*;

mod network_isolation;
pub use network_isolation::*;

mod workload;
pub use workload::*;
mod behavior_policy;
pub use behavior_policy::*;
mod event_history;
pub use event_history::*;

mod process_response;
pub use process_response::*;

/// Largest alert snapshot returned in one local IPC frame.
pub const MAX_RECENT_ALERTS: u16 = 4;

/// Largest alert-summary page that fits comfortably inside one IPC frame.
pub const MAX_ALERT_SUMMARY_PAGE_SIZE: u16 = 4;

/// Maximum exact identifier size in a local alert-summary query.
pub const MAX_ALERT_QUERY_ID_BYTES: usize = 128;

/// Maximum exact canonical source-event ID in a local alert-history query.
pub const MAX_ALERT_SOURCE_EVENT_ID_BYTES: usize = darkaegis_events::MAX_EVENT_ID_CHARS;

/// Shortest accepted explicit baseline-maintenance window.
pub const MIN_HOST_BASELINE_MAINTENANCE_SECONDS: u32 = 1;

/// Longest accepted explicit baseline-maintenance window.
pub const MAX_HOST_BASELINE_MAINTENANCE_SECONDS: u32 = 86_400;

/// Maximum exact executable paths authorized by one maintenance window.
pub const MAX_HOST_BASELINE_MAINTENANCE_PATHS: usize = 16;

/// Maximum UTF-8 bytes accepted for one maintenance executable path.
pub const MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES: usize = 1_024;

/// Maximum combined UTF-8 path bytes in one maintenance request.
pub const MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES: usize = 1_536;

mod identity_context;
pub use identity_context::{IdentityContextResponse, IdentityContextStatus};
mod package_evidence;
pub use package_evidence::*;
mod installation_trace;
pub use installation_trace::*;
mod maintenance_transaction;
pub use maintenance_transaction::*;

/// Hard upper bound for one newline-delimited local IPC frame.
pub const MAX_FRAME_BYTES: usize = 65_536;
/// Tree-node budget when up to four bounded interpreter observations accompany it.
pub const INTERPRETER_TREE_NODE_LIMIT: usize = 12;

fn history_page_limit() -> u16 {
    32
}

/// Request accepted by the agent's local control socket.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Local authentication outcomes, independent of command telemetry.
    Authentication {
        /// None for newest first. Otherwise stream forward from an agent-local sequence.
        after: Option<u64>,
        /// A specific boot and kernel audit session, if known.
        session: Option<authentication::Session>,
    },
    /// Owner-only reversible file response.
    Quarantine {
        /// Typed, scoped action.
        request: quarantine::Command,
    },
    /// Original user/group evidence for one exact retained process; read-only.
    IdentityContext {
        /// Original boot/domain/PID/birth, with no PID-only fallback.
        process: AlertProcessFilter,
    },
    /// Cached network-containment health; does not launch a firewall helper.
    NetworkIsolationStatus,
    /// Owner-only kernel inspection and a finite action preview.
    NetworkIsolationInspect,
    /// Explicit owner containment or release.
    NetworkIsolationApply {
        /// Explicit action, fresh preview and finite lease.
        request: NetworkIsolationRequest,
        /// Return the optional verified packet counters on the receipt.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        detailed: bool,
    },
    /// Owner-only retained containment receipts.
    NetworkIsolationHistory,
    /// Read the next bounded page of private receipts, newest generation first.
    NetworkIsolationEvidence {
        /// Exclusive upper bound, omitted on the first page.
        before_generation: Option<u64>,
    },
    /// Owner-only exact measured file lookup.
    DigestHunt {
        /// Match scope and page cursor.
        query: DigestQuery,
    },
    /// Owner-only bounded history; no process returns health/session coverage only.
    EventHistory {
        /// Exact boot, domain, PID and birth; no PID-only history joins.
        #[serde(default)]
        process: Option<AlertProcessFilter>,
        /// Exclusive sequence for older observations.
        #[serde(default)]
        before: Option<u64>,
        /// At most 32 records and a 48 KiB event-body page budget.
        #[serde(default = "history_page_limit")]
        limit: u16,
    },
    /// Query service-scoped audit state.
    WorkloadAudit,
    /// Owner-only detailed query for one explicitly named workload profile.
    WorkloadProfileAudit {
        /// Stable configured profile ID.
        profile: String,
    },
    /// Owner-only mode control bound to a named profile and its own revision.
    WorkloadProfileSetMode {
        /// Exact configured stable profile ID.
        profile: String,
        /// Scoped expected policy fingerprint.
        expected_policy_sha256: String,
        /// Selected independently controlled mode.
        mode: ProtectionMode,
        /// Scoped policy version and current mode revision.
        expected_policy_version: u64,
        /// Scoped mode revision.
        expected_mode_generation: u64,
    },
    /// Owner-only effective behavior policy mode change with stale-view protection.
    BehaviorPolicySetMode {
        /// Original staged policy fingerprint, preventing cross-policy stale requests.
        expected_policy_sha256: String,
        /// Off, Audit or scoped exact-target SIGTERM.
        mode: ProtectionMode,
        /// Configured revision required by the requester.
        expected_policy_version: u64,
        /// Effective mode revision required by the requester.
        expected_mode_generation: u64,
    },
    /// Inspect one live exact-generation process before an operator response.
    ProcessResponseInspect {
        /// Exact live process to inspect.
        target: ProcessResponseTarget,
    },
    /// Explicit, identity-bound SIGTERM request; never accepts a PID alone.
    ProcessTerminate {
        /// Operator-confirmed, bounded request.
        request: ProcessTerminationRequest,
    },
    /// Read bounded local operator-response history.
    ProcessResponseHistory {
        /// Optional exact process filter.
        target: Option<ProcessResponseTarget>,
    },
    /// Return current daemon health and configuration provenance.
    Status,
    /// Return host-local execution protection state and recent decisions.
    Protection,
    /// Owner-only protection snapshot including observed denial context.
    ProtectionDetails {
        /// Exclusive ledger sequence when continuing an oversized details response.
        #[serde(default)]
        before_sequence: Option<u64>,
    },
    /// Owner detail query with the original administrator reason when recorded.
    ProtectionJustification {
        /// Exclusive ledger sequence for a continuation.
        #[serde(default)]
        before_sequence: Option<u64>,
    },
    /// Local file-write policy and retained decisions.
    ProtectionWithFileWrites,
    /// Owner-only execution decisions including the evaluated path approval.
    ProtectionPathDecisions {
        /// Exclusive sequence when continuing a larger result.
        #[serde(default)]
        before_sequence: Option<u64>,
    },

    /// Change only the locally staged execution protection mode.
    ProtectionSetMode {
        /// Requested effective mode.
        mode: ProtectionMode,
        /// Reject a stale console view after a policy update.
        expected_policy_version: u64,
        /// Reject a stale request after any local or remote mode change.
        expected_mode_generation: u64,
    },
    /// Read-only priority counts for the visible alert-retention scope.
    AlertPriority,
    /// Emit a fixed diagnostic alert through the local security-alert sink.
    TestAlert,
    /// Emit an explicitly labeled diagnostic alert at the requested severity.
    TestAlertSeverity {
        /// Diagnostic severity; this is not a detector finding.
        severity: AlertSeverity,
    },
    /// Return the newest process-lifetime alerts retained in memory.
    RecentAlerts {
        /// Number of alerts requested, from 1 through `MAX_RECENT_ALERTS`.
        limit: u16,
    },
    /// Return one newest-first keyset page of retained alert summaries.
    AlertSummariesPage {
        /// Exact alert ID that anchors the next older page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<String>,
        /// Number of matching summaries requested.
        limit: u16,
        /// Optional exact severity filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<AlertSeverity>,
        /// Optional exact detector ID filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        /// Exact process generation; PID-only matches are not supported.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<AlertProcessFilter>,
    },
    /// Return one live keyset page from the separately opt-in full-alert store.
    StoredAlertPage {
        /// Exact retained cursor ID, or newest page if absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<String>,
        /// Requested page size, one through four.
        limit: u16,
        /// Exact severity filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        severity: Option<AlertSeverity>,
        /// Exact rule ID filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        /// Exact PID and nonzero process generation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<AlertProcessFilter>,
        /// Exact primary source-event ID, not a supporting evidence ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_event_id: Option<String>,
    },
    /// Return one full, validated alert from memory or the optional local store.
    AlertDetail {
        /// Exact agent-generated alert ID.
        alert_id: String,
    },
    /// Read one cited, minimized process fault from the opt-in local store.
    FaultEvidence {
        /// Exact retained parent alert ID.
        alert_id: String,
        /// Exact canonical fault event ID cited by the parent.
        event_id: String,
    },
    /// Subscribe to normalized live events until the client disconnects.
    Events,
    /// Return a bounded observed process tree, optionally rooted at one PID.
    ProcessTree {
        /// Requested root PID, or `None` for all observed roots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    /// Return one deterministic flat page of the observed process graph.
    ProcessTreePage {
        /// Optional subtree root; absent means all retained nodes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        /// Zero-based offset in deterministic PID order.
        offset: u32,
        /// Requested node count; the agent enforces the protocol maximum.
        limit: u16,
    },
    /// Return the metadata-only feature vector for one retained process.
    ProcessFeatures {
        /// PID whose currently retained exact generation is requested.
        pid: u32,
    },
    /// Return one deterministic page of retained host-baseline frequencies.
    HostBaselineInspect {
        /// Frequency dimension to inspect.
        dimension: HostBaselineDimension,
        /// Sorted entry offset.
        offset: u32,
        /// Requested entry count; the agent enforces the protocol maximum.
        limit: u16,
    },
    /// Explicitly discard the active in-memory host baseline and relearn.
    HostBaselineReset,
    /// Start a transient exact-path software-maintenance admission window.
    HostBaselineMaintenanceStart {
        /// Requested window duration in seconds.
        duration_seconds: u32,
        /// Exact absolute executable paths eligible for admission.
        executable_paths: Vec<String>,
    },
    /// Stop the active software-maintenance admission window.
    HostBaselineMaintenanceStop,
}

/// Response returned by the local control socket.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    /// Typed session facts only, never log lines or command arguments.
    Authentication(Box<authentication::Page>),
    /// Metadata and receipts only, never retained bytes.
    Quarantine(Box<quarantine::Report>),
    /// Bounded user/group identity observations.
    IdentityContext(IdentityContextResponse),
    /// Network containment health, preview or explicit action outcome.
    NetworkIsolation(NetworkIsolationResponse),
    /// Local owner-only historical observations and explicit coverage.
    EventHistory(EventHistoryResponse),
    /// Retained and recent local SHA-256 evidence.
    DigestHunt(Box<DigestPage>),
    /// Audit-only workload policy status and bounded local decisions.
    WorkloadAudit(WorkloadAuditResponse),
    /// Live response preview or durable operator-response outcome.
    ProcessResponse(ProcessResponse),
    /// Successful status query.
    Status(Box<StatusResponse>),
    /// Owner-only execution permission state.
    Protection(ProtectionResponse),
    /// Ordinary write guard readiness and recent decisions.
    FileWriteStatus(FileWriteStatus),
    /// Severity triage; diagnostic alerts are counted separately.
    AlertPriority(AlertPriorityResponse),
    /// Result of requesting a diagnostic security alert.
    TestAlert(TestAlertResponse),
    /// Bounded process-lifetime alert snapshot, newest first.
    RecentAlerts(RecentAlertsResponse),
    /// Bounded filtered page of retained local alert summaries.
    AlertSummariesPage(AlertSummariesPageResponse),
    /// Bounded page of validated alerts in the opt-in local store.
    StoredAlertPage(StoredAlertPageResponse),
    /// One process-lifetime alert record with exact evidence references.
    AlertDetail(Box<AlertDetailResponse>),
    /// One revalidated, minimized cited process-fault projection.
    FaultEvidence(Box<FaultEvidenceResponse>),
    /// Initial acknowledgement for a live event stream.
    EventStreamStarted(EventStreamStartedResponse),
    /// One normalized event in a live stream, boxed to keep this enum compact.
    ///
    /// `Box` is an in-memory representation detail; Serde preserves the wire
    /// representation used by earlier protocol-7 clients and agents.
    Event(Box<EventResponse>),
    /// Exact-generation graph context captured for a canonical security signal.
    SignalContext(Box<SignalContextResponse>),
    /// Host-local execution-frequency assessment for a canonical execution.
    HostBaselineAssessment(Box<HostBaselineAssessmentResponse>),
    /// Host-local destination-frequency assessment for a canonical network event.
    HostNetworkBaselineAssessment(Box<HostNetworkBaselineAssessmentResponse>),
    /// Host-local process/file-path assessment for a canonical filesystem event.
    HostFileBaselineAssessment(Box<HostFileBaselineAssessmentResponse>),
    /// One bounded page of retained host-baseline frequencies.
    HostBaselineInspection(Box<HostBaselineInspectionResponse>),
    /// Confirmation that the active host baseline was reset.
    HostBaselineReset(Box<HostBaselineResetResponse>),
    /// Confirmation and effective state for a maintenance control request.
    HostBaselineMaintenance(Box<HostBaselineMaintenanceResponse>),
    /// Notice that a slow stream subscriber missed buffered events.
    EventStreamLagged(EventStreamLaggedResponse),
    /// Bounded snapshot of observed process relationships.
    ProcessTree(ProcessTreeResponse),
    /// One deterministic flat page of retained process nodes.
    ProcessTreePage(ProcessTreePageResponse),
    /// Read-only metadata feature vector for one exact process generation.
    ProcessFeatures(ProcessFeaturesResponse),
    /// Bounded error response safe to display to a local administrator.
    Error(ErrorResponse),
}

/// Optional selected file-mutation source; no private paths or policy authority.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PersistenceEvidenceStatus {
    /// Monotonic attachment generation in this agent run; zero before attach.
    pub source_generation: u64,
    /// Fresh attachments after the first; historical gaps remain visible.
    pub recoveries: u64,
    /// A configured cgroup is missing or being replaced; response is unavailable.
    pub waiting_for_scope: bool,
    /// Recovery is refused until explicit agent restart.
    pub failure_latched: bool,
    /// Historical gap retained after successful recovery.
    pub last_gap: Option<String>,
    /// Operator explicitly opted in to collection.
    pub configured: bool,
    /// Required observer attached; current native guard remains authoritative.
    pub active: bool,
    /// Explicit configured cgroup selections.
    pub scopes: usize,
    /// Explicit selected directories and individual filenames.
    pub targets: usize,
    /// Published canonical mutation observations, including missing-exec records.
    pub events_normalized: u64,
    /// Bounded pending independent exec associations.
    pub pending_bindings: usize,
    /// Published observations with unavailable independent exec association.
    pub unbound_events: u64,
    /// Original native records held in bounded volatile response working state.
    pub retained_proofs: usize,
    /// Required source/map/read failures.
    pub source_failures: u64,
    /// Kernel ring losses; any loss revokes response eligibility.
    pub ring_drops: u64,
    /// Bounded worker delivery losses; any loss revokes response eligibility.
    pub queue_events_dropped: u64,
    /// Incomplete or changed actor/location observations refused at the hooks.
    pub changed_actor_or_location: u64,
    /// Selected operations with an error or no positive write bytes.
    pub failed_or_zero: u64,
    /// Namespace observations outside the supported domain.
    pub namespace_refusals: u64,
    /// Unsupported/no-op rename forms, not successful installations.
    pub unsupported_or_noop_rename: u64,
    /// Stable unavailable/gap code, without raw paths or credentials.
    pub last_error: Option<String>,
}

/// Per-runtime approval at attachment. Paths and hashes are native/configuration
/// review data.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct InterpreterRuntimeStatus {
    /// Explicit profile: shell or python; never inferred from basename.
    pub kind: String,
    /// Approval matched the held image at source attachment.
    pub verified: bool,
    /// Configured runtime path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Previous explicit approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Same-object observed digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
    /// Stable inspection/approval refusal, independent of source attachment.
    pub error: Option<String>,
}

/// Current daemon status returned to `dactl`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct InterpreterEvidenceStatus {
    /// Cached attachment checks; not a live package/provenance assertion.
    pub runtime_checks: Vec<InterpreterRuntimeStatus>,
    /// Explicit scoped source opt-in.
    pub configured: bool,
    /// Source currently attached and healthy.
    pub active: bool,
    /// Configured exact cgroup scopes, without paths.
    pub scopes: usize,
    /// Configured pinned direct-file runtime profiles, without image paths/hashes.
    pub runtimes: usize,
    /// Kernel handoff observation requested.
    pub kernel_script_launches: bool,
    /// Scoped argument inspection/input-read observation requested.
    pub explicit_input_reads: bool,
    /// Bounded active actor state.
    pub active_processes: usize,
    /// Successfully bound canonical observations.
    pub events_normalized: u64,
    /// Unsupported or privacy-excluded invocation forms, not benign verdicts.
    pub unqualified_inputs: u64,
    /// Kernel launch observations missing a complete requested name.
    pub unavailable_paths: u64,
    /// Source/attribution failures.
    pub source_failures: u64,
    /// Lost kernel ring records.
    pub ring_drops: u64,
    /// Dropped bounded worker deliveries.
    pub queue_events_dropped: u64,
    /// Coalesced repeated reads on one open handle.
    pub coalesced_reads: u64,
    /// Auxiliary proofs refused or expired before exact canonical binding.
    pub binding_refusals: u64,
    /// Stable code only; no arguments or private paths.
    pub last_error: Option<String>,
}
impl InterpreterEvidenceStatus {}

/// Current daemon status returned to `dactl`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    /// Optional exact original-notification delivery witness, never live authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_actor: Option<FileActorSourceStatus>,
    /// Optional selected file-mutation evidence; observation is not response permission.
    #[serde(default)]
    pub persistence_evidence: PersistenceEvidenceStatus,
    /// Optional user/group investigation observer state.
    #[serde(default)]
    pub identity_context: IdentityContextStatus,
    /// Optional interpreter observation health; never response eligibility.
    #[serde(default)]
    pub interpreter_evidence: InterpreterEvidenceStatus,
    /// Local event-history mode and coverage (default off).
    #[serde(default)]
    pub event_history: EventHistoryStatus,
    /// Immutable canonical generation selection and source/refusal counters.
    #[serde(default)]
    pub process_identity: ProcessIdentitySourceStatus,
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Version of the running agent.
    pub agent_version: String,
    /// Current high-level lifecycle state.
    pub state: AgentState,
    /// Operating-system process identifier.
    pub pid: u32,
    /// Completed seconds since startup.
    pub uptime_seconds: u64,
    /// File or built-in defaults supplying active configuration.
    pub config_source: String,
    /// Digest of the file read at startup, before independent live mode overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file_sha256: Option<String>,
    /// Operator expectations loaded at startup. Omitted when no expectations were set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_sources: Vec<darkaegis_events::MonitoringSource>,
    /// Runtime workers that stopped while other parts of the same source may still run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupted_sources: Vec<darkaegis_events::MonitoringSource>,
    /// Collectors requested at startup. See source-specific counters for actual activity.
    pub telemetry_modules: Vec<String>,
    /// Security alerts written to the local sink since process start.
    pub local_alerts_emitted: u64,
    /// Security alerts suppressed by rate limiting since process start.
    pub local_alerts_suppressed: u64,
    /// Optional bounded recording quotas and coverage omissions since startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_rate_limit: Option<AlertRateLimitStatus>,
    /// Effective protected local alert-summary retention and checkpoint health.
    pub alert_history: AlertHistoryStatus,
    /// Separately opt-in full-alert SQLite writer health.
    pub local_alert_store: LocalAlertStoreStatus,
    /// Local control connections rejected by authorization since process start.
    pub ipc_requests_denied: u64,
    /// Process lifecycle records normalized since agent start.
    pub process_events_normalized: u64,
    /// Process-exit records normalized since agent start.
    pub process_exit_events_normalized: u64,
    /// Process records rejected because the kernel ring buffer was full.
    pub process_events_dropped: u64,
    /// Local clients currently subscribed to the live event stream.
    pub event_stream_subscribers: usize,
    /// Effective deterministic-detection capabilities and correlation health.
    pub detection: DetectionStatus,
    /// Host-local execution-frequency baseline lifecycle and capacity state.
    pub baseline: HostBaselineStatus,
    /// Effective daemon network capabilities and active policy.
    pub network: NetworkTelemetryStatus,
    /// Effective daemon filesystem capabilities, policy, and loss state.
    pub filesystem: FilesystemTelemetryStatus,
    /// Effective contextual-signal capabilities, policy, and loss state.
    pub signal_context: SignalContextTelemetryStatus,
    /// Opt-in exact current-exec metadata source and sticky collection health.
    pub current_exec: CurrentExecStatus,
    /// Canonical execution publisher and the limits of its current attachment.
    pub canonical_exec_coverage: CanonicalExecCoverageStatus,
    /// Sensitive opt-in process-argument source; no arguments in status.
    pub process_arguments: ProcessArgumentsStatus,
}

/// Source health is separate from the meaning or trust of retained legacy IDs.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentitySourceStatus {
    /// Exact source was explicitly selected at startup.
    pub exact_enabled: bool,
    /// Contract used by new process references from this running agent.
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Exact-source counter map is readable and has no observed source loss.
    pub healthy: bool,
    /// Read/map failures, tail-call misses, pidfs binding failures, hook count,
    /// compatibility-ABI candidate observations excluded from memfd tracking.
    /// The fifth counter describes unsupported coverage, not source read loss.
    pub kernel_counters: Option<[u64; 5]>,
    /// Live queries/refusals and historical lookups/refusals. A live refusal can
    /// be an expected process exit and does not by itself mark the source lost.
    pub reader_counters: [u64; 4],
}

/// Bounded owner-only execution permission state. File contents and paths of
/// attempted executables are never included.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionResponse {
    /// Optional file-write policy snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_write: Option<FileWriteStatus>,
    /// Local IPC protocol revision.
    pub protocol_version: u32,
    /// Configured mode: off, audit, or enforce.
    pub mode: String,
    /// Whether the permission worker is currently attached.
    pub active: bool,
    /// Sticky failure reason when a requested worker stops unexpectedly.
    pub degraded_reason: Option<String>,
    /// Operator supplied policy revision.
    pub policy_version: u64,
    /// Operator-authored scope label; never a proof of actual coverage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_label: Option<String>,
    /// Revision of the effective mode for this local policy.
    #[serde(default)]
    pub mode_generation: u64,
    /// Whether a protected local mode state file enables persistent changes.
    #[serde(default)]
    pub control_available: bool,
    /// Exact mountpoints configured for the local permission mark.
    pub mount_paths: Vec<String>,
    /// Nonmatching digest decisions since attachment.
    pub allowed: u64,
    /// Matching digest decisions permitted in audit mode.
    pub would_block: u64,
    /// Matching digest requests denied in enforce mode.
    pub blocked: u64,
    /// Failed or bounded inspections permitted by the local fail-open policy.
    pub unavailable: u64,
    /// Kernel permission queue overflow observations.
    pub queue_overflows: u64,
    /// Largest measured local decision time through the reply attempt.
    pub max_decision_latency_us: u64,
    /// Maximum userspace inspection wait from batch dequeue, in milliseconds.
    pub inspection_timeout_ms: u64,
    /// Local bounded-history persistence status; no file paths are exposed.
    pub decision_store: ProtectionDecisionStore,
    /// Continue an oversized owner-only evidence snapshot before this sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_before_sequence: Option<u64>,
    /// Last sixteen local decisions, oldest first.
    pub recent: Vec<ProtectionDecision>,
}

/// Status and retained evidence of the ordinary file-write gate.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileWriteStatus {
    /// Selected systemd service for readiness checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_unit: Option<String>,
    /// Selected absolute path for readiness checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_path: Option<String>,
    /// Configured policy mode.
    pub mode: String,
    /// The kernel permission program is attached to the selected identities.
    pub active: bool,
    /// Reason the requested policy is unavailable.
    pub unavailable: Option<String>,
    /// Kernel receipts lost during this agent session.
    pub lost: u64,
    /// Most recent persistence operation failed.
    pub storage_error: bool,
    /// Latest retained decisions, oldest first.
    pub recent: Vec<FileWriteDecision>,
}

/// Permission requested at the kernel hook. Historical receipts were ordinary writes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileWriteOperation {
    /// Write access through a file descriptor.
    #[default]
    Write,
    /// Truncate the file through a pathname or descriptor.
    Truncate,
    /// Move, replace or exchange a directory entry.
    Rename,
    /// Remove a directory entry.
    Unlink,
    /// Create a writable shared mapping.
    MapSharedWrite,
    /// Add write access to a shared mapping.
    ProtectSharedWrite,
}
impl FileWriteOperation {
    /// Operator-facing description of the permission request.
    pub fn label(self) -> &'static str {
        match self {
            Self::Write => "ordinary write",
            Self::Truncate => "file truncation",
            Self::Rename => "rename or replacement",
            Self::Unlink => "file removal",
            Self::MapSharedWrite => "writable shared mapping",
            Self::ProtectSharedWrite => "shared mapping write permission upgrade",
        }
    }
}

/// Local receipt for a kernel permission decision. No file contents are read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileWriteDecision {
    /// Requested operation.
    #[serde(default)]
    pub operation: FileWriteOperation,
    /// Boot-scoped kernel permission event identifier.
    pub id: String,
    /// Host receipt time, milliseconds since the Unix epoch.
    pub observed_unix_ms: u64,
    /// The kernel policy returned EPERM for this operation.
    pub blocked: bool,
    /// Configured service whose exact cgroup matched.
    pub service_unit: String,
    /// Administrator-selected path at attachment.
    pub path: String,
    /// Explanation from the evaluated policy.
    pub reason: String,
    /// Linux device identifier from the pinned file descriptor.
    pub device: u64,
    /// Inode of the selected file.
    pub inode: u64,
    /// Thread group ID observed in the permission hook.
    pub pid: u32,
    /// Kernel thread group birth time in monotonic nanoseconds, zero when unavailable.
    pub birth_ns: u64,
    /// Real UID captured at permission time.
    pub uid: u32,
    /// Real GID captured at permission time.
    pub gid: u32,
    /// Kernel-observed executable basename, when available.
    pub executable: Option<String>,
    /// Kernel device number of the executable image.
    pub image_device: u32,
    /// Inode of the executable image.
    pub image_inode: u64,
}

#[cfg(test)]
mod file_write_receipt_tests {
    use super::*;
    #[test]
    fn previous_receipts_keep_their_original_meaning() {
        let raw = serde_json::json!({"id":"older","observed_unix_ms":1,"blocked":true,
            "service_unit":"example.service","path":"/etc/example","reason":"policy",
            "device":1,"inode":9,"pid":20,"birth_ns":10,"uid":42,"gid":43,
            "executable":null,"image_device":0,"image_inode":0});
        let saved: FileWriteDecision = serde_json::from_value(raw).unwrap();
        assert_eq!(saved.operation, FileWriteOperation::Write);
        assert!(saved.blocked);
    }
}

/// Persistence watermarks distinguish observed outcomes from durable history.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionDecisionStore {
    /// Explicit local retention is configured.
    pub configured: bool,
    /// Stable failure code; no contents or filesystem paths.
    pub error: Option<String>,
    /// Last observed sequence, including outcomes not yet synchronized.
    pub latest_sequence: u64,
    /// Highest sequence successfully synchronized to protected storage.
    pub persisted_sequence: u64,
    /// Number of latest records kept on disk (older records rotate out).
    pub retention_limit: u32,
    /// Earlier sessions ended without a completed journal flush; tail loss is possible.
    pub unclean_shutdowns: u64,
}

/// Inspection evidence is separate from the action requested of the kernel.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionVerdict {
    /// An explicit local deny policy matched; not a generic malware label.
    PolicyMatch,
    /// No deny policy match; this does not establish that the file is clean.
    NoPolicyMatch,
    /// Inspection failed, timed out, or could not be scheduled.
    Unavailable,
}

/// Response requested for one pending execution permission operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionAction {
    /// Permit the pending operation.
    Allow,
    /// Refuse the pending operation.
    Deny,
}

/// Whether the permission response write was acknowledged by the kernel API.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionKernelResponse {
    /// The requested allow/deny response was successfully written.
    Confirmed,
    /// The write failed; a denial must not be claimed.
    Unconfirmed,
}

/// Local execution protection mode requested by an authorized operator.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// Detach the permission hook.
    #[default]
    Off,
    /// Record matching digests while permitting execution.
    Audit,
    /// Deny execution for exact configured digest matches.
    Enforce,
}

impl ProtectionMode {
    /// Stable label used by the local policy state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// Bounded Linux denial evidence. Paths preserve the descriptor link's exact bytes.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecutionBlockContext {
    /// Operator explanation for this exact digest in the policy evaluated at decision time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_reason: Option<String>,
    /// The precise approval in force when a path-bound decision was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_approval: Option<darkaegis_events::ExecutionPathApproval>,
    /// Resolved link of the file descriptor evaluated by the execution gate.
    pub executable_path: Option<darkaegis_events::FilePath>,
    /// Working directory of the verified caller while its request was pending.
    pub working_directory: Option<darkaegis_events::FilePath>,
    /// Credentials in the host namespace, when a single requesting task was verified.
    pub actor: Option<ExecutionBlockActor>,
}

/// Numeric credentials remain available independently of local name resolution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBlockAccount {
    /// Source host UID or GID as indicated by its containing field.
    pub id: u32,
    /// Optional source-host account name.
    pub name: Option<String>,
}

/// The real and effective accounts before the attempted image could start.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBlockActor {
    /// Real user.
    pub user: ExecutionBlockAccount,
    /// Effective user.
    pub effective_user: ExecutionBlockAccount,
    /// Real primary group.
    pub group: ExecutionBlockAccount,
    /// Effective primary group.
    pub effective_group: ExecutionBlockAccount,
    /// Audit login account when the kernel has assigned one.
    pub login_user: Option<ExecutionBlockAccount>,
}

impl ExecutionBlockContext {
    /// Maximum native path size accepted by the canonical event contract.
    pub const MAX_PATH_BYTES: usize = darkaegis_events::MAX_UNIX_PATH_BYTES;

    /// Validate each exact path and restrict optional account labels to display-safe names.
    pub fn valid(&self) -> bool {
        self.path_approval.as_ref().is_none_or(|p| p.valid()) && self.policy_reason.as_deref().is_none_or(darkaegis_events::valid_execution_block_reason) && [&self.executable_path, &self.working_directory].into_iter().flatten().all(|path|
            matches!(path, darkaegis_events::FilePath::UnixBytes { value, .. }
                if value.starts_with(b"/") && value.len() <= Self::MAX_PATH_BYTES && path.validate().is_ok()))
            && self.actor.as_ref().is_none_or(|a|
                [Some(&a.user), Some(&a.effective_user), Some(&a.group), Some(&a.effective_group), a.login_user.as_ref()]
                    .into_iter().flatten().all(|account| account.name.as_deref().is_none_or(Self::valid_name)))
    }

    /// Account labels are optional when a source-host name cannot be safely displayed.
    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-$@".contains(&b))
    }
}

/// One local permission result. The owner-only details query can include denial evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionDecision {
    /// Version of the local durable decision contract.
    pub schema_version: u32,
    /// Identity unique to this boot, agent instance, and sequence.
    pub decision_id: String,
    /// Persistent local ordering, independent of wall-clock adjustments.
    pub sequence: u64,
    /// Boot identity when the local kernel provided it.
    pub boot_session_id: Option<String>,
    /// Policy revision evaluated for this attempt.
    pub policy_version: u64,
    /// Exact policy fingerprint, retained across policy changes.
    pub policy_sha256: String,
    /// Mode in effect for this attempt.
    pub mode: String,
    /// Scanner-independent inspection result.
    pub verdict: ProtectionVerdict,
    /// Allow or deny requested for this operation.
    pub requested_action: ProtectionAction,
    /// Acknowledgement is distinct from requested action and verdict.
    pub kernel_response: ProtectionKernelResponse,
    /// Wall-clock observation time; not a monotonic ordering guarantee.
    pub observed_unix_ms: u64,
    /// Kernel reported PID, not a stable process identity.
    pub reported_pid: Option<u32>,
    /// Optional confirmed-denial evidence returned only by the owner details request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ExecutionBlockContext>,
    /// File device from the event descriptor, if metadata was available.
    pub file_device: Option<u64>,
    /// File inode from the event descriptor, if metadata was available.
    pub file_inode: Option<u64>,
    /// Locally computed digest, or none when inspection was unavailable.
    pub sha256: Option<String>,
    /// Allowed, would_block, blocked, or unavailable.
    pub disposition: String,
    /// Stable local reason code.
    pub reason: String,
    /// Time spent inspecting and attempting the kernel response.
    pub latency_us: u64,
}

/// Canonical execution coverage is not a guarantee about unseen executions.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalExecCoverageStatus {
    /// Source currently allowed to publish canonical process-exec events.
    pub publisher: CanonicalExecPublisher,
    /// Coverage scope selected for the active publisher.
    pub scope: CanonicalExecCoverageScope,
    /// Conservative time after attachment from which the daemon reports coverage.
    /// `None` means no time was established, not the Unix epoch.
    pub coverage_not_before_unix_ms: Option<u64>,
    /// The agent cannot prove that no execution happened before this attachment.
    pub prior_history_gap_unproven: bool,
    /// Whether published canonical execs include same-hook exact main-file proof.
    pub exact_file_proof_published: bool,
    /// Missing-fork observations from an active optional observer, if present.
    /// `None` means unmeasured, not zero missing-fork events.
    pub missing_fork_observations: Option<u64>,
    /// Canonical successful exec records published without fork-time process
    /// generation during this attachment. `None` means no publisher is active;
    /// zero means an active publisher has observed none so far. The cause is
    /// not inferred from this count.
    pub generation_unavailable_execs_observed: Option<u64>,
    /// Whether the canonical source has qualified memfd exec provenance parity.
    pub memfd_exec_provenance_verified: bool,
}

/// Publisher of canonical process-exec events in this protocol.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalExecPublisher {
    /// No canonical process source is attached.
    #[default]
    Inactive,
    /// Existing process lifecycle collector; graph records remain observe-only.
    ProcessCollector,
}

impl CanonicalExecPublisher {
    /// Stable label for human status and snapshots.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::ProcessCollector => "process_collector",
        }
    }
}

/// Continuity that the canonical publisher may claim.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalExecCoverageScope {
    /// There is no active canonical publisher.
    #[default]
    Inactive,
    /// Only the current daemon attachment; restart history is unproven.
    CurrentAttachmentOnly,
}

impl CanonicalExecCoverageScope {
    /// Stable label for human status and snapshots.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::CurrentAttachmentOnly => "current_attachment_only",
        }
    }
}

/// Health of the explicit, memory-only command-argument source.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessArgumentsStatus {
    /// True while the opted-in source remains loss-free and attached.
    pub active: bool,
    /// Successfully admitted exact-generation argument records.
    pub observed: u64,
    /// In-memory observations currently retained.
    pub retained: usize,
    /// Configured in-memory cap, or absent when the source is disabled.
    pub cache_capacity: Option<usize>,
    /// Failed kernel/user reads or graph correlation.
    pub read_failures: u64,
    /// Kernel ring reservation failures.
    pub ring_drops: u64,
    /// Pre-attachment processes skipped without inventing a generation.
    pub graph_skips: u64,
    /// Malformed or undecodable source records.
    pub decode_failures: u64,
}

/// Local summary-cache state; this does not describe full journal retention.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertHistoryStatus {
    /// True when an explicit protected state path enables persistence.
    pub active: bool,
    /// True when a prior protected state file was restored at startup.
    pub loaded_from_disk: bool,
    /// Summaries currently retained in the bounded ring.
    pub retained: usize,
    /// Summaries removed by capacity or age since the retained history began.
    pub evicted: u64,
    /// True when current in-memory state has not reached a checkpoint.
    pub dirty: bool,
    /// Failed checkpoint attempts since process start.
    pub checkpoint_failures: u64,
    /// True when in-memory health could not be read.
    pub read_error: bool,
    /// Configured retention days, absent when persistence is disabled.
    pub retention_days: Option<u16>,
    /// Configured checkpoint interval, absent when persistence is disabled.
    pub checkpoint_interval_seconds: Option<u64>,
    /// Full alert records held only in this process's memory.
    pub details_retained: usize,
    /// Fixed in-memory capacity for full alert records.
    pub detail_capacity: usize,
}

/// Health of full-alert persistence, distinct from the summary checkpoint.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAlertStoreStatus {
    /// Whether this binary includes the preview SQLite integration.
    pub available: bool,
    /// Whether the administrator enabled the store and its writer is running.
    pub active: bool,
    /// Last known retained row count, updated after writes and maintenance.
    pub records_retained: u64,
    /// Successful commits since daemon start.
    pub writes_committed: u64,
    /// Alerts that could not enter the bounded writer queue.
    pub queue_drops: u64,
    /// Failed SQLite writes since daemon start.
    pub write_failures: u64,
    /// Failed, refused, or timed-out exact-ID database reads since daemon start.
    pub read_failures: u64,
    /// True if the writer thread ended unexpectedly.
    pub writer_stopped: bool,
    /// Effective queue capacity when active.
    pub queue_capacity: Option<usize>,
    /// Effective maximum age when active.
    pub retention_days: Option<u16>,
    /// Effective interval between worker retention checks.
    pub maintenance_interval_seconds: Option<u64>,
    /// Successful periodic retention checks since daemon start.
    pub maintenance_runs: u64,
    /// Failed periodic retention checks since daemon start.
    pub maintenance_failures: u64,
    /// Rows deleted by successful periodic checks, excluding startup/write pruning.
    pub records_pruned: u64,
    /// Whether this agent binary can persist cited, minimized fault evidence.
    #[serde(default)]
    pub fault_evidence_available: bool,
    /// Whether separate fault-evidence consent is enabled for this store.
    #[serde(default)]
    pub fault_evidence_active: bool,
    /// Alert/fault pairs committed atomically since daemon start.
    #[serde(default)]
    pub fault_evidence_pairs_committed: u64,
    /// Emitted fault-rule alerts with no checked canonical fault at handoff.
    #[serde(default)]
    pub fault_evidence_missing_source: u64,
    /// Alert/fault pairs lost before writer admission.
    #[serde(default)]
    pub fault_evidence_queue_drops: u64,
    /// Failed atomic alert/fault pair writes.
    #[serde(default)]
    pub fault_evidence_write_failures: u64,
}

/// Session-local health of the optional kernel current-exec source.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentExecStatus {
    /// Whether this build can load a separately installed CO-RE source object.
    pub collector_available: bool,
    /// Whether its links and event drain are running.
    pub collector_active: bool,
    /// Active and free of all sticky source/lifecycle losses in this session.
    /// This is not proof of canonical-event linkage or safe digest attribution.
    pub source_healthy: bool,
    /// Maximum simultaneous exact-generation entries in the kernel map.
    pub state_capacity: Option<usize>,
    /// Number of successful-exec source records observed by the daemon.
    pub events_observed: u64,
    /// Number of records still matching the kernel's exact current-exec state.
    pub current_matches: u64,
    /// Source records superseded by re-exec or removed by exit before inspection.
    pub stale_or_missing: u64,
    /// Kernel source-field read failures.
    pub read_failures: u64,
    /// State-update and capacity failures.
    pub update_failures: u64,
    /// Kernel event-ring output failures.
    pub ring_drops: u64,
    /// Exit-generation read failures.
    pub exit_read_failures: u64,
    /// Exact-generation exit-delete failures.
    pub exit_delete_failures: u64,
    /// Whether this build can attach the opt-in GPL graph bridge.
    pub graph_bridge_available: bool,
    /// Whether the map-reusing observe-only bridge is attached and draining.
    pub graph_bridge_active: bool,
    /// Active and without kernel read or ring-output loss; graph refusals are separate.
    pub graph_bridge_source_healthy: bool,
    /// Complete same-hook records observed but not published as canonical execs.
    pub graph_bridge_events_observed: u64,
    /// Bridge records matching exact current-exec kernel state at inspection.
    pub graph_bridge_current_matches: u64,
    /// Bridge records superseded by re-exec or exit before inspection.
    pub graph_bridge_stale_or_missing: u64,
    /// Records refused because the current source was absent, degraded, or unreadable.
    pub graph_bridge_inspection_refusals: u64,
    /// Exact-current bridge records normalized only as unpublished schema-3 candidates.
    pub graph_bridge_candidates_normalized: u64,
    /// Exact-current records whose candidate normalization failed and was refused.
    pub graph_bridge_candidate_refusals: u64,
    /// Incomplete kernel source observations.
    pub graph_bridge_source_read_failures: u64,
    /// Complete records not delivered through the ring.
    pub graph_bridge_ring_drops: u64,
    /// Missing or conflicting fork-map entries, including pre-attach processes.
    pub graph_bridge_graph_refusals: u64,
    /// Whether the separately marked missing-fork observer was selected at startup.
    pub graph_missing_fork_observer_active: bool,
    /// Missing-fork records observed by the daemon (not canonical events).
    pub graph_missing_fork_events_observed: u64,
    /// Missing-fork records that passed exact-current inspection and local normalization.
    pub graph_missing_fork_candidates_normalized: u64,
    /// Kernel count of successful missing-fork observations, including ring drops.
    pub graph_missing_fork_kernel_observed: u64,
    /// Whether the separately marked single-ring exec/exit observer is active.
    pub graph_ordered_lifecycle_observer_active: bool,
    /// Exact leader exits drained from the graph source's ordered ring.
    pub graph_ordered_lifecycle_exits_observed: u64,
    /// Attachment-local, observe-only finite lifecycle work state.
    pub graph_ordered_work: GraphOrderedWorkStatus,
    /// Separately opted-in, observe-only durable-prefix experiment.
    pub graph_ordered_journal: GraphOrderedJournalStatus,
}

/// Finite journal worker health; never authorizes canonical graph ownership.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GraphOrderedJournalStatus {
    /// Whether the experimental worker accepts records.
    pub active: bool,
    /// Attachment coverage, separate from frame integrity and commit health.
    pub continuity_status: GraphJournalContinuityStatus,
    /// Confirmed records alone never authorize canonical replay.
    pub canonical_replay_eligible: bool,
    /// First reason the worker stopped, if any.
    pub stop_reason: Option<String>,
    /// Configured finite handoff queue.
    pub queue_capacity: Option<usize>,
    /// Configured maximum records per synchronized batch.
    pub batch_records: Option<usize>,
    /// Exact lifecycle records accepted by the worker queue.
    pub records_enqueued: u64,
    /// Exact lifecycle records synchronized in complete batches.
    pub records_synced: u64,
    /// Complete synchronized batches.
    pub batches_synced: u64,
    /// Fresh graph-source health reads requested after a batch sync.
    pub post_sync_health_checks: u64,
    /// Post-sync reads that failed or reported source/ring loss.
    pub post_sync_health_failures: u64,
    /// Records refused because the worker queue filled or disconnected.
    pub queue_drops: u64,
    /// Accepted records left unsynced when the worker stopped.
    pub records_abandoned: u64,
    /// Maximum observed batch append/sync plus health-confirmation duration.
    pub max_sync_ns: u64,
}

/// Coverage represented by the local experimental journal, not a promotion gate.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphJournalContinuityStatus {
    /// Journal capture was not selected for this attachment.
    #[default]
    Inactive,
    /// A fresh attachment cannot prove that no exec occurred before it started.
    AttachmentGapUnproven,
}

impl GraphJournalContinuityStatus {
    /// Stable human-readable value matching the JSON representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::AttachmentGapUnproven => "attachment_gap_unproven",
        }
    }
}

/// Finite work tracked from the opt-in ordered graph ring, never a publisher.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GraphOrderedWorkStatus {
    /// Whether the shadow work gate still accepts ordered records.
    pub active: bool,
    /// First reason this attachment stopped, or absent while healthy/inactive.
    pub stop_reason: Option<String>,
    /// Maximum simultaneous task slots for this attachment.
    pub capacity: Option<usize>,
    /// Maximum attachment-local exact-exit boundaries without eviction.
    pub boundary_capacity: Option<usize>,
    /// Task slots awaiting exact leader exit.
    pub active_tasks: usize,
    /// Exact exited generations retained against replay.
    pub retained_boundaries: usize,
    /// Ordered exec records consumed.
    pub execs: u64,
    /// Ordered leader exits consumed.
    pub exits: u64,
    /// Re-execs that replaced a prior active request.
    pub superseded: u64,
    /// Matching exact exits that released a slot.
    pub retired: u64,
    /// Exits without an exec observed in this attachment.
    pub untracked_exits: u64,
    /// Current, one-use completions admitted only inside the shadow gate.
    pub eligible_completions: u64,
    /// Stale, inactive, duplicate, or unhealthy completions refused.
    pub refused_completions: u64,
    /// Sticky health, order, or capacity failures.
    pub failures: u64,
    /// Replayed execs or exits refused after an exact exit.
    pub replay_refusals: u64,
    /// Exit-boundary capacity failures; no boundary was evicted.
    pub boundary_capacity_failures: u64,
}

/// Effective state of the opt-in host-local execution-frequency baseline.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineStatus {
    /// Whether this build implements host execution-frequency assessment.
    pub available: bool,
    /// Whether assessment is enabled for this daemon instance.
    pub active: bool,
    /// Explicit broad executable-path learning policy; false by default.
    /// Path exclusions or maintenance can still cause narrower path resolution.
    pub executable_path_history_enabled: bool,
    /// Whether mature learning state seals automatically for monitoring.
    pub auto_seal: bool,
    /// Whether learned state survives daemon restart in this build.
    pub persistence_active: bool,
    /// Whether valid retained state was loaded during daemon startup.
    pub persistence_loaded: bool,
    /// Whether retained state has changed since the last successful checkpoint.
    pub persistence_dirty: bool,
    /// Configured checkpoint interval while persistence is active.
    pub checkpoint_interval_seconds: Option<u64>,
    /// Successful atomic checkpoints completed since daemon start.
    pub checkpoints_written: u64,
    /// Failed periodic or explicit checkpoint attempts since daemon start.
    pub checkpoint_failures: u64,
    /// Assessments published to the local event stream since daemon start.
    pub assessments_published: u64,
    /// Configured exact process-command exclusions.
    pub excluded_process_commands: usize,
    /// Configured exact executable-path exclusions.
    pub excluded_executable_paths: usize,
    /// Transient exact-path maintenance-admission state.
    pub maintenance: HostBaselineMaintenanceStatus,
    /// Current bounded state, absent while the module is inactive.
    pub snapshot: Option<HostBaselineSnapshot>,
}

/// Effective transient baseline-maintenance admission state.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineMaintenanceStatus {
    /// Whether an unexpired maintenance window is active.
    pub active: bool,
    /// Whole seconds remaining, rounded up, or absent while inactive.
    pub remaining_seconds: Option<u64>,
    /// Exact executable paths authorized by the active window.
    pub allowed_executable_paths: usize,
    /// Maintenance observations admitted since the retained baseline began.
    pub admitted_observations: u64,
    /// Maintenance observations rejected atomically by baseline capacity.
    pub capacity_rejections: u64,
}

/// Operator action reflected by a maintenance-control response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineMaintenanceAction {
    /// A new transient window was started.
    Started,
    /// The active transient window was stopped.
    Stopped,
}

/// Versioned confirmation for explicit maintenance-window control.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineMaintenanceResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// Completed maintenance control action.
    pub action: HostBaselineMaintenanceAction,
    /// Effective state immediately after the action.
    pub maintenance: HostBaselineMaintenanceStatus,
}

/// Versioned stream envelope for one host-baseline assessment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineAssessmentResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// Assessment derived from the preceding canonical execution event.
    pub assessment: HostBaselineAssessment,
}

/// Versioned stream envelope for one network host-baseline assessment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostNetworkBaselineAssessmentResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// Assessment derived from the preceding canonical outbound network event.
    pub assessment: HostNetworkBaselineAssessment,
}

/// Versioned stream envelope for one filesystem host-baseline assessment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileBaselineAssessmentResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// Assessment derived from the preceding canonical filesystem event.
    pub assessment: HostFileBaselineAssessment,
}

/// Versioned response for one local host-baseline inspection page.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineInspectionResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// Deterministic inspection page and lifecycle snapshot.
    pub inspection: HostBaselineInspection,
}

/// Versioned confirmation for an explicit host-baseline reset.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineResetResponse {
    /// Local protocol schema used for this response.
    pub protocol_version: u32,
    /// State immediately before reset.
    pub before: HostBaselineSnapshot,
    /// Empty learning state immediately after reset.
    pub after: HostBaselineSnapshot,
}

/// Effective deterministic-detection state reported by the running daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionStatus {
    /// Schema version used by locally emitted security-alert records.
    pub alert_schema_version: u32,
    /// Version of the product-owned behavior taxonomy.
    pub behavior_taxonomy_version: u32,
    /// Categories currently assigned to implemented deterministic rules.
    pub behavior_categories: Vec<BehaviorCategory>,
    /// Whether this build attaches deterministic risk assessments to alerts.
    pub risk_scoring_available: bool,
    /// Version of the fixed scoring weights, or zero when unavailable.
    pub risk_score_model_version: u32,
    /// Whether this build implements download-to-execute correlation.
    pub download_to_execute_available: bool,
    /// Whether the required process, write, and successful-execution sources overlap.
    pub download_to_execute_active: bool,
    /// Maximum write-to-execution correlation interval when active.
    pub download_to_execute_window_seconds: Option<u64>,
    /// Hard state bound for retained downloaders and pending writes when active.
    pub download_to_execute_capacity: Option<usize>,
    /// Whether this build implements non-mediator real-UID-to-root detection.
    pub root_real_uid_transition_available: bool,
    /// Whether exact process and successful credential-transition sources are active.
    pub root_real_uid_transition_active: bool,
    /// Whether this build implements confirmed effective-UID-to-root detection.
    pub effective_root_transition_available: bool,
    /// Whether exact process and effective-credential sources are active.
    pub effective_root_transition_active: bool,
    /// Whether this build correlates narrow executable-memory precursors with faults.
    pub executable_memory_fault_available: bool,
    /// Whether executable-memory and process-fault sources are both active.
    pub executable_memory_fault_active: bool,
    /// Whether exact-current-executable hardening posture can annotate that rule.
    pub executable_memory_fault_image_context_active: bool,
    /// Whether successful target-side cross-process writes can annotate that rule.
    pub executable_memory_fault_process_access_context_active: bool,
    /// Whether outbound network activity can annotate that rule.
    pub executable_memory_fault_network_context_active: bool,
    /// Whether successful credential transitions can annotate that rule.
    pub executable_memory_fault_privilege_context_active: bool,
    /// Whether persistence-capable file writes can annotate that rule.
    pub executable_memory_fault_persistence_context_active: bool,
    /// Maximum executable-memory-to-fault interval when active.
    pub executable_memory_fault_window_seconds: Option<u64>,
    /// Hard state bound for retained executable-memory precursors when active.
    pub executable_memory_fault_capacity: Option<usize>,
    /// Exact-generation downloader processes currently retained.
    pub tracked_downloaders: usize,
    /// Downloader-attributed writes awaiting successful execution.
    pub pending_downloads: usize,
    /// Pending write candidates expired since startup.
    pub expired_candidates: u64,
    /// Potential evidence discarded to enforce correlation capacity.
    pub correlation_losses: u64,
    /// Exact-generation executable-memory precursors awaiting a fatal fault.
    pub tracked_executable_memory_precursors: usize,
    /// Fatal faults awaiting a delayed exact-generation memory precursor.
    pub tracked_recent_fatal_faults: usize,
    /// Executable-memory precursors expired since startup.
    pub expired_executable_memory_precursors: u64,
    /// Unmatched fatal faults expired since startup.
    pub expired_recent_fatal_faults: u64,
    /// Exploit-correlation evidence discarded to enforce capacity.
    pub executable_memory_fault_correlation_losses: u64,
    /// Exact-current-executable hardening postures retained as context.
    pub tracked_executable_image_postures: usize,
    /// Executable-image postures expired since startup.
    pub expired_executable_image_postures: u64,
    /// Image-posture or exec-boundary evidence discarded to enforce capacity.
    pub executable_image_posture_correlation_losses: u64,
    /// Successful cross-process writes retained as optional target-side context.
    pub tracked_process_access_contexts: usize,
    /// Process-access contexts expired since startup.
    pub expired_process_access_contexts: u64,
    /// Process-access context discarded to enforce correlation capacity.
    pub process_access_context_correlation_losses: u64,
    /// Outbound network records retained as same-generation context.
    pub tracked_network_contexts: usize,
    /// Network contexts expired since startup.
    pub expired_network_contexts: u64,
    /// Network context discarded to enforce correlation capacity.
    pub network_context_correlation_losses: u64,
    /// Successful privilege transitions retained as same-generation context.
    pub tracked_privilege_contexts: usize,
    /// Privilege contexts expired since startup.
    pub expired_privilege_contexts: u64,
    /// Privilege context discarded to enforce correlation capacity.
    pub privilege_context_correlation_losses: u64,
    /// Persistence-capable writes retained as same-generation context.
    pub tracked_persistence_contexts: usize,
    /// Persistence contexts expired since startup.
    pub expired_persistence_contexts: u64,
    /// Persistence context discarded to enforce correlation capacity.
    pub persistence_context_correlation_losses: u64,
}

/// Effective contextual-signal state reported by the running daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignalContextTelemetryStatus {
    /// Enabled separately from metadata inspection.
    #[serde(default)]
    pub executable_sha256: bool,
    /// Verified main image SHA-256 observations since agent startup.
    #[serde(default)]
    pub executable_digests: u64,
    /// Reasons for missing image digests, present only when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_omissions: Option<DigestOmissions>,
    /// Whether this daemon build provides the integrated context source.
    pub collector_available: bool,
    /// Whether the source is attached and processing events.
    pub collector_active: bool,
    /// Context and evidence features implemented by this daemon build.
    pub capabilities: SignalContextCapabilities,
    /// Context and evidence features currently selected by policy.
    pub effective_capture: SignalContextCaptureStatus,
    /// Canonical process-fault events accepted into the event pipeline.
    pub process_faults_normalized: u64,
    /// Context envelopes published alongside canonical signal events.
    pub contexts_published: u64,
    /// Canonical privilege events accepted into the event pipeline.
    pub privilege_events_normalized: u64,
    /// Canonical executable-memory events accepted into the event pipeline.
    pub memory_events_normalized: u64,
    /// Successful exec events submitted for main-image inspection.
    pub executable_image_candidates_observed: u64,
    /// Canonical executable-image events accepted into the event pipeline.
    pub executable_images_normalized: u64,
    /// Canonical cross-process access events accepted into the event pipeline.
    pub process_access_events_normalized: u64,
    /// Main-image candidates that could not be inspected safely.
    pub executable_image_enrichment_failures: u64,
    /// Active userspace candidate-queue capacity, or absent while inactive.
    pub executable_image_queue_capacity: Option<usize>,
    /// Main-image candidates rejected because the userspace queue was full.
    pub executable_image_queue_events_dropped: u64,
    /// Process records rejected because the shared kernel ring was full.
    pub kernel_events_dropped: u64,
    /// Selected fatal exits lacking exact process-generation attribution.
    pub attribution_losses: u64,
    /// Selected fatal exits lacking matching signal-delivery metadata.
    pub signal_correlation_losses: u64,
    /// Ordinary exits and unselected signals discarded by policy.
    pub events_filtered: u64,
    /// Privilege records rejected because their kernel ring was full.
    pub privilege_events_dropped: u64,
    /// Privilege syscall entry state that could not be correlated.
    pub privilege_correlation_failures: u64,
    /// Successful privilege changes lacking exact process attribution.
    pub privilege_attribution_losses: u64,
    /// Executable-memory or process-access records rejected by the shared ring.
    pub memory_events_dropped: u64,
    /// Executable-memory or process-access state that could not be correlated.
    pub memory_correlation_failures: u64,
}

/// Context features implemented by the integrated daemon source.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignalContextCapabilities {
    /// Selected fatal-process-signal context is supported.
    pub process_faults: bool,
    /// Successful direct credential-transition context is supported.
    pub privilege_changes: bool,
    /// Successful executable mapping and protection-change context is supported.
    pub memory_activity: bool,
    /// Main-executable ELF hardening context is supported.
    pub executable_images: bool,
    /// Successful cross-process access context is supported.
    pub process_access: bool,
}

/// Context features currently active under configuration policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignalContextCaptureStatus {
    /// Selected fatal-process-signal context is active.
    pub process_faults: bool,
    /// Successful direct credential-transition evidence is active.
    pub privilege_changes: bool,
    /// Executable mapping and protection-change context is active.
    pub memory_activity: bool,
    /// Main-executable ELF hardening context is active.
    pub executable_images: bool,
    /// Successful cross-process access context is active.
    pub process_access: bool,
}

/// Effective network state reported by the running daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkTelemetryStatus {
    /// Whether this daemon build can start its network collector.
    pub collector_available: bool,
    /// Whether the collector is currently attached and processing events.
    pub collector_active: bool,
    /// Capture features the integrated collector can enforce.
    pub capabilities: NetworkCaptureCapabilities,
    /// Capture policy actually active rather than merely configured.
    pub effective_capture: NetworkCaptureStatus,
    /// Enrichment features actually active on normalized events.
    pub active_enrichments: NetworkEnrichmentStatus,
    /// Whether any active enrichment may disclose addresses off-host.
    pub external_lookups_active: bool,
    /// Active bounded userspace queue capacity, absent when inactive.
    pub queue_capacity: Option<usize>,
    /// Active UDP suppression window, absent when UDP capture is inactive.
    pub udp_duplicate_window_seconds: Option<u64>,
    /// Network records accepted into the portable event pipeline.
    pub events_normalized: u64,
    /// Accepted inbound network records in the normalized total.
    pub inbound_events_normalized: u64,
    /// Outbound network records in the normalized total.
    pub outbound_events_normalized: u64,
    /// Network records rejected because the dedicated kernel ring was full.
    pub kernel_events_dropped: u64,
    /// Kernel socket observations whose TCP correlation state was degraded.
    pub kernel_correlation_failures: u64,
    /// Normalized records rejected because the bounded userspace queue was full.
    pub queue_events_dropped: u64,
}

/// Network capture controls supported by the integrated daemon collector.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCaptureCapabilities {
    /// Inbound accepted-connection collection is supported.
    pub inbound: bool,
    /// Outbound socket collection is supported.
    pub outbound: bool,
    /// TCP collection is supported.
    pub tcp: bool,
    /// UDP collection is supported.
    pub udp: bool,
    /// Failed-attempt collection is supported.
    pub failed_attempts: bool,
}

/// Network capture controls currently effective in the daemon.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCaptureStatus {
    /// Accepted inbound connections are being collected.
    pub inbound: bool,
    /// Outbound socket activity is being collected.
    pub outbound: bool,
    /// TCP activity is being collected.
    pub tcp: bool,
    /// UDP activity is being collected.
    pub udp: bool,
    /// Failed connection attempts are being retained.
    pub failed_attempts: bool,
}

/// Network enrichment features currently active in the daemon.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEnrichmentStatus {
    /// DNS evidence is being associated with numeric endpoints.
    pub dns_association: bool,
    /// Autonomous-system metadata is being added.
    pub asn: bool,
    /// Geographic metadata is being added.
    pub geo_ip: bool,
    /// Threat-reputation lookups are active.
    pub threat_reputation: bool,
    /// TLS metadata extraction is active.
    pub tls_metadata: bool,
    /// Destination rarity scoring is active.
    pub destination_rarity: bool,
    /// Process-to-destination baselining is active.
    pub process_destination_baseline: bool,
}

/// Effective filesystem state reported by the running daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemTelemetryStatus {
    /// Whether this daemon build provides any filesystem collector.
    pub collector_available: bool,
    /// Separately opted-in scoped file-access observations; never execution proof.
    #[serde(default)]
    pub input_access: InputAccessTelemetryStatus,
    /// Whether the configured filesystem collector is currently processing events.
    pub collector_active: bool,
    /// Filesystem operation classes implemented by the daemon collector.
    pub capabilities: FilesystemCaptureCapabilities,
    /// High-value close-write scope currently active.
    pub effective_capture: FilesystemCaptureStatus,
    /// Active bounded userspace queue capacity, absent when inactive.
    pub queue_capacity: Option<usize>,
    /// Canonical filesystem records accepted into the portable event pipeline.
    pub events_normalized: u64,
    /// Fanotify queue-overflow notifications observed by the collector.
    pub kernel_queue_overflows: u64,
    /// Kernel records whose exact paths could not be resolved.
    pub path_resolution_losses: u64,
    /// Kernel records without verified original-notification process attribution.
    pub attribution_losses: u64,
    /// Failed actor-proof categories; old aggregate-only samples can lack them.
    #[serde(default)]
    pub attribution_loss_causes: FilesystemAttributionLosses,
    /// Valid records discarded by configured path/category policy.
    pub events_filtered: u64,
    /// Canonical records rejected because the bounded userspace queue was full.
    pub queue_events_dropped: u64,
    /// Process-success records dropped before temporary-execution correlation.
    pub temporary_execution_process_events_dropped: u64,
    /// Selected executable opens that expired without a successful execution.
    pub temporary_execution_unconfirmed_candidates: u64,
    /// Selected temporary-execution records lost to correlation capacity.
    pub temporary_execution_correlation_losses: u64,
}

/// Bounded metadata-only file access, independent from automatic response authority.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct InputAccessTelemetryStatus {
    /// Explicit configuration permission.
    pub configured: bool,
    /// The directory notification source is currently running.
    pub active: bool,
    /// Number of pinned nonrecursive directory scopes; no paths are exported.
    pub directories: usize,
    /// Repeated same-generation/object/metadata accesses may be coalesced within this window.
    pub coalesce_window_seconds: u16,
    /// Canonical observations admitted by this source.
    pub events_normalized: u64,
    /// Repeats omitted by the bounded coalescer, distinct from source loss.
    pub events_coalesced: u64,
    /// Cache eviction can admit another observation sooner; prior events are retained.
    pub coalescing_evictions: u64,
    /// Kernel overflow notifications; exact omitted event count is unknown.
    pub kernel_queue_overflows: u64,
    /// Event descriptor paths/metadata unavailable.
    pub path_resolution_losses: u64,
    /// Exact process generation unavailable; no replacement process substituted.
    pub attribution_losses: u64,
    /// Failed actor-proof categories, without file paths or guessed identities.
    #[serde(default)]
    pub attribution_loss_causes: FilesystemAttributionLosses,
    /// Nonregular or out-of-scope accesses omitted by policy.
    pub events_filtered: u64,
    /// Canonical events dropped from this source's separate bounded queue.
    pub queue_events_dropped: u64,
    /// Stable collector failure reason, with no paths or private data.
    pub last_error: Option<String>,
}

/// Why selected file observations lack an attributable actor. A generation
/// failure does not establish that the actor exited or that an attack occurred.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemAttributionLosses {
    /// No valid positive PID in the kernel event metadata.
    pub missing_pid: u64,
    /// No required event pidfd was supplied.
    pub missing_pidfd: u64,
    /// Stable process birth could not be verified through the event pidfd.
    pub generation_unavailable: u64,
    /// Earlier/other aggregate-only omissions; cause unknown.
    pub unclassified: u64,
}

/// Filesystem operation classes supported by the integrated daemon collector.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemCaptureCapabilities {
    /// Completed writes with exact path and actor attribution are supported.
    pub close_write: bool,
    /// Creation of regular `.service` files in systemd unit directories is supported.
    pub service_unit_creation: bool,
    /// Executable-file creation is supported.
    pub executable_creation: bool,
    /// Executable-permission metadata changes are supported.
    pub executable_permission_change: bool,
    /// Successful execution from configured temporary paths is supported.
    pub temporary_execution: bool,
    /// Completed rename is supported.
    pub rename: bool,
    /// Deletion is supported.
    pub deletion: bool,
}

/// High-value close-write categories currently effective in the daemon.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemCaptureStatus {
    /// General system-configuration writes are selected.
    pub system_configuration_writes: bool,
    /// Service-unit writes are selected.
    pub service_unit_writes: bool,
    /// Service-unit creation is selected with the service-unit write scope.
    pub service_unit_creation: bool,
    /// Scheduled-task writes are selected.
    pub scheduled_task_writes: bool,
    /// SSH configuration writes are selected.
    pub ssh_configuration_writes: bool,
    /// Authorized-key writes are selected.
    pub authorized_keys_writes: bool,
    /// Sudoers writes are selected.
    pub sudoers_writes: bool,
    /// Shell-startup writes are selected.
    pub shell_startup_writes: bool,
    /// Privileged executable-directory writes are selected.
    pub privileged_binary_writes: bool,
    /// Number of active administrator-supplied roots.
    pub additional_watch_paths: usize,
    /// Successful execution from `/tmp`, `/var/tmp`, and `/dev/shm` is selected.
    pub temporary_execution: bool,
}

/// Result of a diagnostic alert request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestAlertResponse {
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Whether the alert was emitted rather than rate-limited.
    pub emitted: bool,
    /// Identifier of the emitted alert, or `None` when it was suppressed.
    pub alert_id: Option<String>,
    /// Diagnostic requests suppressed in their independent current window.
    pub suppressed_in_window: u64,
    /// Security alerts written to the local sink since process start.
    pub total_emitted: u64,
    /// Security alerts suppressed by rate limiting since process start.
    pub total_suppressed: u64,
}

/// Recent sanitized alerts retained only for the current agent process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecentAlertsResponse {
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// True when additional protected local persistence is disabled.
    pub process_lifetime_only: bool,
    /// True when protected local summary checkpoints are configured.
    pub persistence_enabled: bool,
    /// True when newer in-memory summaries are not yet checkpointed.
    pub persistence_dirty: bool,
    /// Failed protected-state checkpoint attempts since this agent start.
    pub checkpoint_failures: u64,
    /// Maximum number of alerts held in the in-memory ring.
    pub retention_capacity: u16,
    /// Number of older emitted alerts evicted from the ring since startup.
    pub evicted: u64,
    /// Emitted alerts returned in newest-first order.
    pub alerts: Vec<RecentAlertSummary>,
}

/// Exact process generation used for an alert-summary query.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertProcessFilter {
    /// Boot of the selected retained process; never inferred from its PID.
    pub boot_session_id: String,
    /// Generation contract. Equal numeric values from different sources differ.
    #[serde(
        default,
        skip_serializing_if = "darkaegis_events::ProcessGenerationDomain::is_legacy"
    )]
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Operating-system process ID.
    pub pid: u32,
    /// Exact nonzero process start time in source monotonic nanoseconds.
    pub start_time_monotonic_ns: u64,
}

/// One owner-authorized alert-summary page. The cursor is an exact retained
/// alert ID, not a persistent snapshot token: eviction invalidates it rather
/// than silently skipping older records.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertSummariesPageResponse {
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Exact anchor specified by the caller.
    pub requested_before: Option<String>,
    /// Requested page size.
    pub requested_limit: u16,
    /// Exact severity filter specified by the caller.
    pub requested_severity: Option<AlertSeverity>,
    /// Exact detector ID filter specified by the caller.
    pub requested_rule_id: Option<String>,
    /// Exact process generation filter specified by the caller.
    pub requested_process: Option<AlertProcessFilter>,
    /// Current number of summaries retained before filtering.
    pub retained: usize,
    /// Current number matching all requested filters, including newer records.
    pub matching_retained: usize,
    /// Summaries evicted by age or capacity since the retained history began.
    pub evicted: u64,
    /// Whether protected local summary persistence is enabled.
    pub persistence_enabled: bool,
    /// Whether newer in-memory summaries still need a checkpoint.
    pub persistence_dirty: bool,
    /// Failed protected-state checkpoints since this agent started.
    pub checkpoint_failures: u64,
    /// Summaries on this page, newest first.
    pub alerts: Vec<RecentAlertSummary>,
    /// Exact ID to pass as `before` for another page, when one exists.
    pub next_before: Option<String>,
}

/// A live, newest-first page from the opt-in local full-alert store. It is not
/// an immutable snapshot; a late backdated insert can change later pages.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoredAlertPageResponse {
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Exact cursor supplied by the caller.
    pub requested_before: Option<String>,
    /// Requested page size.
    pub requested_limit: u16,
    /// Exact severity filter supplied by the caller.
    pub requested_severity: Option<AlertSeverity>,
    /// Exact rule ID filter supplied by the caller.
    pub requested_rule_id: Option<String>,
    /// Exact process generation filter supplied by the caller.
    pub requested_process: Option<AlertProcessFilter>,
    /// Exact primary source-event ID filter supplied by the caller.
    pub requested_source_event_id: Option<String>,
    /// Validated compact summaries on this page.
    pub alerts: Vec<RecentAlertSummary>,
    /// Exact last ID for the next page, if one exists.
    pub next_before: Option<String>,
}

/// One severity band in the current read-only alert-priority view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertPriorityBand {
    /// One of the five canonical severities.
    pub severity: AlertSeverity,
    /// Non-diagnostic alerts retained in the declared scope.
    pub count: u64,
    /// Newest non-diagnostic alert in this band, if any.
    pub latest: Option<RecentAlertSummary>,
}

/// Current retained alerts, not unread alerts or a host-wide incident count.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertPriorityResponse {
    /// Protocol version that produced this snapshot.
    pub protocol_version: u32,
    /// `stored_history` or `summary_ring`.
    pub scope: String,
    /// Optional configured age limit for the source.
    pub retention_days: Option<u16>,
    /// Summary-ring eviction count; absent for stored history.
    pub evicted: Option<u64>,
    /// Retained administrator-requested diagnostic alerts, across severities.
    pub diagnostic_count: u64,
    /// Exactly five ordered severity bands.
    pub bands: Vec<AlertPriorityBand>,
}

/// A full validated alert from process memory or the separately opt-in local
/// store. Detail records are never in the optional summary checkpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertDetailResponse {
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Exact ID supplied by the local caller.
    pub requested_alert_id: String,
    /// True when served from process memory; false when read from the local store.
    pub process_lifetime_only: bool,
    /// Capacity of the in-memory detail ring.
    pub detail_capacity: u16,
    /// Validated canonical alert record with evidence IDs and risk factors.
    pub alert: SecurityAlert,
    /// Ephemeral exact-generation argv associated with the primary alert's
    /// source time. Absent when disabled, unavailable, or after restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_arguments: Option<ProcessArgumentsDetail>,
}

impl AlertDetailResponse {
    /// Refuse an invalid canonical alert or a sidecar claiming another score.
    pub fn validate(&self) -> Result<(), String> {
        self.alert
            .validate()
            .map_err(|error| format!("invalid alert: {error}"))?;
        Ok(())
    }
}

/// Explicitly inventoried local fault projection; not the canonical source event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultEvidenceMetadata {
    /// Projection format version, distinct from the source event version.
    pub schema_version: u32,
    /// Exact retained parent alert.
    pub alert_id: String,
    /// Role already assigned by the parent alert.
    pub role: AlertEvidenceRole,
    /// Original canonical fault schema version.
    pub source_schema_version: u32,
    /// Exact cited canonical fault identifier.
    pub event_id: String,
    /// Local boot that supplied the cited fault.
    pub boot_session_id: String,
    /// Wall observation and available source monotonic time.
    pub timestamp: EventTimestamp,
    /// Exact subject process generation.
    pub process: ProcessIdentity,
    /// Portable fault class.
    pub fault: ProcessFaultKind,
    /// Narrower cause when kernel evidence supports it.
    pub cause: Option<ProcessFaultCause>,
    /// Evidence strength retained from the canonical fault.
    pub evidence: EvidenceStrength,
    /// Scalar Linux signal and exit metadata; no fault address or memory.
    pub linux: LinuxProcessFaultMetadata,
    /// Exclusive logical expiry in Unix milliseconds.
    pub retain_until_unix_ms: u64,
}

/// Exact opt-in read with the requested IDs echoed for client correlation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FaultEvidenceResponse {
    /// Local control protocol version.
    pub protocol_version: u32,
    /// Alert ID supplied by the caller.
    pub requested_alert_id: String,
    /// Source-event ID supplied by the caller.
    pub requested_event_id: String,
    /// Revalidated minimized projection, not a canonical source-event body.
    pub evidence: FaultEvidenceMetadata,
}

/// Opt-in post-success argv observation; never persisted in alert records.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessArgumentsDetail {
    /// Same-hook monotonic time of the successful exec.
    pub exec_timestamp_monotonic_ns: u64,
    /// Exact successful-exec counter on the kernel task.
    pub self_exec_id: u64,
    /// Includes argv[0]; each element is captured as UTF-8 or withheld.
    pub arguments: Vec<String>,
    /// True when the kernel cap omitted a partial or later argument.
    pub truncated: bool,
}

/// Compact local alert listing; full evidence remains in the security journal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecentAlertSummary {
    /// Generation contract retained with the compact subject identity.
    #[serde(
        default,
        skip_serializing_if = "darkaegis_events::ProcessGenerationDomain::is_legacy"
    )]
    pub process_generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Canonical local alert identifier.
    pub alert_id: String,
    /// Wall-clock alert timestamp in Unix milliseconds.
    pub timestamp_unix_ms: u64,
    /// Rule severity, not a claim of malicious intent.
    pub severity: AlertSeverity,
    /// Stable detector identifier.
    pub rule_id: String,
    /// Human-readable detector name.
    pub rule_name: String,
    /// Process identifier associated with the alert.
    pub process_pid: u32,
    /// Exact process generation when observed.
    #[serde(default, with = "darkaegis_events::optional_decimal_generation")]
    pub process_start_monotonic_ns: Option<u64>,
    /// Deterministic local risk score from 0 through 100.
    pub risk_score: u8,

    /// Ephemeral exact file-activity presentation keys. Never checkpointed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_activity: Option<darkaegis_events::FileAlertActivityHint>,
    /// Sanitized explanation of the evidence match and its limits.
    pub rationale: String,
    /// Canonical source event identifier for journal correlation.
    pub source_event_id: String,
    /// True for an administrator-requested diagnostic alert.
    pub test: bool,
}

/// Successful start of a normalized live-event stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventStreamStartedResponse {
    /// Protocol schema used for subsequent frames.
    pub protocol_version: u32,
}

/// One normalized event delivered through local control IPC.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventResponse {
    /// Protocol schema used for this frame.
    pub protocol_version: u32,
    /// Versioned normalized telemetry event.
    pub event: Event,
}

/// One contextual signal envelope delivered through local control IPC.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignalContextResponse {
    /// Protocol schema used for this frame.
    pub protocol_version: u32,
    /// Context captured synchronously for the referenced canonical signal.
    pub context: SecuritySignalContext,
}

/// Per-subscriber loss notification for the bounded live-event stream.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventStreamLaggedResponse {
    /// Protocol schema used for this frame.
    pub protocol_version: u32,
    /// Number of events this subscriber missed since its previous receive.
    pub missed_events: u64,
}

/// Bounded process graph returned by the local control socket.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTreeResponse {
    /// Newest bounded selected file mutations, including explicit missing-exec evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_mutations: Vec<darkaegis_events::FileMutationEvent>,
    /// Newest bounded interpreter observations for this exact process scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interpreter_activities: Vec<darkaegis_events::InterpreterActivityEvent>,
    /// Boot scope of this running agent's graph.
    pub boot_session_id: String,
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Root PID requested by the client, or `None` for all observed roots.
    pub requested_pid: Option<u32>,
    /// Whether process-exit telemetry can establish current liveness.
    pub exit_telemetry_available: bool,
    /// Bounded graph snapshot assembled from normalized process events.
    pub graph: ProcessGraphSnapshot,
}

/// Paginated process graph returned by the local control socket.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTreePageResponse {
    /// Boot scope of this running agent's graph.
    pub boot_session_id: String,
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// Root PID requested by the client, or `None` for the whole graph.
    pub requested_pid: Option<u32>,
    /// Whether process-exit telemetry can establish current liveness.
    pub exit_telemetry_available: bool,
    /// Deterministic flat graph page.
    pub page: ProcessGraphPage,
}

/// Read-only feature extraction result for one retained process generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFeaturesResponse {
    /// Boot scope of the graph used to extract this vector.
    pub boot_session_id: String,
    /// Protocol schema used for this response.
    pub protocol_version: u32,
    /// PID supplied by the local client.
    pub requested_pid: u32,
    /// Ordered, versioned, metadata-only feature vector.
    pub vector: ProcessFeatureVector,
}

/// High-level agent lifecycle state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    /// Agent has initialized and is serving local requests.
    Running,
    /// Agent has started graceful shutdown.
    Stopping,
}

/// Machine-readable local-control failure.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorResponse {
    /// Stable error category.
    pub code: String,
    /// Human-readable diagnostic without sensitive event contents.
    pub message: String,
}
