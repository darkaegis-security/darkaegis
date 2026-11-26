//! Bounded, platform-neutral process and activity graph construction.

mod binary_digest_history;
mod host_baseline;
mod library_baseline;

pub use binary_digest_history::{
    BINARY_DIGEST_HISTORY_STATE_SCHEMA_VERSION, BinaryDigestAdmission, BinaryDigestAssessment,
    BinaryDigestClass, BinaryDigestHistory, BinaryDigestHistoryPhase, BinaryDigestHistoryState,
    BinaryDigestLearningStatus, MAX_BINARY_DIGEST_HISTORY_ENTRIES,
};

pub use host_baseline::{
    DEFAULT_HOST_BASELINE_INSPECTION_ENTRIES, HOST_BASELINE_STATE_SCHEMA_VERSION, HostBaseline,
    HostBaselineAssessment, HostBaselineDimension, HostBaselineExpectation,
    HostBaselineFrequencyAssessment, HostBaselineFrequencyClass, HostBaselineInputDisposition,
    HostBaselineInspection, HostBaselineInspectionEntry, HostBaselineLearningStatus,
    HostBaselineMaturity, HostBaselinePhase, HostBaselineSnapshot, HostBaselineState,
    HostBaselineStateError, HostFileBaselineAssessment, HostNetworkBaselineAssessment,
    MAX_HOST_BASELINE_INSPECTION_ENTRIES, MAX_HOST_BASELINE_INSPECTION_KEY_BYTES,
};

pub use library_baseline::{
    LibraryBaseline, LibraryBaselineAssessment, LibraryBaselineFeature,
    LibraryBaselineLearningStatus, LibraryBaselineMaturity, LibraryBaselinePhase,
    LibraryBaselineSnapshot, LibraryExpectation,
};

use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use darkaegis_events::{
    CredentialIdentity, ElfRelroStatus, ElfStackPolicy, Event, EventTimestamp, ExecutableBacking,
    ExecutableImageEvent, ExecutableImageRole, FileActivityEvent, FileActivityPlatformMetadata,
    FileObjectType, FileOperation, FilePath, LinuxProcessAccessMechanism, MemoryActivityEvent,
    MemoryBacking, MemoryOperation, NetworkConnectEvent, NetworkConnectionOutcome,
    NetworkDirection, NetworkEndpoint, NetworkFlowEvent, NetworkTransportProtocol, OperatingSystem,
    PrivilegeChangeEvent, PrivilegeEventKind, PrivilegeMechanism, PrivilegeOutcome,
    ProcessAccessEvent, ProcessAccessPlatformMetadata, ProcessExecEvent, ProcessExitEvent,
    ProcessFaultCause, ProcessFaultEvent, ProcessFaultKind, ProcessIdentity, RuntimeStackState,
    UserIdentity,
};
use serde::{Deserialize, Serialize};

/// Default maximum number of observed or placeholder process nodes retained.
pub const DEFAULT_MAX_PROCESS_GRAPH_NODES: usize = 4_096;

/// Default maximum number of nodes returned by one local tree query.
///
/// Sixteen canonical command and user fields remain below the 64 KiB local IPC
/// frame limit even at their maximum UTF-8 sizes and JSON escaping overhead.
pub const DEFAULT_MAX_PROCESS_TREE_NODES: usize = 16;

/// Hard node limit for one explicit process-graph page.
///
/// Page responses retain the same conservative IPC sizing boundary as the
/// legacy hierarchical snapshot. Larger graphs are retrieved with successive
/// offsets rather than by increasing one response without limit.
pub const MAX_PROCESS_TREE_PAGE_NODES: usize = DEFAULT_MAX_PROCESS_TREE_NODES;

/// Maximum recent network observations retained on one process node.
pub const DEFAULT_MAX_CONNECTIONS_PER_PROCESS: usize = 16;

/// Maximum network observations returned across one process-tree response.
pub const DEFAULT_MAX_PROCESS_TREE_CONNECTIONS: usize = 32;

/// Maximum recent filesystem observations retained on one process node.
pub const DEFAULT_MAX_FILE_ACTIVITIES_PER_PROCESS: usize = 16;

/// Maximum filesystem observations retained across the complete graph.
pub const DEFAULT_MAX_RETAINED_FILE_ACTIVITIES: usize = 4_096;

/// Approximate heap-byte budget for paths and identifiers in retained file evidence.
pub const DEFAULT_MAX_RETAINED_FILE_ACTIVITY_BYTES: usize = 16 * 1_024 * 1_024;

/// Maximum filesystem observations returned across one process-tree response.
pub const DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITIES: usize = 16;

/// Encoded path and identifier budget for filesystem evidence in one response.
pub const DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITY_BYTES: usize = 12 * 1_024;

/// Maximum exit identities retained to reconcile cross-collector reordering.
pub const DEFAULT_MAX_RECENT_PROCESS_EXITS: usize = 4_096;

/// Maximum privilege observations retained on one process node.
pub const DEFAULT_MAX_PRIVILEGE_ACTIVITIES_PER_PROCESS: usize = 16;

/// Default maximum ancestor depth included with one security signal.
pub const DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS: usize = 8;

/// Current schema version of [`SecuritySignalContext`].
pub const SECURITY_SIGNAL_CONTEXT_SCHEMA_VERSION: u32 = 1;

/// Network evidence retained on a process node without duplicating host data.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessConnection {
    /// User-space and source timestamps from the normalized network event.
    pub timestamp: EventTimestamp,
    /// Transport protocol observed at the socket boundary.
    pub protocol: NetworkTransportProtocol,
    /// Packet-flow source endpoint when the collector could determine it.
    pub source: Option<NetworkEndpoint>,
    /// Packet-flow destination endpoint.
    pub destination: NetworkEndpoint,
    /// Direction of traffic relative to the monitored host.
    pub direction: NetworkDirection,
    /// Completion result known to the collector.
    pub outcome: NetworkConnectionOutcome,
    /// Exact socket close summary when both canonical records were retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<ProcessFlowSummary>,
}

/// Kernel TCP counters and elapsed time linked to one exact connection event.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFlowSummary {
    /// Wall-clock and monotonic close observation.
    pub timestamp: EventTimestamp,
    /// Elapsed time from establishment or acceptance to close.
    pub duration_ns: u64,
    /// Locally sent TCP bytes acknowledged by the remote stack.
    pub tcp_bytes_acked: u64,
    /// Bytes received by the local TCP stack.
    pub tcp_bytes_received: u64,
}

impl From<&NetworkConnectEvent> for ProcessConnection {
    fn from(event: &NetworkConnectEvent) -> Self {
        Self {
            timestamp: event.timestamp,
            protocol: event.protocol,
            source: event.source,
            destination: event.destination,
            direction: event.direction,
            outcome: event.outcome,
            flow: None,
        }
    }
}

/// Analysis of the connection observations present in a bounded graph response.
/// Counts and peer rankings describe only `connections`, never unseen traffic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkConnectionProfile {
    /// Number of connection records included in this analysis.
    pub sampled: usize,
    /// Total graph observations for the process generation, including omitted records.
    pub observed_total: u64,
    /// Inbound records in the sample.
    pub inbound: usize,
    /// Outbound records in the sample.
    pub outbound: usize,
    /// Successful results in the sample.
    pub succeeded: usize,
    /// Failed results in the sample.
    pub failed: usize,
    /// Result-unknown attempts in the sample.
    pub unknown_outcome: usize,
    /// Records with no observed remote endpoint.
    pub unknown_remote: usize,
    /// Unique remote IP addresses in the sample.
    pub distinct_remote_addresses: usize,
    /// Unique remote address, port, and IPv6 scope combinations in the sample.
    pub distinct_remote_endpoints: usize,
    /// Most frequent remote endpoints in this sample, sorted by count then address.
    pub top_remote_endpoints: Vec<(NetworkEndpoint, usize)>,
}

/// Summarizes retained, process-attributed network evidence without inventing
/// DNS names, bytes, duration, or activity outside the returned sample.
pub fn profile_network_connections(
    connections: &[ProcessConnection],
    observed_total: u64,
) -> NetworkConnectionProfile {
    let mut endpoints = HashMap::<(std::net::IpAddr, u16, Option<u32>), usize>::new();
    let mut addresses = HashSet::<std::net::IpAddr>::new();
    let mut result = NetworkConnectionProfile {
        sampled: connections.len(),
        observed_total,
        inbound: 0,
        outbound: 0,
        succeeded: 0,
        failed: 0,
        unknown_outcome: 0,
        unknown_remote: 0,
        distinct_remote_addresses: 0,
        distinct_remote_endpoints: 0,
        top_remote_endpoints: Vec::new(),
    };
    for connection in connections {
        match connection.direction {
            NetworkDirection::Inbound => result.inbound += 1,
            NetworkDirection::Outbound => result.outbound += 1,
        }
        match connection.outcome {
            NetworkConnectionOutcome::Succeeded => result.succeeded += 1,
            NetworkConnectionOutcome::Failed => result.failed += 1,
            NetworkConnectionOutcome::Unknown => result.unknown_outcome += 1,
        }
        let remote = match connection.direction {
            NetworkDirection::Inbound => connection.source,
            NetworkDirection::Outbound => Some(connection.destination),
        };
        if let Some(remote) = remote {
            addresses.insert(remote.address);
            *endpoints
                .entry((remote.address, remote.port, remote.ipv6_scope_id))
                .or_default() += 1;
        } else {
            result.unknown_remote += 1;
        }
    }
    result.distinct_remote_addresses = addresses.len();
    result.distinct_remote_endpoints = endpoints.len();
    let mut ranked: Vec<_> = endpoints
        .into_iter()
        .map(|((address, port, ipv6_scope_id), count)| {
            (
                NetworkEndpoint {
                    address,
                    port,
                    ipv6_scope_id,
                },
                count,
            )
        })
        .collect();
    ranked.sort_by(|(a, ac), (b, bc)| {
        bc.cmp(ac).then_with(|| {
            (a.address, a.port, a.ipv6_scope_id).cmp(&(b.address, b.port, b.ipv6_scope_id))
        })
    });
    ranked.truncate(5);
    result.top_remote_endpoints = ranked;
    result
}

/// Internal graph evidence linking a retained connection to its canonical event.
/// The event ID is not added to the schema-1 signal-context wire format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessNetworkEvidence {
    /// Canonical network event identifier.
    pub event_id: String,
    /// Connection fields retained in the process graph.
    pub connection: ProcessConnection,
}

/// Bounded filesystem evidence retained on a process node without host duplication.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFileActivity {
    /// Identifier of the canonical event that supplied this evidence.
    pub event_id: String,
    /// User-space and source timestamps from the normalized filesystem event.
    pub timestamp: EventTimestamp,
    /// Portable operation observed by the collector.
    pub operation: FileOperation,
    /// Exact path affected by the operation.
    pub path: FilePath,
    /// Exact prior path for a completed rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_path: Option<FilePath>,
    /// Kind of filesystem object affected when known.
    pub object_type: FileObjectType,
    /// Optional platform object identity and mode evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<FileActivityPlatformMetadata>,
}

impl From<&FileActivityEvent> for ProcessFileActivity {
    fn from(event: &FileActivityEvent) -> Self {
        Self {
            event_id: event.event_id.clone(),
            timestamp: event.timestamp,
            operation: event.operation,
            path: event.path.clone(),
            previous_path: event.previous_path.clone(),
            object_type: event.object_type,
            platform: event.platform.clone(),
        }
    }
}

/// Bounded privilege evidence retained on a process node without host duplication.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessPrivilegeActivity {
    /// Identifier of the canonical privilege event supplying this evidence.
    pub event_id: String,
    /// User-space and source timestamps from the normalized privilege event.
    pub timestamp: EventTimestamp,
    /// Whether the event was an attempt or a confirmed credential transition.
    pub event_kind: PrivilegeEventKind,
    /// Portable privilege mechanism.
    pub mechanism: PrivilegeMechanism,
    /// Bounded platform-specific mechanism detail when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism_detail: Option<String>,
    /// Credential state held before the operation.
    pub requesting_identity: CredentialIdentity,
    /// Requested or resulting credential state when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_identity: Option<CredentialIdentity>,
    /// Outcome known to the privilege source.
    pub outcome: PrivilegeOutcome,
    /// Whether the operation had an associated terminal, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty_present: Option<bool>,
}

impl From<&PrivilegeChangeEvent> for ProcessPrivilegeActivity {
    fn from(event: &PrivilegeChangeEvent) -> Self {
        Self {
            event_id: event.event_id.clone(),
            timestamp: event.timestamp,
            event_kind: event.event_kind,
            mechanism: event.mechanism,
            mechanism_detail: event.mechanism_detail.clone(),
            requesting_identity: event.requesting_identity.clone(),
            target_identity: event.target_identity.clone(),
            outcome: event.outcome,
            tty_present: event.tty_present,
        }
    }
}

/// Phase 8A event families that require process and activity context.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySignalKind {
    /// Bounded main-executable hardening metadata.
    ExecutableImage,
    /// Selected fatal process termination.
    ProcessFault,
    /// Executable-memory or loaded-library activity.
    MemoryActivity,
    /// Successful cross-process access.
    ProcessAccess,
}

impl Display for SecuritySignalKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ExecutableImage => "executable_image",
            Self::ProcessFault => "process_fault",
            Self::MemoryActivity => "memory_activity",
            Self::ProcessAccess => "process_access",
        })
    }
}

/// Whether retained graph state can be bound to the signal's exact process generation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessContextAvailability {
    /// Retained graph state matches the signal's PID and monotonic start time.
    Available,
    /// No node with the requested PID is retained.
    ProcessNotObserved,
    /// The PID is retained for a different known process generation.
    GenerationMismatch,
    /// Either the signal or retained node lacks a monotonic process start time.
    GenerationUnavailable,
}

/// Why ancestry traversal stopped.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AncestryTermination {
    /// The platform established that the retained process is an ancestry root.
    Root,
    /// The configured ancestor-response limit was reached.
    BoundReached,
    /// A referenced parent PID was not retained.
    ParentNotObserved,
    /// A retained parent PID belongs to a different known generation.
    GenerationMismatch,
    /// A parent reference or retained node lacks exact generation identity.
    GenerationUnavailable,
    /// Malformed retained relationships formed a cycle.
    CycleDetected,
    /// Subject context was unavailable, so traversal did not start.
    SubjectUnavailable,
}

/// Identity and execution metadata for a process in a signal context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextProcessIdentity {
    /// Exact retained process generation.
    pub process: ProcessIdentity,
    /// Exact retained parent generation when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessIdentity>,
    /// Most recently observed executable command label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// User and primary group observed at the most recent execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_user: Option<UserIdentity>,
    /// Latest confirmed credential-transition target, when one was observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_credentials: Option<CredentialIdentity>,
    /// Whether the current command label names a recognized privilege mediator.
    pub privilege_mediator: bool,
}

/// Main-executable path and selected ELF posture for the latest exact execution.
///
/// This auxiliary query input is not added to signal-context or tree wire
/// output. Retention is one path/event ID, four posture primitives and an
/// optional backing enum per node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessExecutableEvidence {
    /// Exact process generation established by the canonical image event.
    pub process: ProcessIdentity,
    /// Canonical executable-image event supporting the path.
    pub event_id: String,
    /// Lossless path of the pinned executable, not its invocation alias.
    pub path: FilePath,
    /// Selected ELF posture from this same pinned main image, without CFI arrays.
    pub hardening: Option<ProcessElfHardeningEvidence>,
    /// Optional validated backing of this same image, never mapping evidence.
    pub backing: Option<darkaegis_events::ExecutableImageBacking>,
}

/// Successful current main-executable memfd proof; not a mapping observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMemfdExecutableEvidence {
    /// Exact generation established by the canonical exec.
    pub process: ProcessIdentity,
    /// Identifier of that successful exec, without a descriptor or path.
    pub event_id: String,
    /// Exec time for same-generation latest-execution matching.
    pub source_monotonic_ns: u64,
}

/// Latest retained successful credential target within one exact execution.
/// This query-only projection adds no node cache or serialized graph field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessPrivilegeTargetEvidence {
    /// Exact generation established by the canonical transition.
    pub process: ProcessIdentity,
    /// Canonical credential-transition identifier.
    pub event_id: String,
    /// Kernel timestamp of the transition.
    pub source_monotonic_ns: u64,
    /// Kernel timestamp of this node's latest canonical execution.
    pub exec_source_monotonic_ns: u64,
    /// Explicit effective target user, otherwise the real/primary target user.
    /// Kept only in this local query input, never copied into the feature vector.
    pub target_user_id: String,
}

/// Small selected hardening snapshot; declarations and runtime observations differ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessElfHardeningEvidence {
    /// Main image was ET_DYN rather than ET_EXEC; not proof of active ASLR.
    pub position_independent: bool,
    /// Program-header stack declaration, including explicit absence.
    pub stack_policy: ElfStackPolicy,
    /// Main stack executability observed at image-inspection time.
    pub runtime_stack: RuntimeStackState,
    /// Program/dynamic header RELRO metadata; not runtime page enforcement.
    pub relro: ElfRelroStatus,
}

/// A selected canonical memory-operation reference; no address or contents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMemoryFeatureSource {
    /// Canonical memory event supporting one observed predicate.
    pub event_id: String,
    /// Kernel operation time used only to choose sources deterministically.
    pub source_monotonic_ns: u64,
}

/// Closed feature categories for a retained cross-process access mechanism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessAccessFeatureMechanism {
    /// A successful ptrace operation; not necessarily a memory write.
    Ptrace,
    /// A positive-byte process_vm_writev operation against another process.
    ProcessVmWritev,
    /// A positive-byte write through another process's proc-memory descriptor.
    ProcMem,
}

/// Latest canonical access performed by the actor after its latest exact exec.
/// No target identity, request number, address, buffer, or contents are copied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessAccessFeatureEvidence {
    /// Exact actor generation, not the process targeted by the operation.
    pub process: ProcessIdentity,
    /// Successful cross-process operation's canonical source identifier.
    pub event_id: String,
    /// Monotonic operation time used for deterministic selection and re-exec.
    pub source_monotonic_ns: u64,
    /// Explicit mechanism, if supported platform metadata was retained.
    pub mechanism: Option<ProcessAccessFeatureMechanism>,
}

/// One canonical fault reference; no crash address, registers, or contents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessFaultFeatureSource {
    /// Canonical selected-fatal-fault identifier.
    pub event_id: String,
    /// Source time used for exact-exec windows and deterministic ordering.
    pub source_monotonic_ns: u64,
}

/// Two independent positive-proof slots for the latest retained exact exec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessFaultFeatureEvidence {
    /// Exact fork-time identity, not a PID-only attribution.
    pub process: ProcessIdentity,
    /// Latest validated selected fatal fault.
    pub selected_fatal_fault: Option<ProcessFaultFeatureSource>,
    /// Latest validated fault with explicit control-protection cause.
    pub control_protection_fault: Option<ProcessFaultFeatureSource>,
}

impl ProcessFaultFeatureEvidence {
    fn retain_after_exec(&mut self, exec: u64) -> bool {
        for slot in [
            &mut self.selected_fatal_fault,
            &mut self.control_protection_fault,
        ] {
            if slot
                .as_ref()
                .is_some_and(|source| source.source_monotonic_ns < exec)
            {
                *slot = None;
            }
        }
        self.selected_fatal_fault.is_some() || self.control_protection_fault.is_some()
    }
}

/// Five fixed positive-evidence slots for the latest exact execution.
/// Absence is not proof that a process lacks executable mappings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMemoryFeatureEvidence {
    /// Fork-time identity retained across exec, with prior-exec proofs discarded.
    pub process: ProcessIdentity,
    /// Successful executable operation explicitly backed by anonymous memory.
    pub anonymous_executable: Option<ProcessMemoryFeatureSource>,
    /// Successful operation explicitly requested writable and executable memory.
    pub writable_executable: Option<ProcessMemoryFeatureSource>,
    /// Exact previous writable/non-executable protection changed to executable.
    pub writable_to_executable: Option<ProcessMemoryFeatureSource>,
    /// Successful executable mapping explicitly classified as memfd-backed.
    pub memfd_executable_mapping: Option<ProcessMemoryFeatureSource>,
    /// Successful executable mapping explicitly classified as deleted-file-backed.
    pub deleted_file_executable_mapping: Option<ProcessMemoryFeatureSource>,
}

impl ProcessMemoryFeatureEvidence {
    fn retain_after_exec(&mut self, exec: u64) -> bool {
        for slot in [
            &mut self.anonymous_executable,
            &mut self.writable_executable,
            &mut self.writable_to_executable,
            &mut self.memfd_executable_mapping,
            &mut self.deleted_file_executable_mapping,
        ] {
            if slot
                .as_ref()
                .is_some_and(|source| source.source_monotonic_ns < exec)
            {
                *slot = None;
            }
        }
        self.anonymous_executable.is_some()
            || self.writable_executable.is_some()
            || self.writable_to_executable.is_some()
            || self.memfd_executable_mapping.is_some()
            || self.deleted_file_executable_mapping.is_some()
    }
}

/// Canonical exit evidence for a still-retained exact process generation.
/// This auxiliary input is not added to tree or signal-context wire output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessLifetimeEvidence {
    /// Exact generation whose fork timestamp supplies the start boundary.
    pub process: ProcessIdentity,
    /// Canonical exit event establishing termination.
    pub exit_event_id: String,
    /// Kernel monotonic exit timestamp; never a wall clock or query time.
    pub exit_source_monotonic_ns: u64,
}

/// Exact-generation process and activity evidence accompanying one security signal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessSignalContext {
    /// Process identity requested by the signal.
    pub requested_process: ProcessIdentity,
    /// Whether exact retained context was available.
    pub availability: ProcessContextAvailability,
    /// Subject identity metadata, present only for an exact-generation match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ContextProcessIdentity>,
    /// Nearest-to-farthest exact ancestors, bounded by the caller's limit.
    pub ancestry: Vec<ContextProcessIdentity>,
    /// Explicit reason ancestry traversal stopped.
    pub ancestry_termination: AncestryTermination,
    /// Total privilege events observed for the retained process generation.
    pub privilege_activities_observed: u64,
    /// Bounded retained privilege evidence.
    pub privilege_activities: Vec<ProcessPrivilegeActivity>,
    /// Whether older privilege evidence was omitted by retention.
    pub privilege_activities_truncated: bool,
    /// Total network events observed for the retained process generation.
    pub network_connections_observed: u64,
    /// Bounded retained network evidence.
    pub connections: Vec<ProcessConnection>,
    /// Whether older network evidence was omitted by retention.
    pub connections_truncated: bool,
    /// Total file events observed for the retained process generation.
    pub file_activities_observed: u64,
    /// Bounded retained file evidence.
    pub file_activities: Vec<ProcessFileActivity>,
    /// Whether older file evidence was omitted by retention.
    pub file_activities_truncated: bool,
}

/// Bounded contextual view captured when a Phase 8A signal reaches detection.
///
/// The canonical signal remains immutable. This envelope records only graph
/// evidence already retained when [`ProcessGraph::contextualize_signal`] is
/// called, so callers should contextualize synchronously before later events
/// can change the graph.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySignalContext {
    /// Version controlling this context-envelope shape.
    pub schema_version: u32,
    /// Identifier of the canonical event being contextualized.
    pub signal_event_id: String,
    /// Canonical event family.
    pub signal_kind: SecuritySignalKind,
    /// Timestamp carried by the canonical signal.
    pub signal_timestamp: EventTimestamp,
    /// Process responsible for or terminated by the signal.
    pub subject: ProcessSignalContext,
    /// Target process context for cross-process access signals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ProcessSignalContext>,
}

/// One bounded node in a process-tree query result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessCreationObservation {
    /// Retained observation and source clocks.
    pub timestamp: EventTimestamp,
    /// Kernel task that created the new group.
    pub parent_task_id: u32,
}

/// One bounded node in a process-tree query result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTreeNode {
    /// Verified process-group creation; legacy fork events may denote threads
    /// and do not acquire this proof. Absence remains unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation: Option<ProcessCreationObservation>,
    /// Operating-system process identifier.
    pub pid: u32,
    /// Source contract for this process generation; omitted legacy summaries
    /// retain their historical interpretation.
    #[serde(
        default,
        skip_serializing_if = "darkaegis_events::ProcessGenerationDomain::is_legacy"
    )]
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Monotonic fork time used with PID as the process identity.
    #[serde(default, with = "darkaegis_events::optional_decimal_generation")]
    pub start_time_monotonic_ns: Option<u64>,
    /// Parent PID observed at fork time, when available.
    pub parent_pid: Option<u32>,
    /// Explicit parent source contract; absence means legacy when a parent is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_generation_domain: Option<darkaegis_events::ProcessGenerationDomain>,
    /// Parent monotonic fork time when available.
    #[serde(default, with = "darkaegis_events::optional_decimal_generation")]
    pub parent_start_time_monotonic_ns: Option<u64>,
    /// Most recently observed executable command label.
    pub command: Option<String>,
    /// Platform-format user identifier from the most recent execution.
    pub user_id: Option<String>,
    /// User-space Unix observation time of the most recent execution.
    pub last_exec_observed_unix_ns: Option<u64>,
    /// Source monotonic time of the most recent execution, when available.
    pub last_exec_source_monotonic_ns: Option<u64>,
    /// User-space observation time of a matching process exit, when retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_observed_unix_ns: Option<u64>,
    /// Source monotonic time of the matching process exit, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_source_monotonic_ns: Option<u64>,
    /// Total network observations attached during this node's retained lifetime.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_connections_observed: u64,
    /// Bounded recent network observations for this process generation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<ProcessConnection>,
    /// Whether older connection evidence was omitted by retention or response limits.
    #[serde(default, skip_serializing_if = "is_false")]
    pub connections_truncated: bool,
    /// Total filesystem observations attached during this node's retained lifetime.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub file_activities_observed: u64,
    /// Bounded recent filesystem observations for this process generation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_activities: Vec<ProcessFileActivity>,
    /// Whether older filesystem evidence was omitted by retention or response limits.
    #[serde(default, skip_serializing_if = "is_false")]
    pub file_activities_truncated: bool,
    /// Observed children included within this bounded result.
    pub children: Vec<Self>,
}

/// Bounded snapshot produced from the retained process graph.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessGraphSnapshot {
    /// Total nodes currently retained, including unobserved parent placeholders.
    pub retained_nodes: usize,
    /// Hard node limit applied to the retained graph.
    pub max_retained_nodes: usize,
    /// Nodes included in this response.
    pub returned_nodes: usize,
    /// Whether nodes or connection evidence were omitted by bounds or cycle handling.
    pub truncated: bool,
    /// Tree roots included in this response.
    pub roots: Vec<ProcessTreeNode>,
}

/// One deterministic flat page from the retained process graph.
///
/// Nodes are ordered by PID. Their exact parent identity preserves graph
/// relationships across page boundaries; `children` is empty because the page
/// is flat rather than a partial hierarchy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessGraphPage {
    /// Total nodes currently retained in the complete graph.
    pub retained_nodes: usize,
    /// Hard node limit applied to the retained graph.
    pub max_retained_nodes: usize,
    /// Nodes in the requested whole-graph or rooted scope before pagination.
    pub scoped_nodes: usize,
    /// Zero-based offset applied to the deterministic PID ordering.
    pub offset: usize,
    /// Nodes included in this response.
    pub returned_nodes: usize,
    /// Offset for the next page, or absent when this page completes the scope.
    pub next_offset: Option<usize>,
    /// Whether retained network or filesystem evidence was omitted by response limits.
    pub evidence_truncated: bool,
    /// Flat process records for this page. Every node has an empty `children` array.
    pub nodes: Vec<ProcessTreeNode>,
}

/// Exact retained evidence for one observed process execution.
///
/// This deliberately exposes only canonical identity, command, and source
/// event ID so detection can cite ancestry without depending on graph storage
/// internals or platform collector records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessExecutionEvidence {
    /// Exact process generation associated with the execution.
    pub process: ProcessIdentity,
    /// Canonical execution event that supplied this evidence.
    pub event_id: String,
    /// Portable executable command label from that event.
    pub command: String,
}

/// Error returned for a process-tree query the graph cannot satisfy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessGraphError {
    /// The requested PID has not been observed or referenced as a parent.
    ProcessNotObserved(u32),
    /// The PID is retained only as a placeholder without an exact generation.
    ProcessGenerationUnavailable(u32),
}

impl Display for ProcessGraphError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessNotObserved(pid) => write!(formatter, "process {pid} was not observed"),
            Self::ProcessGenerationUnavailable(pid) => {
                write!(formatter, "process {pid} has no retained exact generation")
            }
        }
    }
}

impl Error for ProcessGraphError {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredProcessNode {
    creation: Option<ProcessCreationObservation>,
    process: ProcessIdentity,
    parent: Option<ProcessIdentity>,
    confirmed_root: bool,
    command: Option<String>,
    user_id: Option<String>,
    primary_group_id: Option<String>,
    confirmed_credentials: Option<CredentialIdentity>,
    last_exec_event_id: Option<String>,
    last_exec_observed_unix_ns: Option<u64>,
    last_exec_source_monotonic_ns: Option<u64>,
    executable_evidence: Option<ProcessExecutableEvidence>,
    memfd_executable_evidence: Option<ProcessMemfdExecutableEvidence>,
    memory_feature_evidence: Option<ProcessMemoryFeatureEvidence>,
    access_feature_evidence: Option<ProcessAccessFeatureEvidence>,
    fault_feature_evidence: Option<ProcessFaultFeatureEvidence>,
    exit_observed_unix_ns: Option<u64>,
    exit_source_monotonic_ns: Option<u64>,
    exit_event_id: Option<String>,
    privilege_activities_observed: u64,
    privilege_activities: VecDeque<ProcessPrivilegeActivity>,
    network_connections_observed: u64,
    connections: VecDeque<ProcessNetworkEvidence>,
    file_activities_observed: u64,
    file_activities: VecDeque<StoredFileActivity>,
    observation_sequence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredFileActivity {
    sequence: u64,
    retained_bytes: usize,
    activity: ProcessFileActivity,
}

/// Read-only child exec proof; no fork-only or cumulative spawn claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessExecutedChildEvidence {
    /// Child's exact fork-time identity.
    pub process: ProcessIdentity,
    /// Exact parent generation recorded by its canonical execution.
    pub parent: ProcessIdentity,
    /// Latest retained canonical successful child execution.
    pub event_id: String,
    /// Monotonic time of that execution.
    pub source_monotonic_ns: u64,
}

/// Snapshot of direct executed children in the current retained graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessExecutedChildrenEvidence {
    /// Exact queried parent generation.
    pub process: ProcessIdentity,
    /// Child proofs in deterministic PID/generation order.
    pub children: Vec<ProcessExecutedChildEvidence>,
    /// More children exist than the caller's source-reference budget.
    pub truncated: bool,
}

/// Bounded process graph built exclusively from normalized events.
pub struct ProcessGraph {
    host: Option<darkaegis_events::HostIdentity>,
    scope_refusals: u64,
    nodes: HashMap<u32, StoredProcessNode>,
    // Process and network collectors use separate kernel rings, so their
    // userspace delivery order is not authoritative. These bounded markers
    // let a late network record recover the exit state of its exact generation.
    recent_exits: HashMap<u32, RecentProcessExit>,
    // Bounded observational context only; never used by live/execution proof APIs.
    retired_file_executions: HashMap<u32, darkaegis_events::AlertObservedExecution>,
    retain_file_executions: bool,
    recent_exit_order: VecDeque<(u32, u64)>,
    max_nodes: usize,
    max_privilege_activities_per_process: usize,
    max_connections_per_process: usize,
    max_file_activities_per_process: usize,
    max_retained_file_activities: usize,
    max_retained_file_activity_bytes: usize,
    retained_file_activities: usize,
    retained_file_activity_bytes: usize,
    file_activity_order: VecDeque<(u32, u64)>,
    observation_sequence: u64,
}

impl Default for ProcessGraph {
    fn default() -> Self {
        Self::with_max_nodes(DEFAULT_MAX_PROCESS_GRAPH_NODES)
    }
}

impl ProcessGraph {
    /// Creates a graph with a hard retention bound of at least one node.
    pub fn with_max_nodes(max_nodes: usize) -> Self {
        Self::with_limits(max_nodes, DEFAULT_MAX_CONNECTIONS_PER_PROCESS)
    }

    /// Creates a graph with explicit non-zero process and per-process connection bounds.
    pub fn with_limits(max_nodes: usize, max_connections_per_process: usize) -> Self {
        Self::with_activity_limits(
            max_nodes,
            max_connections_per_process,
            DEFAULT_MAX_FILE_ACTIVITIES_PER_PROCESS,
            DEFAULT_MAX_RETAINED_FILE_ACTIVITIES,
            DEFAULT_MAX_RETAINED_FILE_ACTIVITY_BYTES,
        )
    }

    /// Creates a graph with explicit non-zero process, network, and file bounds.
    pub fn with_activity_limits(
        max_nodes: usize,
        max_connections_per_process: usize,
        max_file_activities_per_process: usize,
        max_retained_file_activities: usize,
        max_retained_file_activity_bytes: usize,
    ) -> Self {
        Self {
            host: None,
            scope_refusals: 0,
            nodes: HashMap::new(),
            recent_exits: HashMap::new(),
            retired_file_executions: HashMap::new(),
            retain_file_executions: false,
            recent_exit_order: VecDeque::new(),
            max_nodes: max_nodes.max(1),
            max_privilege_activities_per_process: DEFAULT_MAX_PRIVILEGE_ACTIVITIES_PER_PROCESS,
            max_connections_per_process: max_connections_per_process.max(1),
            max_file_activities_per_process: max_file_activities_per_process.max(1),
            max_retained_file_activities: max_retained_file_activities.max(1),
            max_retained_file_activity_bytes: max_retained_file_activity_bytes.max(1),
            retained_file_activities: 0,
            retained_file_activity_bytes: 0,
            file_activity_order: VecDeque::new(),
            observation_sequence: 0,
        }
    }

    /// Retain bounded execution observations for opted-in delayed file context.
    /// This is in-memory investigation context and never live control proof.
    /// Disabling immediately clears cached execution/user/image observations.
    pub fn retain_recent_file_executions(&mut self, enabled: bool) {
        self.retain_file_executions = enabled;
        if !enabled {
            self.retired_file_executions.clear();
        }
    }

    /// Applies one normalized event to the graph.
    pub fn observe(&mut self, event: &Event) {
        if self.host.as_ref().is_some_and(|host| host != event.host()) {
            self.scope_refusals = self.scope_refusals.saturating_add(1);
            return;
        }
        if self.host.is_none() {
            self.host = Some(event.host().clone());
        }
        match event {
            Event::ProcessFork(event) => self.observe_process_fork(event),
            Event::ProcessExec(event) => self.observe_process_exec(event),
            Event::ProcessExit(event) => self.observe_process_exit(event),
            Event::PrivilegeChange(event) => self.observe_privilege_change(event),
            Event::NetworkConnect(event) => self.observe_network_connect(event),
            Event::NetworkFlow(event) => self.observe_network_flow(event),
            Event::FileActivity(event) => self.observe_file_activity(event),
            Event::ProcessAccess(event) => self.observe_process_access(event),
            Event::ExecutableImage(event) => self.observe_executable_image(event),
            Event::MemoryActivity(event) => self.observe_memory_feature_evidence(event),
            Event::ProcessFault(event) => self.observe_fault_feature_evidence(event),
            Event::InterpreterActivity(_) | Event::IdentityContext(_) | Event::FileMutation(_) => {} // Separate bounded observation store; no detection/response feature.
        }
    }

    /// Refused cross-host or cross-boot records; never merged by numeric PID.
    pub fn scope_refusals(&self) -> u64 {
        self.scope_refusals
    }

    fn observe_process_fork(&mut self, event: &darkaegis_events::ProcessForkEvent) {
        // Schema 1 may denote a thread's TID. Only the exact source promises
        // process-group creation, so legacy events cannot invent process nodes.
        if event.process.generation_domain.is_legacy()
            || Event::ProcessFork(event.clone()).validate().is_err()
        {
            return;
        }
        if self.nodes.get(&event.process.pid).is_some_and(|n| {
            n.process.generation_domain != event.process.generation_domain
                || matches!(
                    generation_order(event.process, n.process),
                    GenerationOrder::Older | GenerationOrder::Ambiguous
                )
        }) {
            return;
        }
        if self
            .nodes
            .get(&event.process.pid)
            .is_some_and(|n| n.process != event.process)
        {
            self.remove_node(event.process.pid);
        }
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        if !self.nodes.contains_key(&event.process.pid) {
            self.make_room(None);
            let mut node = StoredProcessNode::evidence_placeholder(event.process, sequence);
            if let Some(exit) = self.matching_recent_exit(event.process) {
                node.mark_exited(exit.timestamp);
            }
            self.nodes.insert(event.process.pid, node);
        }
        if let Some(node) = self.nodes.get_mut(&event.process.pid) {
            if node.creation.is_none() {
                node.creation = Some(ProcessCreationObservation {
                    timestamp: event.timestamp,
                    parent_task_id: event.parent_task_id,
                });
            }
            // A late fork must not undo exec-time reparenting, credentials or
            // any same-generation network/file/exit evidence already retained.
            if node.last_exec_event_id.is_none() {
                node.parent = Some(event.parent);
            }
        }
        if !self.nodes.contains_key(&event.parent.pid) && self.max_nodes > 1 {
            self.make_room(Some(event.process.pid));
            self.nodes.insert(
                event.parent.pid,
                StoredProcessNode::evidence_placeholder(event.parent, sequence),
            );
        }
    }

    fn observe_fault_feature_evidence(&mut self, event: &ProcessFaultEvent) {
        if Event::ProcessFault(event.clone()).validate().is_err() {
            return;
        }
        let Some(node) = self.nodes.get_mut(&event.process.pid) else {
            return;
        };
        let (Some(timestamp), Some(exec), Some(start)) = (
            event.timestamp.source_monotonic_ns,
            node.last_exec_source_monotonic_ns,
            event.process.start_time_monotonic_ns,
        ) else {
            return;
        };
        if node.process != event.process
            || node.last_exec_event_id.is_none()
            || timestamp < exec
            || timestamp < start
            || node
                .exit_source_monotonic_ns
                .is_some_and(|exit| timestamp > exit)
        {
            return;
        }
        let evidence = node
            .fault_feature_evidence
            .get_or_insert(ProcessFaultFeatureEvidence {
                process: event.process,
                selected_fatal_fault: None,
                control_protection_fault: None,
            });
        let protection = event.fault == ProcessFaultKind::SegmentationViolation
            && event.cause == Some(ProcessFaultCause::ControlProtectionViolation);
        for (matched, slot) in [
            (true, &mut evidence.selected_fatal_fault),
            (protection, &mut evidence.control_protection_fault),
        ] {
            if matched
                && slot.as_ref().is_none_or(|prior| {
                    (timestamp, event.event_id.as_str())
                        > (prior.source_monotonic_ns, prior.event_id.as_str())
                })
            {
                *slot = Some(ProcessFaultFeatureSource {
                    event_id: event.event_id.clone(),
                    source_monotonic_ns: timestamp,
                });
            }
        }
        // No node creation, observation-sequence update, or exit-retention expansion.
    }

    fn observe_memory_feature_evidence(&mut self, event: &MemoryActivityEvent) {
        let Some(node) = self.nodes.get_mut(&event.process.pid) else {
            return;
        };
        let (Some(timestamp), Some(exec)) = (
            event.timestamp.source_monotonic_ns,
            node.last_exec_source_monotonic_ns,
        ) else {
            return;
        };
        if event.process.pid == 0
            || event.process.start_time_monotonic_ns.is_none()
            || node.process != event.process
            || node.last_exec_event_id.is_none()
            || timestamp < exec
            || node
                .exit_source_monotonic_ns
                .is_some_and(|exit| timestamp > exit)
            || event.length == 0
            || !event.protection.executable
            || event.event_id.is_empty()
            || event.event_id.len() > darkaegis_events::MAX_EVENT_ID_CHARS
            || !event
                .event_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return;
        }
        let predicates = [
            event.backing == MemoryBacking::Anonymous,
            event.protection.writable,
            event.operation == MemoryOperation::ProtectionChanged
                && event
                    .previous_protection
                    .is_some_and(|previous| previous.writable && !previous.executable),
            event.operation == MemoryOperation::MappingCreated
                && event.backing == MemoryBacking::Memfd,
            event.operation == MemoryOperation::MappingCreated
                && event.backing == MemoryBacking::DeletedFile,
        ];
        if !predicates.iter().any(|value| *value) {
            return;
        }
        let evidence = node
            .memory_feature_evidence
            .get_or_insert(ProcessMemoryFeatureEvidence {
                process: event.process,
                anonymous_executable: None,
                writable_executable: None,
                writable_to_executable: None,
                memfd_executable_mapping: None,
                deleted_file_executable_mapping: None,
            });
        for (matched, slot) in predicates.into_iter().zip([
            &mut evidence.anonymous_executable,
            &mut evidence.writable_executable,
            &mut evidence.writable_to_executable,
            &mut evidence.memfd_executable_mapping,
            &mut evidence.deleted_file_executable_mapping,
        ]) {
            // One latest source per predicate; delivery order does not decide it.
            if matched
                && slot.as_ref().is_none_or(|prior| {
                    (timestamp, event.event_id.as_str())
                        > (prior.source_monotonic_ns, prior.event_id.as_str())
                })
            {
                *slot = Some(ProcessMemoryFeatureSource {
                    event_id: event.event_id.clone(),
                    source_monotonic_ns: timestamp,
                });
            }
        }
    }

    fn observe_executable_image(&mut self, event: &ExecutableImageEvent) {
        if Event::ExecutableImage(event.clone()).validate().is_err() {
            return;
        }
        let Some(node) = self.nodes.get_mut(&event.process.pid) else {
            return;
        };
        // Async inspection may finish after a later exec or PID reuse. Neither
        // can supply the current image, even when the command label is equal.
        if event.role != ExecutableImageRole::MainExecutable
            || event.process.start_time_monotonic_ns.is_none()
            || node.process != event.process
            || node.last_exec_event_id.is_none()
            || node.last_exec_observed_unix_ns != Some(event.timestamp.observed_unix_ns)
            || node.last_exec_source_monotonic_ns != event.timestamp.source_monotonic_ns
            || event.path.validate().is_err()
            || event.event_id.is_empty()
            || event.event_id.len() > darkaegis_events::MAX_EVENT_ID_CHARS
        {
            return;
        }
        // One canonical path, identifier, and small posture snapshot per node. Image events
        // cannot create placeholders or grow graph lifecycle retention.
        node.executable_evidence = Some(ProcessExecutableEvidence {
            process: event.process,
            event_id: event.event_id.clone(),
            path: event.path.clone(),
            backing: event.backing,
            hardening: Some(ProcessElfHardeningEvidence {
                position_independent: event.elf.position_independent,
                stack_policy: event.elf.stack_policy,
                runtime_stack: event.elf.runtime_stack,
                relro: event.elf.relro,
            }),
        });
    }

    fn observe_process_access(&mut self, event: &ProcessAccessEvent) {
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        for process in [event.actor, event.target] {
            if let Some(node) = self.nodes.get(&process.pid) {
                match generation_order(process, node.process) {
                    GenerationOrder::Older | GenerationOrder::Ambiguous => continue,
                    GenerationOrder::Newer => {
                        self.remove_node(process.pid);
                    }
                    GenerationOrder::Same => {
                        if let Some(node) = self.nodes.get_mut(&process.pid) {
                            node.observation_sequence = sequence;
                        }
                        continue;
                    }
                }
            }
            self.make_room(None);
            let mut placeholder = StoredProcessNode::evidence_placeholder(process, sequence);
            if let Some(recent_exit) = self.matching_recent_exit(process) {
                placeholder.mark_exited(recent_exit.timestamp);
            }
            self.nodes.insert(process.pid, placeholder);
        }
        self.observe_access_feature_evidence(event);
    }

    fn observe_access_feature_evidence(&mut self, event: &ProcessAccessEvent) {
        // Only validated canonical successful cross-process operations can
        // establish positive proof. Existing node/context handling is unchanged.
        if Event::ProcessAccess(event.clone()).validate().is_err() {
            return;
        }
        let Some(node) = self.nodes.get_mut(&event.actor.pid) else {
            return;
        };
        let (Some(timestamp), Some(exec)) = (
            event.timestamp.source_monotonic_ns,
            node.last_exec_source_monotonic_ns,
        ) else {
            return;
        };
        if node.process != event.actor
            || node.last_exec_event_id.is_none()
            || timestamp < exec
            || event
                .actor
                .start_time_monotonic_ns
                .is_none_or(|start| timestamp < start)
            || event
                .target
                .start_time_monotonic_ns
                .is_none_or(|start| timestamp < start)
            || node
                .exit_source_monotonic_ns
                .is_some_and(|exit| timestamp > exit)
            || node.access_feature_evidence.as_ref().is_some_and(|prior| {
                (timestamp, event.event_id.as_str())
                    <= (prior.source_monotonic_ns, prior.event_id.as_str())
            })
        {
            return;
        }
        let mechanism = match &event.platform {
            Some(ProcessAccessPlatformMetadata::Linux(metadata)) => {
                Some(match metadata.mechanism {
                    LinuxProcessAccessMechanism::Ptrace => ProcessAccessFeatureMechanism::Ptrace,
                    LinuxProcessAccessMechanism::ProcessVmWritev => {
                        ProcessAccessFeatureMechanism::ProcessVmWritev
                    }
                    LinuxProcessAccessMechanism::ProcMem => ProcessAccessFeatureMechanism::ProcMem,
                })
            }
            _ => None,
        };
        node.access_feature_evidence = Some(ProcessAccessFeatureEvidence {
            process: event.actor,
            event_id: event.event_id.clone(),
            source_monotonic_ns: timestamp,
            mechanism,
        });
    }

    /// Returns the number of retained observed and placeholder nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns whether no process nodes are retained.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Counts retained direct children with exact canonical exec evidence.
    ///
    /// Zero means none in this graph snapshot, not no forks ever occurred.
    /// Exited children still count while retained; re-exec does not add a child.
    /// Eviction or PID replacement can decrease the result. This scan does not
    /// mutate retention, read procfs, or allocate beyond the supplied proof limit.
    pub fn executed_children_for_features(
        &self,
        process: ProcessIdentity,
        limit: usize,
    ) -> Option<ProcessExecutedChildrenEvidence> {
        let subject = self.nodes.get(&process.pid)?;
        let start = process.start_time_monotonic_ns?;
        if process.pid == 0 || subject.process != process || subject.last_exec_event_id.is_none() {
            return None;
        }
        let mut children = Vec::new();
        let mut truncated = false;
        for node in self.nodes.values() {
            let (Some(child_start), Some(exec), Some(event_id)) = (
                node.process.start_time_monotonic_ns,
                node.last_exec_source_monotonic_ns,
                node.last_exec_event_id.as_ref(),
            ) else {
                continue;
            };
            if node.parent != Some(process)
                || node.process.pid == 0
                || node.process.pid == process.pid
                || child_start < start
                || exec < child_start
            {
                continue;
            }
            if children.len() == limit {
                truncated = true;
                break;
            }
            children.push(ProcessExecutedChildEvidence {
                process: node.process,
                parent: process,
                event_id: event_id.clone(),
                source_monotonic_ns: exec,
            });
        }
        children.sort_unstable_by_key(|child| {
            (child.process.pid, child.process.start_time_monotonic_ns)
        });
        if truncated {
            children.clear();
        }
        Some(ProcessExecutedChildrenEvidence {
            process,
            children,
            truncated,
        })
    }

    /// Returns the exact retained parent execution for a process generation.
    ///
    /// Missing generations, placeholders, and PID-reuse mismatches return
    /// `None`; detection must never infer ancestry from a PID alone.
    pub fn exact_parent_execution(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessExecutionEvidence> {
        let subject = self.nodes.get(&process.pid)?;
        if exact_context_availability(process, subject.process)
            != ProcessContextAvailability::Available
        {
            return None;
        }
        let parent = subject.parent?;
        let parent_node = self.nodes.get(&parent.pid)?;
        if exact_context_availability(parent, parent_node.process)
            != ProcessContextAvailability::Available
        {
            return None;
        }
        Some(ProcessExecutionEvidence {
            process: parent_node.process,
            event_id: parent_node.last_exec_event_id.clone()?,
            command: parent_node.command.clone()?,
        })
    }

    /// Returns the exact retained execution for one process generation.
    ///
    /// Missing generations, evidence-only placeholders, and PID-reuse
    /// mismatches return `None`; detection must not attach a command label from
    /// a different process generation.
    pub fn exact_process_execution(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessExecutionEvidence> {
        let subject = self.nodes.get(&process.pid)?;
        if exact_context_availability(process, subject.process)
            != ProcessContextAvailability::Available
        {
            return None;
        }
        Some(ProcessExecutionEvidence {
            process: subject.process,
            event_id: subject.last_exec_event_id.clone()?,
            command: subject.command.clone()?,
        })
    }

    /// Returns the latest exact exec only when it preceded the source event.
    ///
    /// Separate exec and privilege rings can deliver a credential transition
    /// after a later same-generation exec has already replaced the graph's
    /// command. That latest command must not be attached to the earlier
    /// syscall. The graph does not retain previous exec images, so an
    /// ambiguous or post-event latest exec makes attribution unavailable.
    pub fn exact_process_execution_before(
        &self,
        process: ProcessIdentity,
        source_monotonic_ns: u64,
    ) -> Option<ProcessExecutionEvidence> {
        let subject = self.nodes.get(&process.pid)?;
        let start = process.start_time_monotonic_ns?;
        let exec = subject.last_exec_source_monotonic_ns?;
        if source_monotonic_ns < start || exec < start || exec >= source_monotonic_ns {
            return None;
        }
        self.exact_process_execution(process)
    }

    /// Snapshot context for a file notification without asserting operation-time
    /// execution/credentials or authorizing a response. No procfs or disk lookup.
    pub fn file_alert_context(
        &self,
        event: &darkaegis_events::FileActivityEvent,
    ) -> darkaegis_events::AlertFileContext {
        self.complete_file_alert_context(
            darkaegis_events::AlertFileContext::from_notification(event),
            &event.host,
            event.process,
            &event.timestamp,
        )
    }

    /// Original completed rename context; a later exec cannot replace its source citation.
    pub fn rename_alert_context(
        &self,
        event: &darkaegis_events::FileMutationEvent,
    ) -> Option<darkaegis_events::AlertFileContext> {
        let original = darkaegis_events::AlertFileContext::from_completed_rename(event)?;
        let context = self.complete_file_alert_context(
            original.clone(),
            &event.host,
            event.process,
            &event.timestamp,
        );
        if context.observed_execution.as_ref().is_some_and(|e| {
            Some(e.event_id.as_str()) != event.exec_event_id()
                || e.timestamp
                    .source_monotonic_ns
                    .is_none_or(|t| t >= event.entry_monotonic_ns)
        }) {
            return Some(original);
        }
        Some(context)
    }

    fn complete_file_alert_context(
        &self,
        original: darkaegis_events::AlertFileContext,
        host: &darkaegis_events::HostIdentity,
        process: ProcessIdentity,
        timestamp: &darkaegis_events::EventTimestamp,
    ) -> darkaegis_events::AlertFileContext {
        use darkaegis_events::{AlertFileAncestryStatus as End, AlertObservedExecution};
        let mut context = original.clone();
        if self.host.as_ref() != Some(host) {
            return context;
        }
        let snapshot = |process| -> Option<AlertObservedExecution> {
            if self.exact_process_execution(process).is_some() {
                if let Some(execution) = self
                    .nodes
                    .get(&process.pid)
                    .and_then(file_execution_snapshot)
                {
                    return Some(execution);
                }
            }
            let exit = self.recent_exits.get(&process.pid)?;
            let execution = self.retired_file_executions.get(&process.pid)?;
            if exit.process != process
                || execution.process != process
                || timestamp
                    .observed_unix_ns
                    .saturating_sub(exit.timestamp.observed_unix_ns)
                    > 300_000_000_000
            {
                return None;
            }
            Some(execution.clone())
        };
        let Some(actor) = snapshot(process) else {
            return context;
        };
        // A later userspace observation must not be backdated onto the file
        // notification. Wall time here only limits context; it proves no actor
        // image at the operation, whose source clock is commonly unavailable.
        if actor.timestamp.observed_unix_ns > timestamp.observed_unix_ns {
            return context;
        }
        if let Some(source) = timestamp.source_monotonic_ns {
            if actor
                .timestamp
                .source_monotonic_ns
                .is_none_or(|exec| exec >= source)
            {
                return context;
            }
        }
        context.observed_execution = Some(actor);
        loop {
            let child = context
                .ancestry
                .last()
                .or(context.observed_execution.as_ref())
                .expect("actor captured");
            let Some(parent) = child.parent else {
                context.ancestry_status = if child.process.pid == 1 {
                    End::RootObserved
                } else {
                    End::Unavailable
                };
                break;
            };
            if context.ancestry.iter().any(|a| a.process == parent) || context.process == parent {
                context.ancestry_status = End::CycleRefused;
                break;
            }
            if context.ancestry.len() == darkaegis_events::MAX_ALERT_FILE_ANCESTORS {
                context.ancestry_status = End::LimitReached;
                break;
            }
            let Some(parent_exec) = snapshot(parent) else {
                break;
            };
            if child
                .timestamp
                .source_monotonic_ns
                .zip(parent_exec.timestamp.source_monotonic_ns)
                .is_none_or(|(child, parent)| parent >= child)
            {
                context.ancestry_status = End::OrderingUnavailable;
                break;
            }
            context.ancestry.push(parent_exec);
        }
        // Optional context cannot make an otherwise valid finding unavailable.
        if context.validate().is_err() {
            return original;
        }
        context
    }

    /// Captures bounded exact-generation context for one process.
    ///
    /// This is the platform-neutral feature-extraction boundary. The returned
    /// context never substitutes a PID-only match for an exact process
    /// generation, and ancestry cannot exceed `max_ancestors`. File,
    /// privilege, and network evidence retain the graph's existing hard
    /// limits and explicit truncation flags.
    pub fn contextualize_process(
        &self,
        process: ProcessIdentity,
        max_ancestors: usize,
    ) -> ProcessSignalContext {
        self.process_signal_context(process, max_ancestors)
    }

    /// Resolves one PID to its retained exact generation and captures context.
    ///
    /// Resolution and context capture both occur against the same immutable
    /// graph view. A PID-only placeholder is rejected rather than represented
    /// as an exact process generation.
    pub fn contextualize_retained_process(
        &self,
        pid: u32,
        max_ancestors: usize,
    ) -> Result<ProcessSignalContext, ProcessGraphError> {
        let node = self
            .nodes
            .get(&pid)
            .ok_or(ProcessGraphError::ProcessNotObserved(pid))?;
        if node.process.start_time_monotonic_ns.is_none() {
            return Err(ProcessGraphError::ProcessGenerationUnavailable(pid));
        }
        Ok(self.process_signal_context(node.process, max_ancestors))
    }

    /// Captures context and canonical network references from one graph view.
    pub fn contextualize_retained_process_with_network_evidence(
        &self,
        pid: u32,
        max_ancestors: usize,
    ) -> Result<(ProcessSignalContext, Vec<ProcessNetworkEvidence>), ProcessGraphError> {
        let context = self.contextualize_retained_process(pid, max_ancestors)?;
        let evidence = self
            .nodes
            .get(&pid)
            .map(|node| node.connections.iter().cloned().collect())
            .unwrap_or_default();
        Ok((context, evidence))
    }

    /// Returns the main image matched to this node's most recent execution.
    ///
    /// Call under the same graph read as context capture. Missing inspection,
    /// re-execution, eviction, and generation mismatch remain absent; this
    /// method performs no procfs lookup and copies no executable contents.
    pub fn executable_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessExecutableEvidence> {
        self.nodes
            .get(&process.pid)
            .filter(|node| node.process == process && process.start_time_monotonic_ns.is_some())?
            .executable_evidence
            .clone()
    }

    /// Captures five fixed memory proof references under the context read lock.
    /// No new node, historical inventory, address, or mapping range is retained.
    pub fn memory_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessMemoryFeatureEvidence> {
        self.nodes
            .get(&process.pid)
            .filter(|node| node.process == process && process.start_time_monotonic_ns.is_some())?
            .memory_feature_evidence
            .clone()
    }

    /// Captures a current memfd exec proof without inspecting process files.
    pub fn memfd_executable_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessMemfdExecutableEvidence> {
        let node = self.nodes.get(&process.pid)?;
        let evidence = node.memfd_executable_evidence.as_ref()?;
        (node.process == process
            && process.start_time_monotonic_ns.is_some()
            && node.last_exec_event_id.as_ref() == Some(&evidence.event_id)
            && node.last_exec_source_monotonic_ns == Some(evidence.source_monotonic_ns))
        .then(|| evidence.clone())
    }

    /// Captures selected fault proof without crash contents or new inspection.
    pub fn fault_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessFaultFeatureEvidence> {
        self.nodes
            .get(&process.pid)
            .filter(|node| node.process == process && process.start_time_monotonic_ns.is_some())?
            .fault_feature_evidence
            .clone()
    }

    /// Captures one latest actor-access proof under the same context read lock.
    /// Queries perform no procfs lookup and do not grow graph or exit retention.
    pub fn access_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessAccessFeatureEvidence> {
        self.nodes
            .get(&process.pid)
            .filter(|node| node.process == process && process.start_time_monotonic_ns.is_some())?
            .access_feature_evidence
            .clone()
    }

    /// Returns completed-lifetime evidence only for a retained exact generation.
    /// Ordinary exited nodes without supporting activity are still evicted by
    /// existing policy. Missing exit IDs, kernel timestamps, or exec identity
    /// stay unavailable. No clock read, retention expansion, or procfs lookup.
    pub fn lifetime_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessLifetimeEvidence> {
        let node = self.nodes.get(&process.pid)?;
        if process.pid == 0 || process.start_time_monotonic_ns.is_none() || node.process != process
        {
            return None;
        }
        node.last_exec_event_id.as_ref()?;
        let exit = node.exit_source_monotonic_ns?;
        if node
            .last_exec_source_monotonic_ns
            .is_some_and(|exec| exec > exit)
        {
            return None;
        }
        Some(ProcessLifetimeEvidence {
            process,
            exit_event_id: node.exit_event_id.clone()?,
            exit_source_monotonic_ns: exit,
        })
    }

    /// Reads the latest successful credential transition in the current exec window.
    /// Incomplete retained privilege history, missing target identity/timestamps,
    /// generation mismatch and pre-exec evidence stay unavailable. Selection is
    /// timestamp then canonical identifier, not arrival order. No OS lookup or
    /// credential inventory is performed and no source is cached by the query.
    pub fn privilege_target_evidence_for_features(
        &self,
        process: ProcessIdentity,
    ) -> Option<ProcessPrivilegeTargetEvidence> {
        let node = self.nodes.get(&process.pid)?;
        let start = process.start_time_monotonic_ns?;
        if process.pid == 0
            || node.process != process
            || usize::try_from(node.privilege_activities_observed).ok()?
                != node.privilege_activities.len()
        {
            return None;
        }
        node.last_exec_event_id.as_ref()?;
        let exec = node.last_exec_source_monotonic_ns?;
        if exec < start {
            return None;
        }
        if node.privilege_activities.iter().any(|activity| {
            activity.event_kind == PrivilegeEventKind::CredentialTransition
                && activity.outcome == PrivilegeOutcome::Succeeded
                && activity.timestamp.source_monotonic_ns.is_none()
        }) {
            return None;
        }
        let latest = node
            .privilege_activities
            .iter()
            .filter(|activity| {
                activity.event_kind == PrivilegeEventKind::CredentialTransition
                    && activity.outcome == PrivilegeOutcome::Succeeded
                    && activity.timestamp.source_monotonic_ns.is_some_and(|time| {
                        time >= exec
                            && node
                                .exit_source_monotonic_ns
                                .is_none_or(|exit| time <= exit)
                    })
            })
            .max_by(|left, right| {
                (left.timestamp.source_monotonic_ns, &left.event_id)
                    .cmp(&(right.timestamp.source_monotonic_ns, &right.event_id))
            })?;
        let target = latest.target_identity.as_ref()?;
        let user = target
            .effective_user_id
            .as_deref()
            .unwrap_or(&target.user_id);
        if user.is_empty() {
            return None;
        }
        Some(ProcessPrivilegeTargetEvidence {
            process,
            event_id: latest.event_id.clone(),
            source_monotonic_ns: latest.timestamp.source_monotonic_ns?,
            exec_source_monotonic_ns: exec,
            target_user_id: user.to_owned(),
        })
    }

    /// Creates a bounded tree snapshot, optionally rooted at a requested PID.
    pub fn snapshot(
        &self,
        requested_pid: Option<u32>,
        max_output_nodes: usize,
    ) -> Result<ProcessGraphSnapshot, ProcessGraphError> {
        if let Some(pid) = requested_pid {
            if !self.nodes.contains_key(&pid) {
                return Err(ProcessGraphError::ProcessNotObserved(pid));
            }
        }

        let mut state = SnapshotState {
            visited: HashSet::new(),
            remaining: max_output_nodes,
            remaining_connections: DEFAULT_MAX_PROCESS_TREE_CONNECTIONS,
            remaining_file_activities: DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITIES,
            remaining_file_activity_bytes: DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITY_BYTES,
            truncated: false,
        };
        let mut roots = Vec::new();

        if let Some(pid) = requested_pid {
            if let Some(root) = self.build_tree(pid, &mut state) {
                roots.push(root);
            }
        } else {
            let mut root_pids = self
                .nodes
                .values()
                .filter(|node| {
                    node.parent.is_none_or(|parent| {
                        parent.pid == node.process.pid || !self.parent_is_retained(parent)
                    })
                })
                .map(|node| node.process.pid)
                .collect::<Vec<_>>();
            root_pids.sort_unstable();
            for pid in root_pids {
                if let Some(root) = self.build_tree(pid, &mut state) {
                    roots.push(root);
                }
            }

            // Malformed or PID-reuse-induced cycles have no natural root. Add
            // each unseen component as a root while retaining the cycle bound.
            let mut unseen = self.nodes.keys().copied().collect::<Vec<_>>();
            unseen.sort_unstable();
            for pid in unseen {
                if !state.visited.contains(&pid) {
                    if let Some(root) = self.build_tree(pid, &mut state) {
                        roots.push(root);
                    }
                }
            }
        }

        if state.visited.len() < self.nodes.len() && requested_pid.is_none() && state.remaining == 0
        {
            state.truncated = true;
        }

        Ok(ProcessGraphSnapshot {
            retained_nodes: self.nodes.len(),
            max_retained_nodes: self.max_nodes,
            returned_nodes: state.visited.len(),
            truncated: state.truncated,
            roots,
        })
    }

    /// Returns one deterministic flat page, optionally scoped to a rooted subtree.
    ///
    /// Pagination is read-only and does not pin a multi-request snapshot. A
    /// caller paging a live graph should compare page totals and restart from
    /// offset zero if concurrent process activity changes the scope.
    pub fn page(
        &self,
        requested_pid: Option<u32>,
        offset: usize,
        limit: usize,
    ) -> Result<ProcessGraphPage, ProcessGraphError> {
        let mut scoped_pids = self.scoped_pids(requested_pid)?;
        scoped_pids.sort_unstable();
        let scoped_nodes = scoped_pids.len();
        let limit = limit.max(1);
        let selected = scoped_pids
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect::<Vec<_>>();
        let mut state = SnapshotState {
            visited: HashSet::new(),
            remaining: selected.len(),
            remaining_connections: DEFAULT_MAX_PROCESS_TREE_CONNECTIONS,
            remaining_file_activities: DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITIES,
            remaining_file_activity_bytes: DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITY_BYTES,
            truncated: false,
        };
        let nodes = selected
            .into_iter()
            .filter_map(|pid| self.build_page_node(pid, &mut state))
            .collect::<Vec<_>>();
        let consumed = offset.saturating_add(nodes.len());

        Ok(ProcessGraphPage {
            retained_nodes: self.nodes.len(),
            max_retained_nodes: self.max_nodes,
            scoped_nodes,
            offset,
            returned_nodes: nodes.len(),
            next_offset: (consumed < scoped_nodes).then_some(consumed),
            evidence_truncated: state.truncated,
            nodes,
        })
    }

    /// Captures bounded exact-generation context for a Phase 8A security signal.
    ///
    /// The returned envelope contains only graph state retained at call time.
    /// Events from unrelated generations are never attached merely because a
    /// PID matches. Non-signal event variants return `None`.
    pub fn contextualize_signal(
        &self,
        event: &Event,
        max_ancestors: usize,
    ) -> Option<SecuritySignalContext> {
        let (signal_event_id, signal_kind, signal_timestamp, subject, target) = match event {
            Event::ExecutableImage(event) => (
                event.event_id.clone(),
                SecuritySignalKind::ExecutableImage,
                event.timestamp,
                event.process,
                None,
            ),
            Event::ProcessFault(event) => (
                event.event_id.clone(),
                SecuritySignalKind::ProcessFault,
                event.timestamp,
                event.process,
                None,
            ),
            Event::MemoryActivity(event) => (
                event.event_id.clone(),
                SecuritySignalKind::MemoryActivity,
                event.timestamp,
                event.process,
                None,
            ),
            Event::ProcessAccess(event) => (
                event.event_id.clone(),
                SecuritySignalKind::ProcessAccess,
                event.timestamp,
                event.actor,
                Some(event.target),
            ),
            Event::ProcessFork(_)
            | Event::ProcessExec(_)
            | Event::ProcessExit(_)
            | Event::PrivilegeChange(_)
            | Event::NetworkConnect(_)
            | Event::NetworkFlow(_)
            | Event::FileActivity(_)
            | Event::InterpreterActivity(_)
            | Event::IdentityContext(_)
            | Event::FileMutation(_) => return None,
        };

        Some(SecuritySignalContext {
            schema_version: SECURITY_SIGNAL_CONTEXT_SCHEMA_VERSION,
            signal_event_id,
            signal_kind,
            signal_timestamp,
            subject: self.process_signal_context(subject, max_ancestors),
            target: target.map(|target| self.process_signal_context(target, max_ancestors)),
        })
    }

    fn process_signal_context(
        &self,
        requested_process: ProcessIdentity,
        max_ancestors: usize,
    ) -> ProcessSignalContext {
        let Some(node) = self.nodes.get(&requested_process.pid) else {
            return unavailable_process_context(
                requested_process,
                ProcessContextAvailability::ProcessNotObserved,
            );
        };
        let availability = exact_context_availability(requested_process, node.process);
        if availability != ProcessContextAvailability::Available {
            return unavailable_process_context(requested_process, availability);
        }

        let (ancestry, ancestry_termination) = self.context_ancestry(node, max_ancestors);
        let privilege_activities = node
            .privilege_activities
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let connections = node
            .connections
            .iter()
            .map(|item| item.connection)
            .collect::<Vec<_>>();

        let mut remaining_file_bytes = DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITY_BYTES;
        let mut file_activities = Vec::new();
        for stored in node.file_activities.iter().rev() {
            let response_bytes = file_activity_response_bytes(&stored.activity);
            if file_activities.len() == DEFAULT_MAX_PROCESS_TREE_FILE_ACTIVITIES
                || response_bytes > remaining_file_bytes
            {
                continue;
            }
            file_activities.push(stored.activity.clone());
            remaining_file_bytes -= response_bytes;
        }
        file_activities.reverse();

        ProcessSignalContext {
            requested_process,
            availability,
            identity: Some(context_process_identity(node)),
            ancestry,
            ancestry_termination,
            privilege_activities_observed: node.privilege_activities_observed,
            privilege_activities_truncated: usize::try_from(node.privilege_activities_observed)
                .map_or(true, |observed| observed > privilege_activities.len()),
            privilege_activities,
            network_connections_observed: node.network_connections_observed,
            connections_truncated: usize::try_from(node.network_connections_observed)
                .map_or(true, |observed| observed > connections.len()),
            connections,
            file_activities_observed: node.file_activities_observed,
            file_activities_truncated: usize::try_from(node.file_activities_observed)
                .map_or(true, |observed| observed > file_activities.len()),
            file_activities,
        }
    }

    fn context_ancestry(
        &self,
        subject: &StoredProcessNode,
        max_ancestors: usize,
    ) -> (Vec<ContextProcessIdentity>, AncestryTermination) {
        let mut ancestry = Vec::new();
        let mut visited = HashSet::from([subject.process.pid]);
        let mut current = subject;

        loop {
            let Some(parent_identity) = current.parent else {
                return (
                    ancestry,
                    if current.confirmed_root {
                        AncestryTermination::Root
                    } else {
                        AncestryTermination::ParentNotObserved
                    },
                );
            };
            if ancestry.len() == max_ancestors {
                return (ancestry, AncestryTermination::BoundReached);
            }
            if !visited.insert(parent_identity.pid) {
                return (ancestry, AncestryTermination::CycleDetected);
            }
            let Some(parent_node) = self.nodes.get(&parent_identity.pid) else {
                return (ancestry, AncestryTermination::ParentNotObserved);
            };
            match exact_context_availability(parent_identity, parent_node.process) {
                ProcessContextAvailability::Available => {
                    ancestry.push(context_process_identity(parent_node));
                    current = parent_node;
                }
                ProcessContextAvailability::GenerationMismatch => {
                    return (ancestry, AncestryTermination::GenerationMismatch);
                }
                ProcessContextAvailability::GenerationUnavailable => {
                    return (ancestry, AncestryTermination::GenerationUnavailable);
                }
                ProcessContextAvailability::ProcessNotObserved => {
                    return (ancestry, AncestryTermination::ParentNotObserved);
                }
            }
        }
    }

    fn observe_process_exec(&mut self, event: &ProcessExecEvent) {
        if self.nodes.get(&event.process.pid).is_some_and(|node| {
            let missing_generation = event.process.start_time_monotonic_ns.is_none()
                && node.process.start_time_monotonic_ns.is_some();
            let restoring_generation = event.process.start_time_monotonic_ns.is_some()
                && node.process.start_time_monotonic_ns.is_none()
                && node.last_exec_event_id.is_some();
            event.process.generation_domain != node.process.generation_domain
                || generation_order(event.process, node.process) == GenerationOrder::Older
                || (restoring_generation
                    && event
                        .timestamp
                        .source_monotonic_ns
                        .zip(node.last_exec_source_monotonic_ns)
                        .is_none_or(|(exec, prior)| exec <= prior))
                || ((event.process == node.process || missing_generation)
                    && event
                        .timestamp
                        .source_monotonic_ns
                        .zip(node.last_exec_source_monotonic_ns)
                        .is_some_and(|(exec, prior)| {
                            exec < prior || (missing_generation && exec == prior)
                        }))
        }) {
            // A late old exec cannot restore a superseded backing proof or
            // roll an exact retained generation back to an older process.
            return;
        }
        let memfd_executable_evidence = match (
            event.process.start_time_monotonic_ns,
            event.timestamp.source_monotonic_ns,
        ) {
            (Some(start), Some(exec))
                if exec >= start
                    && event.executable.backing == Some(ExecutableBacking::Memfd)
                    && Event::ProcessExec(event.clone()).validate().is_ok() =>
            {
                Some(ProcessMemfdExecutableEvidence {
                    process: event.process,
                    event_id: event.event_id.clone(),
                    source_monotonic_ns: exec,
                })
            }
            _ => None,
        };
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        let pid = event.process.pid;
        let parent_pid = event
            .parent
            .map(|parent| parent.pid)
            .filter(|parent_pid| *parent_pid != pid);
        let parent = event.parent.filter(|parent| parent.pid != pid);
        // Missing fork state does not prove that an ordinary process is a
        // root. Linux PID 1 is the only root identity established here.
        let confirmed_root =
            event.host.operating_system == OperatingSystem::Linux && pid == 1 && parent.is_none();

        if let Some(parent) = parent {
            let replace_placeholder = self
                .nodes
                .get(&parent.pid)
                .is_some_and(|node| identities_conflict(node.process, parent));
            if !self.nodes.contains_key(&parent.pid) || replace_placeholder {
                if replace_placeholder {
                    self.remove_node(parent.pid);
                }
                self.make_room(Some(pid));
                self.nodes.insert(
                    parent.pid,
                    StoredProcessNode {
                        creation: None,
                        process: parent,
                        parent: None,
                        confirmed_root: false,
                        command: None,
                        user_id: None,
                        primary_group_id: None,
                        confirmed_credentials: None,
                        last_exec_event_id: None,
                        last_exec_observed_unix_ns: None,
                        last_exec_source_monotonic_ns: None,
                        executable_evidence: None,
                        memfd_executable_evidence: None,
                        memory_feature_evidence: None,
                        access_feature_evidence: None,
                        fault_feature_evidence: None,
                        exit_observed_unix_ns: None,
                        exit_source_monotonic_ns: None,
                        exit_event_id: None,
                        privilege_activities_observed: 0,
                        privilege_activities: VecDeque::new(),
                        network_connections_observed: 0,
                        connections: VecDeque::new(),
                        file_activities_observed: 0,
                        file_activities: VecDeque::new(),
                        observation_sequence: sequence,
                    },
                );
            }
        }

        let replace_current = self.nodes.get(&pid).is_some_and(|node| {
            // Crossing between known and unknown fork-time identity cannot
            // inherit command or security evidence by PID in either direction.
            identities_conflict(node.process, event.process)
                || (event.process.start_time_monotonic_ns.is_none()
                    && node.process.start_time_monotonic_ns.is_some())
                || (event.process.start_time_monotonic_ns.is_some()
                    && node.process.start_time_monotonic_ns.is_none())
        });
        if replace_current {
            self.remove_node(pid);
            self.nodes.insert(
                pid,
                StoredProcessNode {
                    creation: self
                        .nodes
                        .get(&pid)
                        .filter(|n| n.process == event.process)
                        .and_then(|n| n.creation.clone()),
                    process: event.process,
                    parent,
                    confirmed_root,
                    command: Some(event.executable.command.clone()),
                    user_id: Some(event.user.user_id.clone()),
                    primary_group_id: event.user.primary_group_id.clone(),
                    confirmed_credentials: None,
                    last_exec_event_id: Some(event.event_id.clone()),
                    last_exec_observed_unix_ns: Some(event.timestamp.observed_unix_ns),
                    last_exec_source_monotonic_ns: event.timestamp.source_monotonic_ns,
                    executable_evidence: None,
                    memfd_executable_evidence,
                    memory_feature_evidence: None,
                    access_feature_evidence: None,
                    fault_feature_evidence: None,
                    exit_observed_unix_ns: None,
                    exit_source_monotonic_ns: None,
                    exit_event_id: None,
                    privilege_activities_observed: 0,
                    privilege_activities: VecDeque::new(),
                    network_connections_observed: 0,
                    connections: VecDeque::new(),
                    file_activities_observed: 0,
                    file_activities: VecDeque::new(),
                    observation_sequence: sequence,
                },
            );
            return;
        }

        if let Some(node) = self.nodes.get_mut(&pid) {
            if node.process.start_time_monotonic_ns.is_none() {
                node.process.start_time_monotonic_ns = event.process.start_time_monotonic_ns;
            }
            node.parent = parent;
            node.confirmed_root = confirmed_root;
            node.command = Some(event.executable.command.clone());
            node.user_id = Some(event.user.user_id.clone());
            node.primary_group_id = event.user.primary_group_id.clone();
            node.last_exec_event_id = Some(event.event_id.clone());
            node.last_exec_observed_unix_ns = Some(event.timestamp.observed_unix_ns);
            node.last_exec_source_monotonic_ns = event.timestamp.source_monotonic_ns;
            node.executable_evidence = None;
            // This proof belongs to this exec itself, not earlier mappings or
            // same-generation history. Any subsequent ordinary exec clears it.
            node.memfd_executable_evidence = memfd_executable_evidence;
            // Separate process/memory rings may deliver a post-exec operation
            // before its exec record. Drop prior-exec proofs, not newer proofs.
            node.memory_feature_evidence =
                node.memory_feature_evidence
                    .take()
                    .and_then(|mut evidence| {
                        let exec = event.timestamp.source_monotonic_ns?;
                        (evidence.process == node.process && evidence.retain_after_exec(exec))
                            .then_some(evidence)
                    });
            node.fault_feature_evidence =
                node.fault_feature_evidence.take().and_then(|mut evidence| {
                    let exec = event.timestamp.source_monotonic_ns?;
                    (evidence.process == node.process && evidence.retain_after_exec(exec))
                        .then_some(evidence)
                });
            // Access uses the same exact-exec reconciliation as memory proofs.
            node.access_feature_evidence = node.access_feature_evidence.take().filter(|evidence| {
                evidence.process == node.process
                    && event
                        .timestamp
                        .source_monotonic_ns
                        .is_some_and(|exec| evidence.source_monotonic_ns >= exec)
            });
            node.observation_sequence = sequence;
            return;
        }

        self.make_room(parent_pid);
        self.nodes.insert(
            pid,
            StoredProcessNode {
                creation: None,
                process: event.process,
                parent,
                confirmed_root,
                command: Some(event.executable.command.clone()),
                user_id: Some(event.user.user_id.clone()),
                primary_group_id: event.user.primary_group_id.clone(),
                confirmed_credentials: None,
                last_exec_event_id: Some(event.event_id.clone()),
                last_exec_observed_unix_ns: Some(event.timestamp.observed_unix_ns),
                last_exec_source_monotonic_ns: event.timestamp.source_monotonic_ns,
                executable_evidence: None,
                memfd_executable_evidence,
                memory_feature_evidence: None,
                access_feature_evidence: None,
                fault_feature_evidence: None,
                exit_observed_unix_ns: None,
                exit_source_monotonic_ns: None,
                exit_event_id: None,
                privilege_activities_observed: 0,
                privilege_activities: VecDeque::new(),
                network_connections_observed: 0,
                connections: VecDeque::new(),
                file_activities_observed: 0,
                file_activities: VecDeque::new(),
                observation_sequence: sequence,
            },
        );
    }

    fn observe_privilege_change(&mut self, event: &PrivilegeChangeEvent) {
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        let pid = event.process.pid;

        if let Some(node) = self.nodes.get(&pid) {
            match generation_order(event.process, node.process) {
                GenerationOrder::Older | GenerationOrder::Ambiguous => return,
                GenerationOrder::Newer => {
                    let mut placeholder =
                        StoredProcessNode::evidence_placeholder(event.process, sequence);
                    if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                        placeholder.mark_exited(recent_exit.timestamp);
                    }
                    self.remove_node(pid);
                    self.nodes.insert(pid, placeholder);
                }
                GenerationOrder::Same => {}
            }
        } else {
            self.make_room(None);
            let mut placeholder = StoredProcessNode::evidence_placeholder(event.process, sequence);
            if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                placeholder.mark_exited(recent_exit.timestamp);
            }
            self.nodes.insert(pid, placeholder);
        }

        let maximum = self.max_privilege_activities_per_process;
        if let Some(node) = self.nodes.get_mut(&pid) {
            if node.process.start_time_monotonic_ns.is_none() {
                node.process.start_time_monotonic_ns = event.process.start_time_monotonic_ns;
            }
            if node.privilege_activities.len() == maximum {
                node.privilege_activities.pop_front();
            }
            node.privilege_activities
                .push_back(ProcessPrivilegeActivity::from(event));
            node.privilege_activities_observed =
                node.privilege_activities_observed.saturating_add(1);
            if event.event_kind == PrivilegeEventKind::CredentialTransition
                && event.outcome == PrivilegeOutcome::Succeeded
            {
                node.confirmed_credentials = event.target_identity.clone();
            }
            node.observation_sequence = sequence;
        }
    }

    fn observe_network_connect(&mut self, event: &NetworkConnectEvent) {
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        let pid = event.process.pid;

        if let Some(node) = self.nodes.get(&pid) {
            match generation_order(event.process, node.process) {
                GenerationOrder::Older | GenerationOrder::Ambiguous => return,
                GenerationOrder::Newer => {
                    let mut placeholder =
                        StoredProcessNode::evidence_placeholder(event.process, sequence);
                    if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                        placeholder.mark_exited(recent_exit.timestamp);
                    }
                    self.remove_node(pid);
                    self.nodes.insert(pid, placeholder);
                }
                GenerationOrder::Same => {}
            }
        } else {
            self.make_room(None);
            let mut placeholder = StoredProcessNode::evidence_placeholder(event.process, sequence);
            if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                placeholder.mark_exited(recent_exit.timestamp);
            }
            self.nodes.insert(pid, placeholder);
        }

        if let Some(node) = self.nodes.get_mut(&pid) {
            if node.process.start_time_monotonic_ns.is_none() {
                node.process.start_time_monotonic_ns = event.process.start_time_monotonic_ns;
            }
            if node.connections.len() == self.max_connections_per_process {
                node.connections.pop_front();
            }
            node.connections.push_back(ProcessNetworkEvidence {
                event_id: event.event_id.clone(),
                connection: ProcessConnection::from(event),
            });
            node.network_connections_observed = node.network_connections_observed.saturating_add(1);
            node.observation_sequence = sequence;
        }
    }

    fn observe_network_flow(&mut self, event: &NetworkFlowEvent) {
        // A close callback can arrive after a process exit or after bounded
        // connection eviction. Never attach it by PID or tuple alone.
        let Some(node) = self.nodes.get_mut(&event.process.pid) else {
            return;
        };
        if node.process != event.process {
            return;
        }
        let Some(connection) = node
            .connections
            .iter_mut()
            .find(|item| item.event_id == event.connection_event_id)
        else {
            return;
        };
        if connection.connection.source != Some(event.source)
            || connection.connection.destination != event.destination
            || connection.connection.direction != event.direction
            || connection.connection.outcome != NetworkConnectionOutcome::Succeeded
        {
            return;
        }
        connection.connection.flow = Some(ProcessFlowSummary {
            timestamp: event.timestamp,
            duration_ns: event.duration_ns,
            tcp_bytes_acked: event.tcp_bytes_acked,
            tcp_bytes_received: event.tcp_bytes_received,
        });
    }

    fn observe_file_activity(&mut self, event: &FileActivityEvent) {
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        let pid = event.process.pid;

        if let Some(node) = self.nodes.get(&pid) {
            match generation_order(event.process, node.process) {
                GenerationOrder::Older | GenerationOrder::Ambiguous => return,
                GenerationOrder::Newer => {
                    let mut placeholder =
                        StoredProcessNode::evidence_placeholder(event.process, sequence);
                    if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                        placeholder.mark_exited(recent_exit.timestamp);
                    }
                    self.remove_node(pid);
                    self.nodes.insert(pid, placeholder);
                }
                GenerationOrder::Same => {}
            }
        } else {
            self.make_room(None);
            let mut placeholder = StoredProcessNode::evidence_placeholder(event.process, sequence);
            if let Some(recent_exit) = self.matching_recent_exit(event.process) {
                placeholder.mark_exited(recent_exit.timestamp);
            }
            self.nodes.insert(pid, placeholder);
        }

        let activity = ProcessFileActivity::from(event);
        let retained_bytes = retained_file_activity_bytes(&activity);
        if let Some(node) = self.nodes.get_mut(&pid) {
            if node.process.start_time_monotonic_ns.is_none() {
                node.process.start_time_monotonic_ns = event.process.start_time_monotonic_ns;
            }
            node.file_activities_observed = node.file_activities_observed.saturating_add(1);
            node.observation_sequence = sequence;
        }

        // An individually oversized record is still counted as observed but
        // cannot consume more than the graph's configured evidence budget.
        if retained_bytes > self.max_retained_file_activity_bytes {
            return;
        }
        let reached_process_limit = self
            .nodes
            .get(&pid)
            .is_some_and(|node| node.file_activities.len() >= self.max_file_activities_per_process);
        if reached_process_limit {
            self.remove_oldest_process_file_activity(pid);
        }
        while self.retained_file_activities >= self.max_retained_file_activities
            || self
                .retained_file_activity_bytes
                .saturating_add(retained_bytes)
                > self.max_retained_file_activity_bytes
        {
            if !self.evict_oldest_file_activity() {
                return;
            }
        }

        if let Some(node) = self.nodes.get_mut(&pid) {
            node.file_activities.push_back(StoredFileActivity {
                sequence,
                retained_bytes,
                activity,
            });
            self.retained_file_activities = self.retained_file_activities.saturating_add(1);
            self.retained_file_activity_bytes = self
                .retained_file_activity_bytes
                .saturating_add(retained_bytes);
            self.file_activity_order.push_back((pid, sequence));
        }

        // Per-process replacement leaves stale order keys deliberately. This
        // hard bound makes that lazy cleanup itself bounded without scanning
        // the complete graph on every high-rate event.
        let maximum_order_keys = self.max_retained_file_activities.saturating_mul(2);
        while self.file_activity_order.len() > maximum_order_keys {
            if !self.evict_oldest_file_activity() {
                break;
            }
        }
    }

    fn observe_process_exit(&mut self, event: &ProcessExitEvent) {
        self.observation_sequence = self.observation_sequence.saturating_add(1);
        let sequence = self.observation_sequence;
        self.record_recent_exit(event, sequence);

        let Some(node) = self.nodes.get(&event.process.pid) else {
            return;
        };

        // A delayed exit must never remove a new generation that reused the
        // same PID. If the retained node has a stable identity but the exit
        // does not, preserve the node rather than guessing.
        let remove = node.process.generation_domain == event.process.generation_domain
            && match (
                node.process.start_time_monotonic_ns,
                event.process.start_time_monotonic_ns,
            ) {
                (Some(current), Some(exited)) => current == exited,
                (Some(_), None) => false,
                (None, Some(_) | None) => true,
            };
        if remove {
            if node.privilege_activities.is_empty()
                && node.connections.is_empty()
                && node.file_activities.is_empty()
            {
                self.remove_node(event.process.pid);
            } else if let Some(node) = self.nodes.get_mut(&event.process.pid) {
                node.mark_exited(event.timestamp);
                // Invalid IDs never grow auxiliary evidence beyond the event bound.
                node.exit_event_id = (event.event_id.chars().count()
                    <= darkaegis_events::MAX_EVENT_ID_CHARS)
                    .then(|| event.event_id.clone());
                node.observation_sequence = sequence;
            }
        }
    }

    fn record_recent_exit(&mut self, event: &ProcessExitEvent, sequence: u64) {
        let pid = event.process.pid;
        let should_record = self.recent_exits.get(&pid).is_none_or(|retained| {
            !matches!(
                generation_order(event.process, retained.process),
                GenerationOrder::Older | GenerationOrder::Ambiguous
            )
        });
        if !should_record {
            return;
        }

        let execution = if self.retain_file_executions
            && event.process.generation_domain
                == darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        {
            self.nodes
                .get(&pid)
                .filter(|n| n.process == event.process)
                .and_then(file_execution_snapshot)
                .or_else(|| {
                    self.retired_file_executions
                        .get(&pid)
                        .filter(|e| e.process == event.process)
                        .cloned()
                })
                .filter(|e| {
                    e.timestamp
                        .source_monotonic_ns
                        .zip(event.timestamp.source_monotonic_ns)
                        .is_some_and(|(exec, exit)| exec <= exit)
                })
        } else {
            None
        };
        self.retired_file_executions.remove(&pid);
        if let Some(execution) = execution {
            self.retired_file_executions.insert(pid, execution);
        }
        self.recent_exits.insert(
            pid,
            RecentProcessExit {
                process: event.process,
                timestamp: event.timestamp,
                observation_sequence: sequence,
            },
        );
        self.recent_exit_order.push_back((pid, sequence));
        while self.recent_exit_order.len() > DEFAULT_MAX_RECENT_PROCESS_EXITS {
            let Some((oldest_pid, oldest_sequence)) = self.recent_exit_order.pop_front() else {
                break;
            };
            let remove = self
                .recent_exits
                .get(&oldest_pid)
                .is_some_and(|exit| exit.observation_sequence == oldest_sequence);
            if remove {
                self.recent_exits.remove(&oldest_pid);
                self.retired_file_executions.remove(&oldest_pid);
            }
        }
    }

    fn matching_recent_exit(&self, process: ProcessIdentity) -> Option<RecentProcessExit> {
        self.recent_exits.get(&process.pid).copied().filter(|exit| {
            identities_refer_to_same_process(exit.process, process)
                && !matches!(
                    (
                        exit.process.start_time_monotonic_ns,
                        process.start_time_monotonic_ns
                    ),
                    (Some(_), None) | (None, Some(_))
                )
        })
    }

    fn make_room(&mut self, protected_pid: Option<u32>) {
        if self.nodes.len() < self.max_nodes {
            return;
        }

        let candidate = self
            .nodes
            .values()
            .filter(|node| Some(node.process.pid) != protected_pid)
            .min_by_key(|node| (node.observation_sequence, node.process.pid))
            .or_else(|| {
                self.nodes
                    .values()
                    .min_by_key(|node| (node.observation_sequence, node.process.pid))
            })
            .map(|node| node.process.pid);
        if let Some(pid) = candidate {
            self.remove_node(pid);
        }
    }

    fn remove_node(&mut self, pid: u32) {
        let Some(node) = self.nodes.remove(&pid) else {
            return;
        };
        for activity in node.file_activities {
            self.retained_file_activities = self.retained_file_activities.saturating_sub(1);
            self.retained_file_activity_bytes = self
                .retained_file_activity_bytes
                .saturating_sub(activity.retained_bytes);
        }
    }

    fn remove_oldest_process_file_activity(&mut self, pid: u32) {
        let Some(activity) = self
            .nodes
            .get_mut(&pid)
            .and_then(|node| node.file_activities.pop_front())
        else {
            return;
        };
        self.retained_file_activities = self.retained_file_activities.saturating_sub(1);
        self.retained_file_activity_bytes = self
            .retained_file_activity_bytes
            .saturating_sub(activity.retained_bytes);
    }

    fn evict_oldest_file_activity(&mut self) -> bool {
        while let Some((pid, sequence)) = self.file_activity_order.pop_front() {
            let removed = self.nodes.get_mut(&pid).and_then(|node| {
                let position = node
                    .file_activities
                    .iter()
                    .position(|activity| activity.sequence == sequence)?;
                node.file_activities.remove(position)
            });
            let Some(activity) = removed else {
                continue;
            };
            self.retained_file_activities = self.retained_file_activities.saturating_sub(1);
            self.retained_file_activity_bytes = self
                .retained_file_activity_bytes
                .saturating_sub(activity.retained_bytes);
            return true;
        }
        false
    }

    fn scoped_pids(&self, requested_pid: Option<u32>) -> Result<Vec<u32>, ProcessGraphError> {
        let Some(root_pid) = requested_pid else {
            return Ok(self.nodes.keys().copied().collect());
        };
        if !self.nodes.contains_key(&root_pid) {
            return Err(ProcessGraphError::ProcessNotObserved(root_pid));
        }

        let mut scoped = HashSet::new();
        let mut pending = vec![root_pid];
        while let Some(pid) = pending.pop() {
            if !scoped.insert(pid) {
                continue;
            }
            let Some(parent) = self.nodes.get(&pid) else {
                continue;
            };
            let mut children = self
                .nodes
                .values()
                .filter(|candidate| {
                    candidate.process.pid != pid
                        && candidate.parent.is_some_and(|identity| {
                            identities_refer_to_same_process(identity, parent.process)
                        })
                })
                .map(|candidate| candidate.process.pid)
                .collect::<Vec<_>>();
            children.sort_unstable_by(|left, right| right.cmp(left));
            pending.extend(children);
        }
        Ok(scoped.into_iter().collect())
    }

    fn build_page_node(&self, pid: u32, state: &mut SnapshotState) -> Option<ProcessTreeNode> {
        let node = self.nodes.get(&pid)?;

        let returned_connections = node.connections.len().min(state.remaining_connections);
        let first_connection = node.connections.len().saturating_sub(returned_connections);
        let connections = node
            .connections
            .iter()
            .skip(first_connection)
            .map(|item| item.connection)
            .collect::<Vec<_>>();
        state.remaining_connections -= returned_connections;
        let connections_truncated = usize::try_from(node.network_connections_observed)
            .map_or(true, |observed| observed > returned_connections);
        if connections_truncated {
            state.truncated = true;
        }

        let mut file_activities = Vec::new();
        for stored in node.file_activities.iter().rev() {
            let response_bytes = file_activity_response_bytes(&stored.activity);
            if state.remaining_file_activities == 0
                || response_bytes > state.remaining_file_activity_bytes
            {
                continue;
            }
            file_activities.push(stored.activity.clone());
            state.remaining_file_activities -= 1;
            state.remaining_file_activity_bytes -= response_bytes;
        }
        file_activities.reverse();
        let file_activities_truncated = usize::try_from(node.file_activities_observed)
            .map_or(true, |observed| observed > file_activities.len());
        if file_activities_truncated {
            state.truncated = true;
        }

        Some(ProcessTreeNode {
            creation: node.creation.clone(),
            generation_domain: node.process.generation_domain,
            parent_generation_domain: node
                .parent
                .map(|p| p.generation_domain)
                .filter(|d| !d.is_legacy()),
            pid: node.process.pid,
            start_time_monotonic_ns: node.process.start_time_monotonic_ns,
            parent_pid: node.parent.map(|parent| parent.pid),
            parent_start_time_monotonic_ns: node
                .parent
                .and_then(|parent| parent.start_time_monotonic_ns),
            command: node.command.clone(),
            user_id: node.user_id.clone(),
            last_exec_observed_unix_ns: node.last_exec_observed_unix_ns,
            last_exec_source_monotonic_ns: node.last_exec_source_monotonic_ns,
            exit_observed_unix_ns: node.exit_observed_unix_ns,
            exit_source_monotonic_ns: node.exit_source_monotonic_ns,
            network_connections_observed: node.network_connections_observed,
            connections,
            connections_truncated,
            file_activities_observed: node.file_activities_observed,
            file_activities,
            file_activities_truncated,
            children: Vec::new(),
        })
    }

    fn build_tree(&self, pid: u32, state: &mut SnapshotState) -> Option<ProcessTreeNode> {
        if state.remaining == 0 {
            state.truncated = true;
            return None;
        }
        if !state.visited.insert(pid) {
            state.truncated = true;
            return None;
        }
        let node = self.nodes.get(&pid)?;
        state.remaining -= 1;

        let returned_connections = node.connections.len().min(state.remaining_connections);
        let first_connection = node.connections.len().saturating_sub(returned_connections);
        let connections = node
            .connections
            .iter()
            .skip(first_connection)
            .map(|item| item.connection)
            .collect::<Vec<_>>();
        state.remaining_connections -= returned_connections;
        let connections_truncated = usize::try_from(node.network_connections_observed)
            .map_or(true, |observed| observed > returned_connections);
        if connections_truncated {
            state.truncated = true;
        }

        let mut file_activities = Vec::new();
        for stored in node.file_activities.iter().rev() {
            let response_bytes = file_activity_response_bytes(&stored.activity);
            if state.remaining_file_activities == 0
                || response_bytes > state.remaining_file_activity_bytes
            {
                continue;
            }
            file_activities.push(stored.activity.clone());
            state.remaining_file_activities -= 1;
            state.remaining_file_activity_bytes -= response_bytes;
        }
        file_activities.reverse();
        let file_activities_truncated = usize::try_from(node.file_activities_observed)
            .map_or(true, |observed| observed > file_activities.len());
        if file_activities_truncated {
            state.truncated = true;
        }

        let mut child_pids = self
            .nodes
            .values()
            .filter(|candidate| {
                candidate.process.pid != pid
                    && candidate.parent.is_some_and(|parent| {
                        identities_refer_to_same_process(parent, node.process)
                    })
            })
            .map(|candidate| candidate.process.pid)
            .collect::<Vec<_>>();
        child_pids.sort_unstable();
        let mut children = Vec::new();
        for child_pid in child_pids {
            if let Some(child) = self.build_tree(child_pid, state) {
                children.push(child);
            }
        }

        Some(ProcessTreeNode {
            creation: node.creation.clone(),
            generation_domain: node.process.generation_domain,
            parent_generation_domain: node
                .parent
                .map(|p| p.generation_domain)
                .filter(|d| !d.is_legacy()),
            pid: node.process.pid,
            start_time_monotonic_ns: node.process.start_time_monotonic_ns,
            parent_pid: node.parent.map(|parent| parent.pid),
            parent_start_time_monotonic_ns: node
                .parent
                .and_then(|parent| parent.start_time_monotonic_ns),
            command: node.command.clone(),
            user_id: node.user_id.clone(),
            last_exec_observed_unix_ns: node.last_exec_observed_unix_ns,
            last_exec_source_monotonic_ns: node.last_exec_source_monotonic_ns,
            exit_observed_unix_ns: node.exit_observed_unix_ns,
            exit_source_monotonic_ns: node.exit_source_monotonic_ns,
            network_connections_observed: node.network_connections_observed,
            connections,
            connections_truncated,
            file_activities_observed: node.file_activities_observed,
            file_activities,
            file_activities_truncated,
            children,
        })
    }

    fn parent_is_retained(&self, parent: ProcessIdentity) -> bool {
        self.nodes
            .get(&parent.pid)
            .is_some_and(|node| identities_refer_to_same_process(parent, node.process))
    }
}

impl StoredProcessNode {
    fn evidence_placeholder(process: ProcessIdentity, observation_sequence: u64) -> Self {
        Self {
            creation: None,
            process,
            parent: None,
            confirmed_root: false,
            command: None,
            user_id: None,
            primary_group_id: None,
            confirmed_credentials: None,
            last_exec_event_id: None,
            last_exec_observed_unix_ns: None,
            last_exec_source_monotonic_ns: None,
            executable_evidence: None,
            memfd_executable_evidence: None,
            memory_feature_evidence: None,
            access_feature_evidence: None,
            fault_feature_evidence: None,
            exit_observed_unix_ns: None,
            exit_source_monotonic_ns: None,
            exit_event_id: None,
            privilege_activities_observed: 0,
            privilege_activities: VecDeque::new(),
            network_connections_observed: 0,
            connections: VecDeque::new(),
            file_activities_observed: 0,
            file_activities: VecDeque::new(),
            observation_sequence,
        }
    }

    fn mark_exited(&mut self, timestamp: EventTimestamp) {
        self.exit_observed_unix_ns = Some(timestamp.observed_unix_ns);
        self.exit_source_monotonic_ns = timestamp.source_monotonic_ns;
    }
}

fn unavailable_process_context(
    requested_process: ProcessIdentity,
    availability: ProcessContextAvailability,
) -> ProcessSignalContext {
    debug_assert_ne!(availability, ProcessContextAvailability::Available);
    ProcessSignalContext {
        requested_process,
        availability,
        identity: None,
        ancestry: Vec::new(),
        ancestry_termination: AncestryTermination::SubjectUnavailable,
        privilege_activities_observed: 0,
        privilege_activities: Vec::new(),
        privilege_activities_truncated: false,
        network_connections_observed: 0,
        connections: Vec::new(),
        connections_truncated: false,
        file_activities_observed: 0,
        file_activities: Vec::new(),
        file_activities_truncated: false,
    }
}

fn file_execution_snapshot(
    node: &StoredProcessNode,
) -> Option<darkaegis_events::AlertObservedExecution> {
    use darkaegis_events::{AlertObservedExecution, AlertObservedImage, EventTimestamp, FilePath};
    let event_id = node.last_exec_event_id.as_ref()?;
    let command = node.command.as_ref()?;
    let uid = node.user_id.as_ref()?;
    if event_id.chars().count() > darkaegis_events::MAX_EVENT_ID_CHARS
        || command.chars().count() > 256
        || uid.len() > 32
        || node.primary_group_id.as_ref().is_some_and(|g| g.len() > 32)
    {
        return None;
    }
    let image = node
        .executable_evidence
        .as_ref()
        .filter(|e| {
            e.event_id.chars().count() <= darkaegis_events::MAX_EVENT_ID_CHARS
                && match &e.path {
                    FilePath::UnixBytes { value, .. } => value.len() <= 384,
                    FilePath::WindowsUtf16 { value, .. } => value.len() * 2 <= 384,
                }
        })
        .map(|e| AlertObservedImage {
            event_id: e.event_id.clone(),
            path: e.path.clone(),
        });
    Some(AlertObservedExecution {
        process: node.process,
        event_id: event_id.clone(),
        timestamp: EventTimestamp {
            observed_unix_ns: node.last_exec_observed_unix_ns?,
            source_monotonic_ns: node.last_exec_source_monotonic_ns,
        },
        parent: node.parent,
        command: command.clone(),
        execution_user: UserIdentity {
            user_id: uid.clone(),
            primary_group_id: node.primary_group_id.clone(),
        },
        image,
    })
}

fn exact_context_availability(
    requested: ProcessIdentity,
    retained: ProcessIdentity,
) -> ProcessContextAvailability {
    if requested.pid != retained.pid {
        return ProcessContextAvailability::ProcessNotObserved;
    }
    if requested.generation_domain != retained.generation_domain {
        return ProcessContextAvailability::GenerationMismatch;
    }
    match (
        requested.start_time_monotonic_ns,
        retained.start_time_monotonic_ns,
    ) {
        (Some(requested), Some(retained)) if requested == retained => {
            ProcessContextAvailability::Available
        }
        (Some(_), Some(_)) => ProcessContextAvailability::GenerationMismatch,
        (Some(_) | None, None) | (None, Some(_)) => {
            ProcessContextAvailability::GenerationUnavailable
        }
    }
}

fn context_process_identity(node: &StoredProcessNode) -> ContextProcessIdentity {
    ContextProcessIdentity {
        process: node.process,
        parent: node.parent,
        command: node.command.clone(),
        execution_user: node.user_id.as_ref().map(|user_id| UserIdentity {
            user_id: user_id.clone(),
            primary_group_id: node.primary_group_id.clone(),
        }),
        confirmed_credentials: node.confirmed_credentials.clone(),
        privilege_mediator: node
            .command
            .as_deref()
            .is_some_and(is_privilege_mediator_command),
    }
}

fn is_privilege_mediator_command(command: &str) -> bool {
    matches!(command, "sudo" | "su" | "doas" | "pkexec")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecentProcessExit {
    process: ProcessIdentity,
    timestamp: EventTimestamp,
    observation_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GenerationOrder {
    Same,
    Older,
    Newer,
    Ambiguous,
}

fn generation_order(incoming: ProcessIdentity, retained: ProcessIdentity) -> GenerationOrder {
    debug_assert_eq!(incoming.pid, retained.pid);
    if incoming.generation_domain != retained.generation_domain {
        return GenerationOrder::Ambiguous;
    }
    match (
        incoming.start_time_monotonic_ns,
        retained.start_time_monotonic_ns,
    ) {
        (Some(incoming), Some(retained)) if incoming < retained => GenerationOrder::Older,
        (Some(incoming), Some(retained)) if incoming > retained => GenerationOrder::Newer,
        (Some(_), Some(_)) | (None, None) | (Some(_), None) => GenerationOrder::Same,
        (None, Some(_)) => GenerationOrder::Ambiguous,
    }
}

fn retained_file_activity_bytes(activity: &ProcessFileActivity) -> usize {
    const STRUCTURE_OVERHEAD: usize = 256;
    STRUCTURE_OVERHEAD
        .saturating_add(activity.event_id.len())
        .saturating_add(file_path_storage_bytes(&activity.path))
        .saturating_add(
            activity
                .previous_path
                .as_ref()
                .map_or(0, file_path_storage_bytes),
        )
}

fn file_activity_response_bytes(activity: &ProcessFileActivity) -> usize {
    const JSON_STRUCTURE_ALLOWANCE: usize = 512;
    JSON_STRUCTURE_ALLOWANCE
        .saturating_add(activity.event_id.len())
        .saturating_add(file_path_encoded_bytes(&activity.path))
        .saturating_add(
            activity
                .previous_path
                .as_ref()
                .map_or(0, file_path_encoded_bytes),
        )
}

fn file_path_storage_bytes(path: &FilePath) -> usize {
    match path {
        FilePath::UnixBytes { value, .. } => value.len(),
        FilePath::WindowsUtf16 { value, .. } => value.len().saturating_mul(2),
    }
}

fn file_path_encoded_bytes(path: &FilePath) -> usize {
    match path {
        FilePath::UnixBytes { value, .. } => value.len().saturating_mul(2),
        FilePath::WindowsUtf16 { value, .. } => value.len().saturating_mul(4),
    }
}

const fn is_zero(value: &u64) -> bool {
    *value == 0
}

const fn is_false(value: &bool) -> bool {
    !*value
}

fn identities_conflict(left: ProcessIdentity, right: ProcessIdentity) -> bool {
    left.pid != right.pid
        || left.generation_domain != right.generation_domain
        || matches!(
            (
                left.start_time_monotonic_ns,
                right.start_time_monotonic_ns
            ),
            (Some(left), Some(right)) if left != right
        )
}

fn identities_refer_to_same_process(left: ProcessIdentity, right: ProcessIdentity) -> bool {
    left.pid == right.pid && !identities_conflict(left, right)
}

struct SnapshotState {
    visited: HashSet<u32>,
    remaining: usize,
    remaining_connections: usize,
    remaining_file_activities: usize,
    remaining_file_activity_bytes: usize,
    truncated: bool,
}
