//! Canonical, platform-neutral event and alert types.

use std::fmt::{self, Display, Formatter};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

mod digest;
mod file_mutation;
mod identity_context;
mod interpreter_activity;
pub use digest::{
    DigestEvidence, EXECUTABLE_DIGEST_MAX_BYTES, ExecutableFingerprint, normalized_sha256,
};
mod monitoring;
mod process_identity;
pub use file_mutation::*;
pub use identity_context::*;
pub use interpreter_activity::{
    InterpreterActivityEvent, InterpreterEvidence, InterpreterFileIdentity, InterpreterHandoff,
    InterpreterRuntimeProfile,
};
pub use monitoring::MonitoringSource;
pub use process_identity::{AlertProcessIdentity, ProcessGenerationDomain, ProcessIdentity};
mod alert_file_context;
pub use alert_file_context::*;
mod file_alert_activity;
pub use file_alert_activity::*;
pub use process_identity::optional_decimal_generation;
pub use process_identity::{
    BOOT_SCOPED_SOURCE_FAMILIES, source_event_boot_session_id, valid_boot_session_id,
};

/// Explicit exact-generation schema, distinct from every historical family schema.
pub const EXACT_PROCESS_IDENTITY_SCHEMA_VERSION: u32 = 5;

/// Finding schema carrying an explicit exact-generation source domain.
pub const EXACT_ALERT_IDENTITY_SCHEMA_VERSION: u32 = 6;

/// Schema version for normalized telemetry events.
pub const EVENT_SCHEMA_VERSION: u32 = 1;

/// File-activity schema with an optional coarse size of the opened executable.
pub const FILE_ACTIVITY_EXEC_SIZE_SCHEMA_VERSION: u32 = 2;

/// File-activity schema with a bounded executable process-launch import state.
pub const FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION: u32 = 3;
/// Observed regular-file access; no kernel operation clock or execution claim.
pub const FILE_ACTIVITY_ACCESS_SCHEMA_VERSION: u32 = 4;

/// Process-exec schema with optional same-hook Linux kernel exec proof.
pub const PROCESS_EXEC_EVENT_SCHEMA_VERSION: u32 = 2;

/// Process-exec candidate schema with same-hook exec and main-file identity.
/// The integrated daemon does not publish this schema yet.
pub const PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION: u32 = 3;

/// Unpublished same-hook exec/file candidate with unavailable fork history.
/// The integrated daemon does not publish this schema yet.
pub const PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION: u32 = 4;

/// Current schema version of [`MemoryActivityEvent`].
///
/// Version 2 adds bounded mapped-library identity and path context.
pub const MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION: u32 = 2;

/// Current schema version of [`ExecutableImageEvent`].
///
/// Version 2 added explicitly separated x86 executable control-flow states.
/// Version 3 adds the corresponding AArch64 BTI, PAC, and GCS mechanisms.
/// Version 4 adds optional pinned-image backing and Linux link-count evidence.
pub const EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION: u32 = 4;

/// Current schema version of [`ProcessFaultEvent`].
///
/// Version 2 adds an optional portable cause and the correlated Linux
/// signal-delivery code from which that cause is derived.
pub const PROCESS_FAULT_EVENT_SCHEMA_VERSION: u32 = 2;

/// Current schema version of [`ProcessAccessEvent`].
///
/// Version 3 adds an explicit `/proc/<pid>/mem` write mechanism without
/// changing the already validated ptrace or `process_vm_writev` field layout.
pub const PROCESS_ACCESS_EVENT_SCHEMA_VERSION: u32 = 3;

/// Schema version for locally emitted security alerts.
///
/// Version 2 added rule metadata, confidence, exact process generation, a
/// rationale distinct from the rule description, and an explicit supporting
/// event set. Version 3 added a stable behavior category and distinguished the
/// primary triggering event from corroborating canonical evidence. Version 4
/// adds a transparent, versioned local risk assessment whose score must be
/// reproducible from its explicit factors. Version 5 adds typed, cited
/// evidence steps without changing the local SQLite table schema.
pub const ALERT_SCHEMA_VERSION: u32 = 5;

/// Current version of the internal behavior taxonomy.
pub const BEHAVIOR_TAXONOMY_VERSION: u32 = 1;

/// Current version of the deterministic local risk-scoring model.
pub const RISK_SCORE_MODEL_VERSION: u32 = 1;

/// Maximum number of Unicode scalar values in a normalized event identifier.
pub const MAX_EVENT_ID_CHARS: usize = 192;

/// Maximum number of bytes retained for one Unix-family path.
pub const MAX_UNIX_PATH_BYTES: usize = 4_096;

/// An optional, single-line administrator explanation suitable for terminal and web display.
pub fn valid_execution_block_reason(reason: &str) -> bool {
    !reason.trim().is_empty() && reason.len() <= 512 && !reason.chars().any(|c|
        c.is_control() || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
}

/// A host administrator's time-limited permission for one image at one resolved path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPathApproval {
    /// Expected file bytes. Replacements require a new approval.
    pub sha256: String,
    /// Unix milliseconds at which the host stops granting this exception.
    pub expires_unix_ms: u64,
    /// Administrator identity recorded by the approving authority.
    pub approved_by: String,
    /// Why executing this particular image was approved.
    pub reason: String,
    /// Original blocked receipt where the approval came from, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_receipt: Option<String>,
}
impl ExecutionPathApproval {
    /// Validate bounded fields that may be displayed in incident evidence.
    pub fn valid(&self) -> bool {
        let digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        digest(&self.sha256)
            && (1..=253402300799999).contains(&self.expires_unix_ms)
            && self.approved_by.len() <= 80
            && valid_execution_block_reason(&self.approved_by)
            && valid_execution_block_reason(&self.reason)
            && self.source_receipt.as_deref().is_none_or(digest)
    }
}

/// Maximum number of UTF-16 code units retained for one Windows path.
pub const MAX_WINDOWS_PATH_CODE_UNITS: usize = 4_096;

/// Maximum number of Unicode scalar values accepted in an alert identifier.
pub const MAX_ALERT_ID_CHARS: usize = 128;

/// Maximum number of Unicode scalar values accepted in an alert explanation.
pub const MAX_ALERT_EXPLANATION_CHARS: usize = 2_048;

/// Maximum number of canonical events one alert may cite directly.
pub const MAX_ALERT_SUPPORTING_EVENTS: usize = 32;

/// Maximum number of explicit factors contributing to one local risk score.
pub const MAX_RISK_FACTORS: usize = 16;

/// Platform-neutral normalized event consumed by later pipeline stages.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "event_type",
    content = "event",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Event {
    /// Linux task creation, including possible threads, with exact fork identity.
    ProcessFork(ProcessForkEvent),
    /// A process successfully replaced its executable image.
    ProcessExec(ProcessExecEvent),
    /// Bounded hardening metadata for a process's main executable image.
    ExecutableImage(ExecutableImageEvent),
    /// A process thread group exited.
    ProcessExit(ProcessExitEvent),
    /// A process terminated through a selected fatal fault signal.
    ProcessFault(ProcessFaultEvent),
    /// A privilege attempt or confirmed process credential transition.
    PrivilegeChange(PrivilegeChangeEvent),
    /// An outbound connection attempt/result or accepted inbound connection.
    NetworkConnect(NetworkConnectEvent),
    /// Attributed TCP close with observed lifetime and kernel byte counters.
    NetworkFlow(NetworkFlowEvent),
    /// A security-relevant filesystem operation attributed to a process.
    FileActivity(FileActivityEvent),
    /// Completed selected regular-file mutation with exact operation-time identity.
    FileMutation(FileMutationEvent),
    /// Qualified interpreter launch or input-read evidence; never a verdict.
    InterpreterActivity(InterpreterActivityEvent),
    /// Account/group evidence, separate from later live process snapshots.
    IdentityContext(IdentityContextEvent),
    /// A security-relevant virtual-memory operation attributed to a process.
    MemoryActivity(MemoryActivityEvent),
    /// A successful operation by one process against another process.
    ProcessAccess(ProcessAccessEvent),
}

impl Event {
    /// Source host and boot scope shared by every event family.
    pub fn host(&self) -> &HostIdentity {
        match self {
            Self::ProcessFork(e) => &e.host,
            Self::ProcessExec(e) => &e.host,
            Self::ExecutableImage(e) => &e.host,
            Self::ProcessExit(e) => &e.host,
            Self::ProcessFault(e) => &e.host,
            Self::PrivilegeChange(e) => &e.host,
            Self::NetworkConnect(e) => &e.host,
            Self::NetworkFlow(e) => &e.host,
            Self::FileActivity(e) => &e.host,
            Self::MemoryActivity(e) => &e.host,
            Self::ProcessAccess(e) => &e.host,
            Self::InterpreterActivity(e) => &e.host,
            Self::IdentityContext(e) => &e.host,
            Self::FileMutation(e) => &e.host,
        }
    }
    /// Primary process reference, including its generation domain. Cross-process
    /// access returns the actor; its target remains a separate reference.
    pub fn process_identity(&self) -> ProcessIdentity {
        match self {
            Self::ProcessFork(e) => e.process,
            Self::ProcessExec(e) => e.process,
            Self::ExecutableImage(e) => e.process,
            Self::ProcessExit(e) => e.process,
            Self::ProcessFault(e) => e.process,
            Self::PrivilegeChange(e) => e.process,
            Self::NetworkConnect(e) => e.process,
            Self::NetworkFlow(e) => e.process,
            Self::FileActivity(e) => e.process,
            Self::MemoryActivity(e) => e.process,
            Self::ProcessAccess(e) => e.actor,
            Self::InterpreterActivity(e) => e.process,
            Self::IdentityContext(e) => e.process,
            Self::FileMutation(e) => e.process,
        }
    }
    /// Rejects malformed or unbounded normalized event records.
    pub fn validate(&self) -> Result<(), EventValidationError> {
        match self {
            Self::ProcessFork(event) => event.validate(),
            Self::ProcessExec(event) => event.validate(),
            Self::ExecutableImage(event) => event.validate(),
            Self::ProcessExit(event) => event.validate(),
            Self::ProcessFault(event) => event.validate(),
            Self::PrivilegeChange(event) => event.validate(),
            Self::NetworkConnect(event) => event.validate(),
            Self::NetworkFlow(event) => event.validate(),
            Self::FileActivity(event) => event.validate(),
            Self::FileMutation(event) => event.validate(),
            Self::MemoryActivity(event) => event.validate(),
            Self::ProcessAccess(event) => event.validate(),
            Self::InterpreterActivity(event) => event.validate(),
            Self::IdentityContext(event) => event.validate(),
        }
    }
}

/// A Linux sched_process_fork observation. The source does not prove whether
/// the new task is a separate process or a thread. A matching leader exit or
/// execution can establish a process later; readers must preserve this
/// distinction for fork-only children.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessForkEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation and monotonic source timestamps.
    pub timestamp: EventTimestamp,
    /// Host and boot session where the task was created.
    pub host: HostIdentity,
    /// Child task ID and exact fork-time generation.
    pub process: ProcessIdentity,
    /// Parent thread-group identity. Generation may be unknown when the
    /// collector attached after the parent was created.
    pub parent: ProcessIdentity,
    /// Parent task ID, which may differ from its thread-group ID.
    pub parent_task_id: u32,
}

impl ProcessForkEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(
            self.schema_version,
            &self.host,
            [&self.process, &self.parent],
        )?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 || self.timestamp.source_monotonic_ns.is_none() {
            return Err(EventValidationError::new(
                "timestamp",
                "fork timestamps are required",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        validate_process_identity("parent", &self.parent)?;
        if self.process.start_time_monotonic_ns.is_none()
            || self.parent_task_id == 0
            || self.process.pid == self.parent.pid
        {
            return Err(EventValidationError::new(
                "process",
                "invalid fork identity",
            ));
        }
        Ok(())
    }
}

/// Bounded evidence that a process terminated through a selected fault signal.
///
/// The signal is direct kernel exit-status evidence. Exact process generation
/// is retained from bounded fork state, so the combined record is explicitly
/// labeled as a correlated inference rather than a complete crash diagnosis.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFaultEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus the kernel exit timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which termination was observed.
    pub host: HostIdentity,
    /// Exact process generation that terminated.
    pub process: ProcessIdentity,
    /// Portable classification derived from the terminating signal.
    pub fault: ProcessFaultKind,
    /// Narrower portable cause when kernel evidence supports one.
    pub cause: Option<ProcessFaultCause>,
    /// Strength of the combined exit-status and process-generation evidence.
    pub evidence: EvidenceStrength,
    /// Platform termination metadata.
    pub platform: ProcessFaultPlatformMetadata,
}

impl ProcessFaultEvent {
    /// Rejects inconsistent fault metadata without copying or echoing values.
    pub fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            PROCESS_FAULT_EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != PROCESS_FAULT_EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported process-fault schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        if self.process.start_time_monotonic_ns.is_none() {
            return Err(EventValidationError::new(
                "process.start_time_monotonic_ns",
                "is required for process-fault attribution",
            ));
        }
        if self.evidence != EvidenceStrength::CorrelatedInference {
            return Err(EventValidationError::new(
                "evidence",
                "must represent combined exit-status and process-generation evidence",
            ));
        }
        match (&self.host.operating_system, &self.platform) {
            (OperatingSystem::Linux, ProcessFaultPlatformMetadata::Linux(metadata)) => {
                if metadata.tid == 0
                    || (self.schema_version != EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
                        && metadata.tid != self.process.pid)
                {
                    return Err(EventValidationError::new(
                        "platform.metadata.tid",
                        "must identify the terminating task; legacy sources require the group leader",
                    ));
                }
                let signal = metadata.raw_exit_code & 0x7f;
                if signal == 0 || signal != metadata.signal {
                    return Err(EventValidationError::new(
                        "platform.metadata.signal",
                        "must match the terminating signal in raw_exit_code",
                    ));
                }
                if metadata.core_dump_flag != (metadata.raw_exit_code & 0x80 != 0) {
                    return Err(EventValidationError::new(
                        "platform.metadata.core_dump_flag",
                        "must match raw_exit_code",
                    ));
                }
                if process_fault_kind_from_linux_signal(metadata.signal) != Some(self.fault) {
                    return Err(EventValidationError::new(
                        "fault",
                        "does not match the Linux terminating signal",
                    ));
                }
                let expected_cause = metadata.signal_code.and_then(|signal_code| {
                    process_fault_cause_from_linux_signal_code(metadata.signal, signal_code)
                });
                if self.cause != expected_cause {
                    return Err(EventValidationError::new(
                        "cause",
                        "does not match the correlated Linux signal-delivery code",
                    ));
                }
                Ok(())
            }
            _ => Err(EventValidationError::new(
                "platform",
                "must match the event operating system",
            )),
        }
    }
}

/// Portable classes for high-signal fatal process faults.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessFaultKind {
    /// Illegal instruction (`SIGILL` on Linux).
    IllegalInstruction,
    /// Debug/breakpoint trap (`SIGTRAP` on Linux).
    Trap,
    /// Process abort (`SIGABRT` on Linux).
    Abort,
    /// Invalid memory-bus access (`SIGBUS` on Linux).
    BusError,
    /// Arithmetic fault (`SIGFPE` on Linux).
    FloatingPointException,
    /// Invalid memory access (`SIGSEGV` on Linux).
    SegmentationViolation,
    /// Bad system call (`SIGSYS` on Linux).
    BadSystemCall,
}

impl Display for ProcessFaultKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::IllegalInstruction => "illegal_instruction",
            Self::Trap => "trap",
            Self::Abort => "abort",
            Self::BusError => "bus_error",
            Self::FloatingPointException => "floating_point_exception",
            Self::SegmentationViolation => "segmentation_violation",
            Self::BadSystemCall => "bad_system_call",
        })
    }
}

/// Portable causes supported by bounded signal-delivery evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessFaultCause {
    /// The faulting virtual address was not mapped (`SEGV_MAPERR`).
    MemoryAddressNotMapped,
    /// Access permissions rejected the memory operation (`SEGV_ACCERR`).
    MemoryAccessViolation,
    /// Hardware control-flow protection rejected the operation (`SEGV_CPERR`).
    ControlProtectionViolation,
}

impl Display for ProcessFaultCause {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MemoryAddressNotMapped => "memory_address_not_mapped",
            Self::MemoryAccessViolation => "memory_access_violation",
            Self::ControlProtectionViolation => "control_protection_violation",
        })
    }
}

/// Platform-specific fatal process termination evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum ProcessFaultPlatformMetadata {
    /// Linux wait-status and leader identity.
    Linux(LinuxProcessFaultMetadata),
}

/// Linux metadata for a selected fatal process signal.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxProcessFaultMetadata {
    /// Kernel task identifier; equal to PID for emitted leader exits.
    pub tid: u32,
    /// Linux terminating signal number derived from the raw exit status.
    pub signal: u32,
    /// Raw Linux process exit status observed at `do_exit`.
    pub raw_exit_code: u32,
    /// Linux wait-status core bit; this does not prove a core file was retained.
    pub core_dump_flag: bool,
    /// Correlated Linux `siginfo.si_code`, when delivery evidence was retained.
    pub signal_code: Option<i32>,
}

/// Maps selected Linux fault signals into portable crash classes.
pub const fn process_fault_kind_from_linux_signal(signal: u32) -> Option<ProcessFaultKind> {
    match signal {
        4 => Some(ProcessFaultKind::IllegalInstruction),
        5 => Some(ProcessFaultKind::Trap),
        6 => Some(ProcessFaultKind::Abort),
        7 => Some(ProcessFaultKind::BusError),
        8 => Some(ProcessFaultKind::FloatingPointException),
        11 => Some(ProcessFaultKind::SegmentationViolation),
        31 => Some(ProcessFaultKind::BadSystemCall),
        _ => None,
    }
}

/// Maps supported Linux `SIGSEGV` delivery codes into portable fault causes.
pub const fn process_fault_cause_from_linux_signal_code(
    signal: u32,
    signal_code: i32,
) -> Option<ProcessFaultCause> {
    if signal != 11 {
        return None;
    }
    match signal_code {
        1 => Some(ProcessFaultCause::MemoryAddressNotMapped),
        2 => Some(ProcessFaultCause::MemoryAccessViolation),
        10 => Some(ProcessFaultCause::ControlProtectionViolation),
        _ => None,
    }
}

/// Bounded executable-image identity and hardening observations.
///
/// The current Linux source emits this event only after a successful process
/// execution and stable procfs process-generation checks. These fields describe
/// the selected image and observed stack state; they do not guarantee that a
/// mitigation is active for every mapping or thread in the process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableImageEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus the source exec timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the image was observed.
    pub host: HostIdentity,
    /// Stable process generation that selected the image.
    pub process: ProcessIdentity,
    /// Role of the image in the process.
    pub role: ExecutableImageRole,
    /// Optional verified file measurement and its exec reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<ExecutableFingerprint>,
    /// Lossless path of the pinned image.
    pub path: FilePath,
    /// Portable executable-object format.
    pub format: ExecutableImageFormat,
    /// Optional backing classification of the pinned main image, not a mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing: Option<ExecutableImageBacking>,
    /// Bounded ELF and runtime hardening observations.
    pub elf: ElfHardeningMetadata,
    /// Strength of the cross-source process/image correlation.
    pub evidence: EvidenceStrength,
    /// Optional platform file identity retained outside portable semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<ExecutableImagePlatformMetadata>,
}

impl ExecutableImageEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if !matches!(
            schema_version,
            1 | 2 | 3 | EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION
        ) {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported executable-image schema version",
            ));
        }
        if schema_version < 4
            && (self.backing.is_some()
                || matches!(self.platform, Some(ExecutableImagePlatformMetadata::Linux(metadata)) if metadata.link_count.is_some()))
        {
            return Err(EventValidationError::new(
                "backing",
                "image backing and link count require schema version 4",
            ));
        }
        if self
            .fingerprint
            .as_ref()
            .is_some_and(|f| !f.valid_for(self))
        {
            return Err(EventValidationError::new(
                "fingerprint",
                "invalid image digest or exec reference",
            ));
        }
        if self.backing == Some(ExecutableImageBacking::DeletedFile)
            && (!matches!(self.platform, Some(ExecutableImagePlatformMetadata::Linux(metadata)) if metadata.link_count == Some(0))
                || self.host.operating_system != OperatingSystem::Linux
                || !matches!((self.process.start_time_monotonic_ns, self.timestamp.source_monotonic_ns), (Some(start), Some(observed)) if start > 0 && observed >= start))
        {
            return Err(EventValidationError::new(
                "backing",
                "deleted-file image requires zero-link pinned identity and exact execution",
            ));
        }
        if schema_version == 1 && !self.elf.control_flow_protections.is_empty() {
            return Err(EventValidationError::new(
                "elf.control_flow_protections",
                "requires executable-image schema version 2",
            ));
        }
        if schema_version == 2
            && self.elf.control_flow_protections.iter().any(|protection| {
                matches!(
                    protection.mechanism,
                    ControlFlowProtectionMechanism::Arm64BranchTargetIdentification
                        | ControlFlowProtectionMechanism::Arm64PointerAuthentication
                        | ControlFlowProtectionMechanism::Arm64GuardedControlStack
                )
            })
        {
            return Err(EventValidationError::new(
                "elf.control_flow_protections",
                "AArch64 mechanisms require executable-image schema version 3",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        self.path.validate()?;
        if self.path.kind() != FilePathKind::Absolute {
            return Err(EventValidationError::new("path", "must be absolute"));
        }
        if self.elf.control_flow_protections.len() > MAX_CONTROL_FLOW_PROTECTIONS {
            return Err(EventValidationError::new(
                "elf.control_flow_protections",
                "contains too many mechanisms",
            ));
        }
        let has_x86_control_flow = self.elf.control_flow_protections.iter().any(|protection| {
            matches!(
                protection.mechanism,
                ControlFlowProtectionMechanism::X86IndirectBranchTracking
                    | ControlFlowProtectionMechanism::X86ShadowStack
            )
        });
        let has_arm64_control_flow = self.elf.control_flow_protections.iter().any(|protection| {
            matches!(
                protection.mechanism,
                ControlFlowProtectionMechanism::Arm64BranchTargetIdentification
                    | ControlFlowProtectionMechanism::Arm64PointerAuthentication
                    | ControlFlowProtectionMechanism::Arm64GuardedControlStack
            )
        });
        if has_x86_control_flow && has_arm64_control_flow {
            return Err(EventValidationError::new(
                "elf.control_flow_protections",
                "cannot mix x86 and AArch64 mechanisms",
            ));
        }
        for (index, protection) in self.elf.control_flow_protections.iter().enumerate() {
            if self.elf.control_flow_protections[..index]
                .iter()
                .any(|earlier| earlier.mechanism == protection.mechanism)
            {
                return Err(EventValidationError::new(
                    "elf.control_flow_protections",
                    "contains a duplicate mechanism",
                ));
            }
            if protection.process_activation == ProtectionActivationState::Active
                && protection.host_capability != ProtectionCapabilityState::Available
            {
                return Err(EventValidationError::new(
                    "elf.control_flow_protections.process_activation",
                    "active protection requires an available host capability",
                ));
            }
        }
        if self.evidence != EvidenceStrength::CorrelatedInference {
            return Err(EventValidationError::new(
                "evidence",
                "must represent the bounded process/image correlation",
            ));
        }
        if let Some(ExecutableImagePlatformMetadata::Linux(metadata)) = self.platform {
            if metadata.device_id == 0 || metadata.inode == 0 {
                return Err(EventValidationError::new(
                    "platform.metadata",
                    "requires a non-zero file identity",
                ));
            }
            if metadata.mode & 0o170000 != 0o100000 {
                return Err(EventValidationError::new(
                    "platform.metadata.mode",
                    "must identify a regular file",
                ));
            }
        }
        Ok(())
    }
}

/// Positive main-image backing proof, separate from executable memory mappings.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableImageBacking {
    /// A pinned non-memfd file-backed main image had no filesystem links.
    /// This is an inspection snapshot, not the time or intent of an unlink.
    DeletedFile,
}

impl Display for ExecutableImageBacking {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DeletedFile => "deleted_file",
        })
    }
}

/// Role of one executable object in a process.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableImageRole {
    /// Image selected as `/proc/<pid>/exe` after successful exec.
    MainExecutable,
}

impl Display for ExecutableImageRole {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MainExecutable => "main_executable",
        })
    }
}

/// Portable executable-object format.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableImageFormat {
    /// Executable and Linkable Format image.
    Elf,
}

impl Display for ExecutableImageFormat {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Elf => "elf",
        })
    }
}

/// Bounded ELF hardening and runtime stack observations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ElfHardeningMetadata {
    /// The main image uses ELF type `ET_DYN` rather than `ET_EXEC`.
    pub position_independent: bool,
    /// Requested stack policy from `PT_GNU_STACK`, if present.
    pub stack_policy: ElfStackPolicy,
    /// Executability of the main runtime stack observed in procfs.
    pub runtime_stack: RuntimeStackState,
    /// RELRO evidence derived from program and dynamic headers.
    pub relro: ElfRelroStatus,
    /// Control-flow protection observations that do not imply enforcement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_flow_protections: Vec<ControlFlowProtectionObservation>,
}

/// Maximum number of distinct control-flow mechanisms in one image event.
pub const MAX_CONTROL_FLOW_PROTECTIONS: usize = 16;

/// Separate observations about one executable control-flow protection.
///
/// A declaration is image metadata, a host capability is a CPU/kernel fact,
/// and activation is an observed process/thread state. None of these fields is
/// violation evidence. A confirmed violation remains a separate canonical
/// process-fault event so consumers cannot mistake compatibility metadata for
/// actual enforcement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlFlowProtectionObservation {
    /// Protection mechanism whose independently sourced states are described.
    pub mechanism: ControlFlowProtectionMechanism,
    /// Whether the executable declares compatibility with the mechanism.
    pub declared_compatibility: ProtectionDeclarationState,
    /// Whether the host advertises the prerequisite capability.
    pub host_capability: ProtectionCapabilityState,
    /// Process or thread activation observed through an OS interface.
    pub process_activation: ProtectionActivationState,
}

/// Portable names for executable control-flow protection mechanisms.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlFlowProtectionMechanism {
    /// x86 indirect-branch tracking (`IBT`).
    X86IndirectBranchTracking,
    /// x86 userspace shadow stack (`SHSTK`).
    X86ShadowStack,
    /// AArch64 branch-target identification (`BTI`).
    Arm64BranchTargetIdentification,
    /// AArch64 return-address pointer authentication (`PAC`).
    Arm64PointerAuthentication,
    /// AArch64 guarded control stack (`GCS`).
    Arm64GuardedControlStack,
}

impl Display for ControlFlowProtectionMechanism {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::X86IndirectBranchTracking => "x86_indirect_branch_tracking",
            Self::X86ShadowStack => "x86_shadow_stack",
            Self::Arm64BranchTargetIdentification => "arm64_branch_target_identification",
            Self::Arm64PointerAuthentication => "arm64_pointer_authentication",
            Self::Arm64GuardedControlStack => "arm64_guarded_control_stack",
        })
    }
}

/// Compatibility state declared by executable-object metadata.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionDeclarationState {
    /// The documented executable-object property is present.
    Declared,
    /// The documented property was inspected and is absent.
    NotDeclared,
    /// The declaration could not be established safely.
    Unknown,
}

impl Display for ProtectionDeclarationState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Declared => "declared",
            Self::NotDeclared => "not_declared",
            Self::Unknown => "unknown",
        })
    }
}

/// Host prerequisite state for one protection mechanism.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCapabilityState {
    /// The host advertises the documented prerequisite.
    Available,
    /// The host does not advertise the prerequisite.
    Unavailable,
    /// The collector could not establish host capability.
    Unknown,
}

impl Display for ProtectionCapabilityState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        })
    }
}

/// Runtime activation observed for one process or thread.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionActivationState {
    /// The operating system reports the mechanism active.
    Active,
    /// The operating system reports the mechanism inactive.
    Inactive,
    /// The host or operating-system interface cannot provide this state.
    Unavailable,
    /// The interface was present but its result could not be interpreted.
    Unknown,
}

impl Display for ProtectionActivationState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        })
    }
}

/// Stack policy requested by the ELF program headers.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfStackPolicy {
    /// No `PT_GNU_STACK` declaration was present.
    Unspecified,
    /// `PT_GNU_STACK` did not request execute permission.
    NonExecutable,
    /// `PT_GNU_STACK` requested execute permission.
    Executable,
}

impl Display for ElfStackPolicy {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unspecified => "unspecified",
            Self::NonExecutable => "non_executable",
            Self::Executable => "executable",
        })
    }
}

/// Runtime executability of the process's main stack mapping.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStackState {
    /// The bounded procfs snapshot could not establish stack permissions.
    Unavailable,
    /// The observed main stack mapping lacked execute permission.
    NonExecutable,
    /// The observed main stack mapping had execute permission.
    Executable,
}

impl Display for RuntimeStackState {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "unavailable",
            Self::NonExecutable => "non_executable",
            Self::Executable => "executable",
        })
    }
}

/// RELRO evidence derived without inspecting symbols or section contents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfRelroStatus {
    /// No `PT_GNU_RELRO` program header was present.
    Absent,
    /// `PT_GNU_RELRO` exists without complete immediate-binding evidence.
    SegmentPresent,
    /// `PT_GNU_RELRO` and bounded dynamic `BIND_NOW` evidence both exist.
    Full,
}

impl Display for ElfRelroStatus {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "absent",
            Self::SegmentPresent => "segment_present",
            Self::Full => "full",
        })
    }
}

/// Platform-specific executable-image file identity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum ExecutableImagePlatformMetadata {
    /// Linux stat identity for the pinned `/proc/<pid>/exe` image.
    Linux(LinuxExecutableImageMetadata),
}

/// Linux file identity retained for one executable image.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxExecutableImageMetadata {
    /// Filesystem device containing the image.
    pub device_id: u64,
    /// Inode of the image.
    pub inode: u64,
    /// Raw Linux file type and permission bits.
    pub mode: u32,
    /// Numeric owner user identifier.
    pub owner_uid: u32,
    /// Link count from the pinned descriptor; absent in schemas 1 through 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_count: Option<u64>,
}

/// Security-relevant filesystem activity associated with a stable process.
///
/// Paths use the lossless [`FilePath`] representation rather than UTF-8 so a
/// malicious or merely unusual filename cannot be silently rewritten. A
/// collector must omit an event it cannot resolve within that contract and
/// account for the loss separately instead of inventing a pathname.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileActivityEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus an optional source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Process responsible for the operation.
    pub process: ProcessIdentity,
    /// Portable operation observed by the collector.
    pub operation: FileOperation,
    /// Path affected after the operation, or its last known path for deletion.
    pub path: FilePath,
    /// Prior path for a completed rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_path: Option<FilePath>,
    /// Kind of filesystem object affected when known.
    pub object_type: FileObjectType,
    /// Optional platform metadata kept out of portable detection fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<FileActivityPlatformMetadata>,
}

impl FileActivityEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            match &self.platform {
                Some(FileActivityPlatformMetadata::Linux(_))
                    if self.operation == FileOperation::Accessed =>
                {
                    FILE_ACTIVITY_ACCESS_SCHEMA_VERSION
                }
                Some(FileActivityPlatformMetadata::Linux(m))
                    if m.process_launch_imports.is_some() =>
                {
                    FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION
                }
                Some(FileActivityPlatformMetadata::Linux(m))
                    if m.executable_size_class.is_some() =>
                {
                    FILE_ACTIVITY_EXEC_SIZE_SCHEMA_VERSION
                }
                _ => EVENT_SCHEMA_VERSION,
            }
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION
            && schema_version != FILE_ACTIVITY_EXEC_SIZE_SCHEMA_VERSION
            && schema_version != FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION
            && schema_version != FILE_ACTIVITY_ACCESS_SCHEMA_VERSION
        {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        if self.operation == FileOperation::Accessed
            || schema_version == FILE_ACTIVITY_ACCESS_SCHEMA_VERSION
        {
            if self.operation != FileOperation::Accessed
                || schema_version != FILE_ACTIVITY_ACCESS_SCHEMA_VERSION
                || self.timestamp.source_monotonic_ns.is_some()
                || self.object_type != FileObjectType::RegularFile
                || !matches!(&self.platform,Some(FileActivityPlatformMetadata::Linux(m)) if m.device_id.is_some() && m.inode.is_some_and(|i|i>0) && m.mode.is_some_and(|mode|mode&0o170000==0o100000) && m.executable_size_class.is_none() && m.process_launch_imports.is_none())
            {
                return Err(EventValidationError::new(
                    "operation",
                    "accessed requires its metadata-only regular-file schema and no invented source clock",
                ));
            }
        }
        let (executable_size_class, process_launch_imports) = match &self.platform {
            Some(FileActivityPlatformMetadata::Linux(metadata)) => (
                metadata.executable_size_class,
                metadata.process_launch_imports,
            ),
            None => (None, None),
        };
        if (schema_version == EVENT_SCHEMA_VERSION
            && (executable_size_class.is_some() || process_launch_imports.is_some()))
            || (schema_version == FILE_ACTIVITY_EXEC_SIZE_SCHEMA_VERSION
                && (self.operation != FileOperation::Executed
                    || executable_size_class.is_none()
                    || process_launch_imports.is_some()))
            || (schema_version == FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION
                && (self.operation != FileOperation::Executed
                    || executable_size_class.is_none()
                    || process_launch_imports.is_none()))
        {
            return Err(EventValidationError::new(
                "platform.metadata.executable_size_class",
                "requires the matching executed file-activity schema and metadata",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        self.path.validate()?;
        if let Some(previous_path) = &self.previous_path {
            previous_path.validate()?;
        }

        match (&self.operation, &self.previous_path) {
            (FileOperation::Renamed, None) => Err(EventValidationError::new(
                "previous_path",
                "is required for a rename",
            )),
            (FileOperation::Renamed, Some(previous_path)) if previous_path == &self.path => Err(
                EventValidationError::new("previous_path", "must differ from path for a rename"),
            ),
            (FileOperation::Renamed, Some(_)) => Ok(()),
            (_, Some(_)) => Err(EventValidationError::new(
                "previous_path",
                "is only valid for a rename",
            )),
            (_, None) => Ok(()),
        }
    }
}

/// Portable filesystem operations retained by the behavioral pipeline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    /// A filesystem object was created.
    Created,
    /// File access was observed; this does not prove interpretation or code execution.
    Accessed,
    /// File contents were modified successfully.
    ContentModified,
    /// Metadata such as ownership, mode, or timestamps changed.
    MetadataChanged,
    /// One filesystem object moved from a known path to another.
    Renamed,
    /// A filesystem object was removed.
    Deleted,
    /// A file was successfully selected as a process executable image.
    Executed,
}

impl Display for FileOperation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Created => "created",
            Self::Accessed => "accessed",
            Self::ContentModified => "content_modified",
            Self::MetadataChanged => "metadata_changed",
            Self::Renamed => "renamed",
            Self::Deleted => "deleted",
            Self::Executed => "executed",
        })
    }
}

/// Portable kind of filesystem object affected by an operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileObjectType {
    /// A regular file.
    RegularFile,
    /// A directory.
    Directory,
    /// A symbolic link.
    SymbolicLink,
    /// A known platform object without a more specific portable class.
    Other,
    /// The collector could not determine the object kind reliably.
    Unknown,
}

impl Display for FileObjectType {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RegularFile => "regular_file",
            Self::Directory => "directory",
            Self::SymbolicLink => "symbolic_link",
            Self::Other => "other",
            Self::Unknown => "unknown",
        })
    }
}

/// Platform-specific file metadata isolated from the portable event core.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum FileActivityPlatformMetadata {
    /// Linux stat metadata available at collection time.
    Linux(LinuxFileActivityMetadata),
}

/// Linux object identity and mode captured without interpreting policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxFileActivityMetadata {
    /// Device identifier containing the object when available.
    pub device_id: Option<u64>,
    /// Inode number when available.
    pub inode: Option<u64>,
    /// Raw Linux mode bits when available.
    pub mode: Option<u32>,
    /// Coarse length from the event descriptor of a selected executable open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_size_class: Option<ExecutableSizeClass>,
    /// Bounded dynamic ELF process-launch import observation from the open FD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_launch_imports: Option<ExecutableProcessLaunchImports>,
}

/// Static dynamic-import evidence only; runtime behavior is not implied.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableProcessLaunchImports {
    /// At least one selected process-launch API was imported.
    Present,
    /// A dynamic import table was inspected; no selected import appeared.
    Absent,
    /// The image was unreadable, unsupported, static, or above the read cap.
    Unavailable,
}

impl ExecutableProcessLaunchImports {
    /// Preserve missingness instead of treating it as a negative observation.
    pub const fn from_observation(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Present,
            Some(false) => Self::Absent,
            None => Self::Unavailable,
        }
    }
}

/// Coarse size of an opened executable. Exact byte count is not retained.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableSizeClass {
    /// Less than 64 KiB.
    Under64Kib,
    /// At least 64 KiB and less than 256 KiB.
    From64To256Kib,
    /// At least 256 KiB and less than 1 MiB.
    From256KibTo1Mib,
    /// At least 1 MiB.
    AtLeast1Mib,
}

impl ExecutableSizeClass {
    /// Bucket the event-descriptor length without retaining the exact value.
    pub const fn from_bytes(size: u64) -> Self {
        match size {
            0..=65_535 => Self::Under64Kib,
            65_536..=262_143 => Self::From64To256Kib,
            262_144..=1_048_575 => Self::From256KibTo1Mib,
            _ => Self::AtLeast1Mib,
        }
    }
}

/// Security-relevant virtual-memory activity associated with one process.
///
/// This event records observed mapping state without claiming that executable
/// bytes are malicious. In particular, a protection change with unavailable
/// [`Self::previous_protection`] is not proof of a writable-to-executable
/// transition. Detection must retain that uncertainty.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryActivityEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus the source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Process responsible for the operation.
    pub process: ProcessIdentity,
    /// Memory operation that completed successfully.
    pub operation: MemoryOperation,
    /// Start address of the affected virtual-memory range.
    pub address: u64,
    /// Length of the affected range in bytes.
    pub length: u64,
    /// Protection state requested by the successful operation.
    pub protection: MemoryProtection,
    /// Prior protection observed or boundedly correlated by the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_protection: Option<MemoryProtection>,
    /// Known backing class of the affected range.
    pub backing: MemoryBacking,
    /// Whether this record is direct evidence or a bounded correlation.
    pub evidence: MemoryEvidenceKind,
    /// Shared-library image correlated with this executable mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_library: Option<LoadedLibrary>,
    /// Optional platform fields kept out of portable detection semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<MemoryActivityPlatformMetadata>,
}

impl MemoryActivityEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        if self.length == 0 {
            return Err(EventValidationError::new("length", "must be non-zero"));
        }
        if self.address.checked_add(self.length).is_none() {
            return Err(EventValidationError::new(
                "length",
                "address range exceeds the supported range",
            ));
        }
        if self.operation == MemoryOperation::MappingCreated && self.previous_protection.is_some() {
            return Err(EventValidationError::new(
                "previous_protection",
                "is not valid for a newly created mapping",
            ));
        }
        if let Some(library) = &self.loaded_library {
            library.validate()?;
            if self.operation != MemoryOperation::MappingCreated {
                return Err(EventValidationError::new(
                    "loaded_library",
                    "is valid only for a newly created mapping",
                ));
            }
            if !self.protection.executable {
                return Err(EventValidationError::new(
                    "loaded_library",
                    "requires an executable mapping",
                ));
            }
            if self.backing != MemoryBacking::FileBacked {
                return Err(EventValidationError::new(
                    "loaded_library",
                    "requires ordinary file backing",
                ));
            }
            if self.evidence != MemoryEvidenceKind::CorrelatedInference {
                return Err(EventValidationError::new(
                    "evidence",
                    "must be correlated_inference for loaded-library evidence",
                ));
            }
        }

        if let Some(MemoryActivityPlatformMetadata::Linux(metadata)) = &self.platform {
            if metadata.tid == 0 {
                return Err(EventValidationError::new(
                    "platform.metadata.tid",
                    "must be non-zero",
                ));
            }
            if metadata.protection_flags & 0b111 != self.protection.linux_bits() {
                return Err(EventValidationError::new(
                    "platform.metadata.protection_flags",
                    "does not match portable protection fields",
                ));
            }
            match (self.operation, metadata.mapping_flags) {
                (MemoryOperation::MappingCreated, None) => {
                    return Err(EventValidationError::new(
                        "platform.metadata.mapping_flags",
                        "is required for a Linux mapping",
                    ));
                }
                (MemoryOperation::ProtectionChanged, Some(_)) => {
                    return Err(EventValidationError::new(
                        "platform.metadata.mapping_flags",
                        "is only valid for a Linux mapping",
                    ));
                }
                _ => {}
            }
            if let Some(mapping_flags) = metadata.mapping_flags {
                let anonymous = mapping_flags & LinuxMemoryActivityMetadata::MAP_ANONYMOUS != 0;
                if matches!(self.backing, MemoryBacking::Anonymous) != anonymous
                    && self.backing != MemoryBacking::Unknown
                {
                    return Err(EventValidationError::new(
                        "backing",
                        "does not match Linux mapping flags",
                    ));
                }
            } else if self.backing != MemoryBacking::Unknown {
                return Err(EventValidationError::new(
                    "backing",
                    "must remain unknown without mapping evidence",
                ));
            }
            if self.loaded_library.is_some() != metadata.loaded_library.is_some() {
                return Err(EventValidationError::new(
                    "platform.metadata.loaded_library",
                    "must accompany portable loaded-library evidence",
                ));
            }
            if let Some(file) = metadata.loaded_library {
                if file.device_id == 0 || file.inode == 0 {
                    return Err(EventValidationError::new(
                        "platform.metadata.loaded_library",
                        "requires a non-zero file identity",
                    ));
                }
                if file.mode & 0o170000 != 0o100000 {
                    return Err(EventValidationError::new(
                        "platform.metadata.loaded_library.mode",
                        "must identify a regular file",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Portable virtual-memory operations retained by the event pipeline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryOperation {
    /// A new virtual-memory mapping was created successfully.
    MappingCreated,
    /// Protections on an existing virtual-memory range changed successfully.
    ProtectionChanged,
}

impl Display for MemoryOperation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MappingCreated => "mapping_created",
            Self::ProtectionChanged => "protection_changed",
        })
    }
}

/// Portable page-protection state after a successful memory operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryProtection {
    /// The range may be read.
    pub readable: bool,
    /// The range may be written.
    pub writable: bool,
    /// The range may be executed.
    pub executable: bool,
}

impl MemoryProtection {
    /// Converts the portable booleans to Linux's low PROT_READ/WRITE/EXEC bits.
    const fn linux_bits(self) -> u64 {
        (self.readable as u64) | ((self.writable as u64) << 1) | ((self.executable as u64) << 2)
    }
}

/// Portable backing class for an affected virtual-memory range.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBacking {
    /// The mapping was created without a file backing object.
    Anonymous,
    /// The mapping was created from a file descriptor or equivalent object.
    FileBacked,
    /// A Linux memory-file descriptor was correlated with the mapping.
    Memfd,
    /// A regular backing file had no remaining directory links when correlated.
    DeletedFile,
    /// The source could not establish the range's backing reliably.
    Unknown,
}

impl Display for MemoryBacking {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Anonymous => "anonymous",
            Self::FileBacked => "file_backed",
            Self::Memfd => "memfd",
            Self::DeletedFile => "deleted_file",
            Self::Unknown => "unknown",
        })
    }
}

/// Strength of the evidence represented by a memory-activity record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryEvidenceKind {
    /// One collection source directly observed the completed operation.
    DirectObservation,
    /// Multiple bounded observations were correlated into an inference.
    CorrelatedInference,
}

/// Bounded identity of an ELF shared object mapped executable by a process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedLibrary {
    /// Lossless mapped-file path observed through procfs.
    pub path: FilePath,
    /// Portable object format verified from bounded file-header reads.
    pub format: LibraryFormat,
    /// Lexical path context used by later anomaly and baseline logic.
    pub path_context: LibraryPathContext,
}

impl LoadedLibrary {
    fn validate(&self) -> Result<(), EventValidationError> {
        self.path.validate()?;
        if self.path.kind() != FilePathKind::Absolute {
            return Err(EventValidationError::new(
                "loaded_library.path",
                "must be absolute",
            ));
        }
        if let FilePath::UnixBytes { value, .. } = &self.path {
            if self.path_context != classify_unix_library_path(value) {
                return Err(EventValidationError::new(
                    "loaded_library.path_context",
                    "does not match the observed Unix path",
                ));
            }
        }
        Ok(())
    }
}

/// Executable-object format verified for a loaded library.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryFormat {
    /// Executable and Linkable Format dynamic object.
    Elf,
}

impl Display for LibraryFormat {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Elf => "elf",
        })
    }
}

/// Security-relevant lexical context of a mapped library path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryPathContext {
    /// Conventional operating-system library roots.
    SystemLibrary,
    /// `/tmp` or `/var/tmp`.
    Temporary,
    /// `/dev/shm`.
    SharedMemory,
    /// A conventional user home root.
    UserHome,
    /// An absolute path outside the explicitly classified roots.
    Other,
}

impl Display for LibraryPathContext {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SystemLibrary => "system_library",
            Self::Temporary => "temporary",
            Self::SharedMemory => "shared_memory",
            Self::UserHome => "user_home",
            Self::Other => "other",
        })
    }
}

impl LibraryPathContext {
    /// Classifies one absolute Unix path without resolving or normalizing it.
    pub fn from_unix_path(path: &[u8]) -> Self {
        classify_unix_library_path(path)
    }
}

impl Display for MemoryEvidenceKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DirectObservation => "direct_observation",
            Self::CorrelatedInference => "correlated_inference",
        })
    }
}

/// Platform-specific memory metadata isolated from the portable event core.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum MemoryActivityPlatformMetadata {
    /// Linux syscall and thread metadata available at collection time.
    Linux(LinuxMemoryActivityMetadata),
}

/// Linux flags retained from one successful memory-management syscall.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxMemoryActivityMetadata {
    /// Kernel task/thread identifier that performed the operation.
    pub tid: u32,
    /// Raw successful `mmap` or `mprotect` protection flags.
    pub protection_flags: u64,
    /// Raw successful `mmap` flags; absent for `mprotect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_flags: Option<u64>,
    /// File identity retained only for a correlated loaded-library mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_library: Option<LinuxLoadedLibraryMetadata>,
}

/// Linux file identity and mode for a correlated loaded-library mapping.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxLoadedLibraryMetadata {
    /// Filesystem device containing the mapped object.
    pub device_id: u64,
    /// Inode of the mapped object.
    pub inode: u64,
    /// Raw Linux file type and permission bits.
    pub mode: u32,
    /// Numeric owner user identifier.
    pub owner_uid: u32,
}

impl LinuxMemoryActivityMetadata {
    // Linux uses this value across its supported native architectures. Keep it
    // private to validation so portable consumers never depend on UAPI bits.
    const MAP_ANONYMOUS: u64 = 0x20;
}

/// Successful access by one stable process generation to another.
///
/// This event is neutral telemetry: debuggers, profilers, and diagnostic tools
/// can legitimately access another process. It deliberately carries no target
/// memory, register values, or user-space pointer arguments.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessAccessEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus the source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Process that performed the operation.
    pub actor: ProcessIdentity,
    /// Process against which the operation succeeded.
    pub target: ProcessIdentity,
    /// Portable semantic class of the access.
    pub operation: ProcessAccessOperation,
    /// Strength of evidence binding the two process generations.
    pub evidence: EvidenceStrength,
    /// Host and boot session on which the operation was observed.
    pub host: HostIdentity,
    /// Optional platform fields kept out of portable detection semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<ProcessAccessPlatformMetadata>,
}

impl ProcessAccessEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.actor, &self.target])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            PROCESS_ACCESS_EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != PROCESS_ACCESS_EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("actor", &self.actor)?;
        validate_process_identity("target", &self.target)?;
        if self.actor.pid == self.target.pid {
            return Err(EventValidationError::new(
                "target.pid",
                "must identify a different process",
            ));
        }
        if self.actor.start_time_monotonic_ns.is_none() {
            return Err(EventValidationError::new(
                "actor.start_time_monotonic_ns",
                "is required for cross-process attribution",
            ));
        }
        if self.target.start_time_monotonic_ns.is_none() {
            return Err(EventValidationError::new(
                "target.start_time_monotonic_ns",
                "is required for cross-process attribution",
            ));
        }

        if let Some(ProcessAccessPlatformMetadata::Linux(metadata)) = &self.platform {
            if metadata.write_confirmed && self.operation != ProcessAccessOperation::Write {
                return Err(EventValidationError::new(
                    "platform.metadata.write_confirmed",
                    "requires a successful cross-process write",
                ));
            }
            if metadata.tid == 0 {
                return Err(EventValidationError::new(
                    "platform.metadata.tid",
                    "must be non-zero",
                ));
            }
            match metadata.mechanism {
                LinuxProcessAccessMechanism::Ptrace => {
                    let request = metadata.ptrace_request.ok_or_else(|| {
                        EventValidationError::new(
                            "platform.metadata.ptrace_request",
                            "is required for ptrace access",
                        )
                    })?;
                    if self.operation != process_access_operation_from_linux_ptrace(request) {
                        return Err(EventValidationError::new(
                            "operation",
                            "does not match the Linux ptrace request",
                        ));
                    }
                }
                LinuxProcessAccessMechanism::ProcessVmWritev => {
                    if metadata.ptrace_request.is_some() {
                        return Err(EventValidationError::new(
                            "platform.metadata.ptrace_request",
                            "must be absent for process_vm_writev access",
                        ));
                    }
                    if self.operation != ProcessAccessOperation::Write {
                        return Err(EventValidationError::new(
                            "operation",
                            "must be write for process_vm_writev access",
                        ));
                    }
                }
                LinuxProcessAccessMechanism::ProcMem => {
                    if metadata.ptrace_request.is_some() {
                        return Err(EventValidationError::new(
                            "platform.metadata.ptrace_request",
                            "must be absent for proc_mem access",
                        ));
                    }
                    if self.operation != ProcessAccessOperation::Write {
                        return Err(EventValidationError::new(
                            "operation",
                            "must be write for proc_mem access",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Portable semantic class of a successful cross-process access operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAccessOperation {
    /// Began tracing or debugging another process.
    Attach,
    /// Read state, registers, or memory from another process.
    Read,
    /// Wrote state, registers, or memory in another process.
    Write,
    /// Changed or resumed another process's execution state.
    Control,
    /// A successful platform operation outside the classified set.
    Other,
}

impl Display for ProcessAccessOperation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Attach => "attach",
            Self::Read => "read",
            Self::Write => "write",
            Self::Control => "control",
            Self::Other => "other",
        })
    }
}

/// Platform-specific cross-process access metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum ProcessAccessPlatformMetadata {
    /// Linux syscall and thread metadata.
    Linux(LinuxProcessAccessMetadata),
}

/// Linux metadata for one successful cross-process operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxProcessAccessMetadata {
    /// Kernel success proves a write operation; target-generation attribution
    /// may remain correlated and this flag does not upgrade that evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write_confirmed: bool,
    /// Kernel task/thread identifier that performed the operation.
    pub tid: u32,
    /// Linux mechanism that performed the access.
    pub mechanism: LinuxProcessAccessMechanism,
    /// Numeric ptrace request, present only for `ptrace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptrace_request: Option<u64>,
}

/// Linux mechanism used to access another process.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxProcessAccessMechanism {
    /// The Linux `ptrace` syscall.
    Ptrace,
    /// The Linux `process_vm_writev` syscall.
    ProcessVmWritev,
    /// A write through Linux `/proc/<pid>/mem`.
    ProcMem,
}

impl Display for LinuxProcessAccessMechanism {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ptrace => "ptrace",
            Self::ProcessVmWritev => "process_vm_writev",
            Self::ProcMem => "proc_mem",
        })
    }
}

/// Classifies one numeric Linux `ptrace` request without retaining its data.
pub const fn process_access_operation_from_linux_ptrace(request: u64) -> ProcessAccessOperation {
    match request {
        16 | 0x4206 => ProcessAccessOperation::Attach,
        1 | 2 | 3 | 12 | 14 | 18 | 0x4201 | 0x4202 | 0x4204 | 0x4209 | 0x420a | 0x420c | 0x420d
        | 0x420e | 0x420f => ProcessAccessOperation::Read,
        4 | 5 | 6 | 13 | 15 | 19 | 0x4203 | 0x4205 | 0x420b => ProcessAccessOperation::Write,
        7 | 8 | 9 | 17 | 24 | 0x4200 | 0x4207 | 0x4208 => ProcessAccessOperation::Control,
        _ => ProcessAccessOperation::Other,
    }
}

/// Normalized transport connection associated with a stable process identity.
///
/// Source and destination follow packet-flow semantics rather than always
/// meaning local and remote. For outbound traffic the local endpoint is the
/// source; for inbound traffic the remote peer is the source. A failed or
/// result-unknown attempt may lack a source because no local address or port
/// was assigned. Successful records require the complete endpoint pair.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConnectEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus an optional source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Process that initiated or accepted the connection.
    pub process: ProcessIdentity,
    /// Transport protocol whose endpoint tuple was observed.
    pub protocol: NetworkTransportProtocol,
    /// Packet-flow source when it was available from the collector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<NetworkEndpoint>,
    /// Packet-flow destination observed at the socket boundary.
    pub destination: NetworkEndpoint,
    /// Whether traffic enters or leaves the monitored host.
    pub direction: NetworkDirection,
    /// Result known to the collection source.
    pub outcome: NetworkConnectionOutcome,
}

impl NetworkConnectEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        self.destination
            .validate_scope("destination.ipv6_scope_id")?;
        if let Some(source) = &self.source {
            source.validate_scope("source.ipv6_scope_id")?;
            if source.address.is_ipv4() != self.destination.address.is_ipv4() {
                return Err(EventValidationError::new(
                    "source.address",
                    "must use the same address family as destination.address",
                ));
            }
        } else if self.outcome == NetworkConnectionOutcome::Succeeded {
            return Err(EventValidationError::new(
                "source",
                "is required for a successful connection",
            ));
        }
        Ok(())
    }
}

/// Completed TCP socket observed from establishment or acceptance through
/// close. The byte fields are local TCP counters; they are not payload capture
/// and do not imply a request-to-process causal link.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkFlowEvent {
    /// Version controlling the event shape.
    pub schema_version: u32,
    /// Identifier unique within a host boot.
    pub event_id: String,
    /// Exact canonical connection observation for the same socket.
    pub connection_event_id: String,
    /// Wall-clock observation and monotonic close time.
    pub timestamp: EventTimestamp,
    /// Source host and boot.
    pub host: HostIdentity,
    /// Original initiating or accepting process generation.
    pub process: ProcessIdentity,
    /// Packet-flow source endpoint.
    pub source: NetworkEndpoint,
    /// Packet-flow destination endpoint.
    pub destination: NetworkEndpoint,
    /// Direction relative to the monitored host.
    pub direction: NetworkDirection,
    /// Monotonic time when the socket was established or accepted.
    pub started_monotonic_ns: u64,
    /// Elapsed nanoseconds through the observed TCP close callback.
    pub duration_ns: u64,
    /// Locally sent bytes acknowledged by the remote TCP stack.
    pub tcp_bytes_acked: u64,
    /// Bytes received by the local TCP stack.
    pub tcp_bytes_received: u64,
}

impl NetworkFlowEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        validate_event_identifier("connection_event_id", &self.connection_event_id)?;
        if self.timestamp.observed_unix_ns == 0 || self.started_monotonic_ns == 0 {
            return Err(EventValidationError::new("timestamp", "must be non-zero"));
        }
        let end = self.timestamp.source_monotonic_ns.ok_or_else(|| {
            EventValidationError::new("timestamp.source_monotonic_ns", "is required")
        })?;
        if end < self.started_monotonic_ns || end - self.started_monotonic_ns != self.duration_ns {
            return Err(EventValidationError::new(
                "duration_ns",
                "must equal observed close minus start",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        self.source.validate_scope("source.ipv6_scope_id")?;
        self.destination
            .validate_scope("destination.ipv6_scope_id")?;
        if self.source.address.is_ipv4() != self.destination.address.is_ipv4() {
            return Err(EventValidationError::new(
                "source.address",
                "must match destination address family",
            ));
        }
        Ok(())
    }
}

/// Internet transport protocol represented by a connection event.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkTransportProtocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol socket association.
    Udp,
}

impl Display for NetworkTransportProtocol {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// Direction of a connection relative to the monitored host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkDirection {
    /// The monitored process initiated traffic toward a remote destination.
    Outbound,
    /// The monitored process accepted traffic initiated by a remote source.
    Inbound,
}

impl Display for NetworkDirection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        })
    }
}

/// Connection result known to the collection source.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkConnectionOutcome {
    /// The source observed an attempt but not its completion result.
    Unknown,
    /// The connection or socket association succeeded.
    Succeeded,
    /// The operation completed unsuccessfully.
    Failed,
}

impl Display for NetworkConnectionOutcome {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unknown => "unknown",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        })
    }
}

/// Normalized privilege attempt or confirmed credential transition.
///
/// This event deliberately classifies the mechanism separately from its
/// platform-specific detail. Detection can reason about a privilege mediator
/// without embedding Linux command names such as `sudo` in portable rules.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeChangeEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus an optional source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Process requesting or receiving the privilege change.
    pub process: ProcessIdentity,
    /// Whether this record describes an attempt or a confirmed state change.
    pub event_kind: PrivilegeEventKind,
    /// Portable class of mechanism involved in the operation.
    pub mechanism: PrivilegeMechanism,
    /// Bounded source-specific detail such as `sudo` or `setresuid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism_detail: Option<String>,
    /// Credential state held by the requesting process before the operation.
    pub requesting_identity: CredentialIdentity,
    /// Requested or resulting credential state when it is known reliably.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_identity: Option<CredentialIdentity>,
    /// Result known to the collection source.
    pub outcome: PrivilegeOutcome,
    /// Whether the operation had an associated terminal, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty_present: Option<bool>,
}

impl PrivilegeChangeEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        validate_credential_identity(
            &self.requesting_identity,
            "requesting_identity.user_id",
            "requesting_identity.effective_user_id",
            "requesting_identity.primary_group_id",
            "requesting_identity.effective_group_id",
        )?;
        if let Some(target) = &self.target_identity {
            validate_credential_identity(
                target,
                "target_identity.user_id",
                "target_identity.effective_user_id",
                "target_identity.primary_group_id",
                "target_identity.effective_group_id",
            )?;
        }
        if let Some(detail) = &self.mechanism_detail {
            validate_event_text("mechanism_detail", detail, 256)?;
        } else if self.mechanism == PrivilegeMechanism::Other {
            return Err(EventValidationError::new(
                "mechanism_detail",
                "is required when mechanism is other",
            ));
        }
        if self.event_kind == PrivilegeEventKind::CredentialTransition {
            if self.target_identity.is_none() {
                return Err(EventValidationError::new(
                    "target_identity",
                    "is required for a credential transition",
                ));
            }
            if self.outcome != PrivilegeOutcome::Succeeded {
                return Err(EventValidationError::new(
                    "outcome",
                    "a credential transition must have succeeded",
                ));
            }
        }
        Ok(())
    }
}

/// Semantic kind of normalized privilege event.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeEventKind {
    /// An operation was requested but may not have changed credentials.
    Attempt,
    /// The source confirmed that the process credential state changed.
    CredentialTransition,
}

impl Display for PrivilegeEventKind {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Attempt => "attempt",
            Self::CredentialTransition => "credential_transition",
        })
    }
}

/// Portable class of mechanism involved in a privilege operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeMechanism {
    /// A direct operating-system credential-changing system call.
    CredentialSystemCall,
    /// Set-user-ID or set-group-ID executable metadata changed credentials.
    ExecutableSetId,
    /// Executable file capabilities or equivalent privileges were applied.
    ExecutableFileCapability,
    /// A user-space privilege mediator initiated the operation.
    PrivilegeMediator,
    /// An authentication or authorization framework reported the operation.
    AuthenticationFramework,
    /// A platform-native privilege or token facility changed authority.
    PlatformPrivilege,
    /// A bounded source detail identifies a mechanism outside these classes.
    Other,
}

impl Display for PrivilegeMechanism {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CredentialSystemCall => "credential_system_call",
            Self::ExecutableSetId => "executable_set_id",
            Self::ExecutableFileCapability => "executable_file_capability",
            Self::PrivilegeMediator => "privilege_mediator",
            Self::AuthenticationFramework => "authentication_framework",
            Self::PlatformPrivilege => "platform_privilege",
            Self::Other => "other",
        })
    }
}

/// Outcome known to the source reporting a privilege operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeOutcome {
    /// The source observed an attempt but cannot determine its result.
    Unknown,
    /// The requested operation completed successfully.
    Succeeded,
    /// The operation failed without a more specific denial result.
    Failed,
    /// Policy or authentication explicitly denied the operation.
    Denied,
}

impl Display for PrivilegeOutcome {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unknown => "unknown",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
        })
    }
}

/// Normalized process-exit event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessExitEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus the source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Exiting process, including fork-time identity when it was observed.
    pub process: ProcessIdentity,
    /// Optional platform details kept out of portable detection fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<ProcessPlatformMetadata>,
}

impl ProcessExitEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        if let Some(ProcessPlatformMetadata::Linux(metadata)) = &self.platform {
            if metadata.kernel_exec_proof.is_some() {
                return Err(EventValidationError::new(
                    "platform.metadata.kernel_exec_proof",
                    "is valid only for a successful process exec",
                ));
            }
        }
        match &self.platform {
            Some(ProcessPlatformMetadata::Linux(metadata)) if metadata.tid == 0 => Err(
                EventValidationError::new("platform.metadata.tid", "must be non-zero"),
            ),
            Some(ProcessPlatformMetadata::Linux(_)) | None => Ok(()),
        }
    }
}

/// Normalized successful process-execution event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessExecEvent {
    /// Version controlling the meaning and shape of this event.
    pub schema_version: u32,
    /// Identifier unique within a host boot session.
    pub event_id: String,
    /// Wall-clock observation time plus an optional source monotonic timestamp.
    pub timestamp: EventTimestamp,
    /// Host and boot session on which the event was observed.
    pub host: HostIdentity,
    /// Executing process. Start time is absent until the collector captures it.
    pub process: ProcessIdentity,
    /// Parent process when available from a race-safe source.
    pub parent: Option<ProcessIdentity>,
    /// User and primary group associated with the execution.
    pub user: UserIdentity,
    /// Executable metadata available at collection time.
    pub executable: ExecutableIdentity,
    /// Optional platform details kept out of portable detection fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<ProcessPlatformMetadata>,
}

impl ProcessExecEvent {
    fn validate(&self) -> Result<(), EventValidationError> {
        validate_generation_schema(
            self.schema_version,
            &self.host,
            std::iter::once(&self.process).chain(self.parent.iter()),
        )?;
        let schema_version = if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if self.schema_version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION {
            let proof = match &self.platform {
                Some(ProcessPlatformMetadata::Linux(m)) => m.kernel_exec_proof,
                _ => None,
            };
            if proof.is_none_or(|p| {
                Some(p.task_start_monotonic_ns) != self.process.start_time_monotonic_ns
            }) {
                return Err(EventValidationError::new(
                    "process.generation_domain",
                    "exact exec birth must match same-hook kernel proof",
                ));
            }
        }
        if schema_version != EVENT_SCHEMA_VERSION
            && schema_version != PROCESS_EXEC_EVENT_SCHEMA_VERSION
            && schema_version != PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
            && schema_version != PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
        {
            return Err(EventValidationError::new(
                "schema_version",
                "unsupported event schema version",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if self.timestamp.observed_unix_ns == 0 {
            return Err(EventValidationError::new(
                "timestamp.observed_unix_ns",
                "must be non-zero",
            ));
        }
        validate_event_identifier("host.boot_session_id", &self.host.boot_session_id)?;
        if let Some(host_id) = &self.host.host_id {
            validate_event_identifier("host.host_id", host_id)?;
        }
        validate_process_identity("process", &self.process)?;
        if let Some(parent) = &self.parent {
            validate_process_identity("parent", parent)?;
        }
        validate_event_text("user.user_id", &self.user.user_id, 256)?;
        if let Some(group_id) = &self.user.primary_group_id {
            validate_event_text("user.primary_group_id", group_id, 256)?;
        }
        validate_event_text("executable.command", &self.executable.command, 256)?;
        if let Some(path) = &self.executable.path {
            validate_event_text("executable.path", path, 4_096)?;
        }
        validate_arguments(self.executable.arguments.as_deref())?;
        match (self.executable.backing, self.executable.backing_evidence) {
            (Some(ExecutableBacking::Memfd), Some(EvidenceStrength::CorrelatedInference))
            | (None, None) => {}
            (Some(_), None) => {
                return Err(EventValidationError::new(
                    "executable.backing_evidence",
                    "is required when executable backing is present",
                ));
            }
            (None, Some(_)) => {
                return Err(EventValidationError::new(
                    "executable.backing",
                    "is required when backing evidence is present",
                ));
            }
            (Some(ExecutableBacking::Memfd), Some(EvidenceStrength::DirectObservation)) => {
                return Err(EventValidationError::new(
                    "executable.backing_evidence",
                    "memfd backing must be labeled as a correlated inference",
                ));
            }
        }
        if let Some(ProcessPlatformMetadata::Linux(metadata)) = &self.platform {
            if let Some(proof) = metadata.kernel_exec_proof {
                if proof.task_start_monotonic_ns == 0
                    || proof.self_exec_id == 0
                    || (schema_version == PROCESS_EXEC_EVENT_SCHEMA_VERSION
                        && proof.main_executable_file.is_some())
                    || ((schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                        || schema_version == PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION)
                        && proof.main_executable_file.is_none())
                    || schema_version == EVENT_SCHEMA_VERSION
                {
                    return Err(EventValidationError::new(
                        "platform.metadata.kernel_exec_proof",
                        "requires matching schema and nonzero same-hook fields",
                    ));
                }
                if let Some(file) = proof.main_executable_file {
                    if file.inode == 0 || file.device_major > 0xfff || file.device_minor > 0xfffff {
                        return Err(EventValidationError::new(
                            "platform.metadata.kernel_exec_proof.main_executable_file",
                            "requires a nonzero inode and valid Linux device numbers",
                        ));
                    }
                }
                if schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                    && (self.process.start_time_monotonic_ns.is_none()
                        || self.timestamp.source_monotonic_ns.is_none()
                        || self.timestamp.source_monotonic_ns < Some(proof.task_start_monotonic_ns)
                        || metadata.tid != self.process.pid)
                {
                    return Err(EventValidationError::new(
                        "platform.metadata.kernel_exec_proof",
                        "schema 3 requires exact process and event identity",
                    ));
                }
                if schema_version == PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
                    && (self.process.start_time_monotonic_ns.is_some()
                        || self
                            .parent
                            .as_ref()
                            .is_some_and(|parent| parent.start_time_monotonic_ns.is_some())
                        || self.timestamp.source_monotonic_ns.is_none()
                        || self.timestamp.source_monotonic_ns < Some(proof.task_start_monotonic_ns)
                        || metadata.tid != self.process.pid
                        || metadata.cgroup_id.is_none_or(|cgroup_id| cgroup_id == 0)
                        || metadata.execution_mechanism.is_some()
                        || self.executable.path.is_some()
                        || self.executable.arguments.is_some()
                        || self.executable.backing.is_some())
                {
                    return Err(EventValidationError::new(
                        "platform.metadata.kernel_exec_proof",
                        "schema 4 requires same-hook proof and explicitly unavailable fork history",
                    ));
                }
            } else if schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                || schema_version == PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
            {
                return Err(EventValidationError::new(
                    "platform.metadata.kernel_exec_proof",
                    "schema 3 or 4 requires same-hook exec and main-file identity",
                ));
            }
        } else if schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
            || schema_version == PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
        {
            return Err(EventValidationError::new(
                "platform.metadata.kernel_exec_proof",
                "schema 3 or 4 requires Linux same-hook proof",
            ));
        }
        match &self.platform {
            Some(ProcessPlatformMetadata::Linux(metadata)) if metadata.tid == 0 => Err(
                EventValidationError::new("platform.metadata.tid", "must be non-zero"),
            ),
            Some(ProcessPlatformMetadata::Linux(metadata))
                if self.executable.backing.is_some() && metadata.execution_mechanism.is_none() =>
            {
                Err(EventValidationError::new(
                    "platform.metadata.execution_mechanism",
                    "is required for correlated executable backing",
                ))
            }
            Some(ProcessPlatformMetadata::Linux(_)) if self.executable.backing.is_some() => Ok(()),
            None if self.executable.backing.is_some() => Err(EventValidationError::new(
                "platform",
                "is required for correlated executable backing",
            )),
            Some(ProcessPlatformMetadata::Linux(_)) | None => Ok(()),
        }
    }
}

/// Common timestamp representation for normalized events.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventTimestamp {
    /// Nanoseconds since the Unix epoch when user space observed the event.
    pub observed_unix_ns: u64,
    /// Source monotonic timestamp when the collector provides one.
    pub source_monotonic_ns: Option<u64>,
}

/// Identity of the host that observed the event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentity {
    /// Operating-system family that produced the event.
    pub operating_system: OperatingSystem,
    /// Stable installation identity when configured.
    pub host_id: Option<String>,
    /// Identifier distinguishing the current host boot from PID reuse in another boot.
    pub boot_session_id: String,
}

/// Operating-system family associated with normalized telemetry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperatingSystem {
    /// Linux kernel telemetry.
    Linux,
    /// Microsoft Windows telemetry reserved for a future collector.
    Windows,
    /// Apple macOS telemetry reserved for a future collector.
    Macos,
}

/// Portable user and primary-group identifiers represented in platform syntax.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserIdentity {
    /// Platform user identifier, such as a decimal Linux UID or Windows SID.
    pub user_id: String,
    /// Platform primary-group identifier when available.
    pub primary_group_id: Option<String>,
}

/// Portable credential state before or after a privilege operation.
///
/// Identifiers use the source platform's stable textual representation. Linux
/// collectors use decimal UID/GID values; future Windows collectors can use
/// SIDs without changing portable detection structures.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialIdentity {
    /// Real or primary user identity.
    pub user_id: String,
    /// Effective user identity when the platform distinguishes it.
    pub effective_user_id: Option<String>,
    /// Real or primary group identity when available.
    pub primary_group_id: Option<String>,
    /// Effective group identity when the platform distinguishes it.
    pub effective_group_id: Option<String>,
}

/// Platform-neutral endpoint for an IPv4 or IPv6 connection.
///
/// DNS names are intentionally excluded because collectors observe numeric
/// socket addresses and DNS association is a separate, potentially ambiguous
/// enrichment step. Port zero is retained because a failed or malformed
/// connection attempt can still be security-relevant evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEndpoint {
    /// Numeric IPv4 or IPv6 address observed at the socket boundary.
    pub address: IpAddr,
    /// Transport port in host byte order, including zero when observed.
    pub port: u16,
    /// Non-zero interface scope for a scoped IPv6 address when supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_scope_id: Option<u32>,
}

impl NetworkEndpoint {
    /// Rejects non-canonical address and scope combinations.
    pub fn validate(&self) -> Result<(), EventValidationError> {
        self.validate_scope("network_endpoint.ipv6_scope_id")
    }

    fn validate_scope(&self, field: &'static str) -> Result<(), EventValidationError> {
        match (self.address, self.ipv6_scope_id) {
            (IpAddr::V4(_), Some(_)) => Err(EventValidationError::new(
                field,
                "must be absent for an IPv4 address",
            )),
            (IpAddr::V6(_), Some(0)) => Err(EventValidationError::new(
                field,
                "must be non-zero when present",
            )),
            (IpAddr::V4(_) | IpAddr::V6(_), None | Some(_)) => Ok(()),
        }
    }
}

impl Display for NetworkEndpoint {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match (self.address, self.ipv6_scope_id) {
            (IpAddr::V4(address), None) => write!(formatter, "{address}:{}", self.port),
            (IpAddr::V6(address), Some(scope)) => {
                write!(formatter, "[{address}%{scope}]:{}", self.port)
            }
            (IpAddr::V6(address), None) => write!(formatter, "[{address}]:{}", self.port),
            // Validation rejects this combination. Retaining a deterministic
            // display avoids panicking if unvalidated data is logged locally.
            (IpAddr::V4(address), Some(scope)) => {
                write!(formatter, "{address}%{scope}:{}", self.port)
            }
        }
    }
}

/// Lossless, platform-aware filesystem path observed by a collector.
///
/// The serialized `value` is lowercase hexadecimal. Unix-family paths retain
/// their original bytes, including non-UTF-8 names. Windows paths retain their
/// original UTF-16 code units, including unpaired surrogates. Consumers should
/// use [`Self::escaped_display`] rather than interpreting the raw value as text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "encoding", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilePath {
    /// Path represented by the bytes accepted by a Unix-family kernel.
    UnixBytes {
        /// Whether the observed byte sequence is absolute or relative.
        kind: FilePathKind,
        /// Exact path bytes encoded as lowercase hexadecimal in serialized data.
        #[serde(with = "unix_path_hex")]
        value: Vec<u8>,
    },
    /// Path represented by Windows UTF-16 code units.
    WindowsUtf16 {
        /// Whether the path is absolute, relative, or dependent on drive/root context.
        kind: FilePathKind,
        /// Exact UTF-16 units encoded as lowercase hexadecimal in serialized data.
        #[serde(with = "windows_path_hex")]
        value: Vec<u16>,
    },
}

impl FilePath {
    /// Creates a validated Unix-family path without requiring UTF-8.
    pub fn from_unix_bytes(value: Vec<u8>) -> Result<Self, EventValidationError> {
        let path = Self::UnixBytes {
            kind: classify_unix_path(&value),
            value,
        };
        path.validate()?;
        Ok(path)
    }

    /// Creates a validated Windows path without discarding invalid UTF-16 units.
    pub fn from_windows_utf16(value: Vec<u16>) -> Result<Self, EventValidationError> {
        let path = Self::WindowsUtf16 {
            kind: classify_windows_path(&value),
            value,
        };
        path.validate()?;
        Ok(path)
    }

    /// Returns the absolute/relative classification carried by this path.
    pub const fn kind(&self) -> FilePathKind {
        match self {
            Self::UnixBytes { kind, .. } | Self::WindowsUtf16 { kind, .. } => *kind,
        }
    }

    /// Rejects empty, oversized, NUL-containing, or misclassified paths.
    pub fn validate(&self) -> Result<(), EventValidationError> {
        match self {
            Self::UnixBytes { kind, value } => {
                validate_path_length("file_path.value", value.len(), MAX_UNIX_PATH_BYTES)?;
                if value.contains(&0) {
                    return Err(EventValidationError::new(
                        "file_path.value",
                        "contains a NUL byte",
                    ));
                }
                if *kind != classify_unix_path(value) {
                    return Err(EventValidationError::new(
                        "file_path.kind",
                        "does not match the encoded Unix path",
                    ));
                }
                Ok(())
            }
            Self::WindowsUtf16 { kind, value } => {
                validate_path_length("file_path.value", value.len(), MAX_WINDOWS_PATH_CODE_UNITS)?;
                if value.contains(&0) {
                    return Err(EventValidationError::new(
                        "file_path.value",
                        "contains a NUL code unit",
                    ));
                }
                if *kind != classify_windows_path(value) {
                    return Err(EventValidationError::new(
                        "file_path.kind",
                        "does not match the encoded Windows path",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Produces an ASCII-only representation safe for logs and terminals.
    ///
    /// This display is separate from the exact serialized value. Non-ASCII,
    /// control, invalid UTF-8, and unpaired UTF-16 data is escaped rather than
    /// replaced, so visually deceptive path bytes remain apparent.
    pub fn escaped_display(&self) -> String {
        match self {
            Self::UnixBytes { value, .. } => escape_unix_path(value),
            Self::WindowsUtf16 { value, .. } => escape_windows_path(value),
        }
    }
}

/// Relationship between a path and the source platform's root context.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FilePathKind {
    /// Fully qualified from a filesystem root, drive, or UNC namespace.
    Absolute,
    /// Interpreted relative to the process working directory.
    Relative,
    /// Windows drive-relative or root-relative path requiring ambient context.
    ContextRelative,
}

fn validate_path_length(
    field: &'static str,
    length: usize,
    maximum: usize,
) -> Result<(), EventValidationError> {
    if length == 0 {
        return Err(EventValidationError::new(field, "must not be empty"));
    }
    if length > maximum {
        return Err(EventValidationError::new(field, "exceeds the size limit"));
    }
    Ok(())
}

fn classify_unix_path(value: &[u8]) -> FilePathKind {
    if value.first() == Some(&b'/') {
        FilePathKind::Absolute
    } else {
        FilePathKind::Relative
    }
}

fn classify_unix_library_path(value: &[u8]) -> LibraryPathContext {
    let within = |root: &[u8]| {
        value == root
            || value
                .strip_prefix(root)
                .is_some_and(|suffix| suffix.first() == Some(&b'/'))
    };
    if within(b"/tmp") || within(b"/var/tmp") {
        LibraryPathContext::Temporary
    } else if within(b"/dev/shm") {
        LibraryPathContext::SharedMemory
    } else if within(b"/home") || within(b"/root") {
        LibraryPathContext::UserHome
    } else if within(b"/lib") || within(b"/lib64") || within(b"/usr/lib") || within(b"/usr/lib64") {
        LibraryPathContext::SystemLibrary
    } else {
        LibraryPathContext::Other
    }
}

fn classify_windows_path(value: &[u16]) -> FilePathKind {
    let is_separator = |unit| unit == u16::from(b'\\') || unit == u16::from(b'/');
    let has_drive = value.len() >= 2
        && u8::try_from(value[0]).is_ok_and(|unit| unit.is_ascii_alphabetic())
        && value[1] == b':' as u16;
    let has_namespace_root = value.len() >= 2 && is_separator(value[0]) && is_separator(value[1]);
    let has_drive_root = value.len() >= 3 && has_drive && is_separator(value[2]);

    if has_namespace_root || has_drive_root {
        FilePathKind::Absolute
    } else if value.first().is_some_and(|unit| is_separator(*unit)) || has_drive {
        FilePathKind::ContextRelative
    } else {
        FilePathKind::Relative
    }
}

fn escape_unix_path(value: &[u8]) -> String {
    value
        .iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect()
}

fn escape_windows_path(value: &[u16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut escaped = String::new();
    for decoded in char::decode_utf16(value.iter().copied()) {
        match decoded {
            Ok(character) => escaped.extend(character.escape_default()),
            Err(error) => {
                let unit = error.unpaired_surrogate();
                escaped.push_str("\\u{");
                for shift in [12, 8, 4, 0] {
                    escaped.push(char::from(HEX[usize::from((unit >> shift) & 0xf)]));
                }
                escaped.push('}');
            }
        }
    }
    escaped
}

fn encode_hex_bytes(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut encoded = String::with_capacity(value.len().saturating_mul(2));
    for byte in value {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

mod unix_path_hex {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    use super::{MAX_UNIX_PATH_BYTES, decode_hex_nibble, encode_hex_bytes};

    pub(super) fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_hex_bytes(value))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > MAX_UNIX_PATH_BYTES.saturating_mul(2) {
            return Err(D::Error::custom("Unix path exceeds the encoded size limit"));
        }
        if encoded.len() % 2 != 0 {
            return Err(D::Error::custom("Unix path hex must contain byte pairs"));
        }

        encoded
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let high = decode_hex_nibble(pair[0])
                    .ok_or_else(|| D::Error::custom("Unix path hex must be lowercase"))?;
                let low = decode_hex_nibble(pair[1])
                    .ok_or_else(|| D::Error::custom("Unix path hex must be lowercase"))?;
                Ok((high << 4) | low)
            })
            .collect()
    }
}

mod windows_path_hex {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    use super::{MAX_WINDOWS_PATH_CODE_UNITS, decode_hex_nibble};

    pub(super) fn serialize<S>(value: &[u16], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        const HEX: &[u8; 16] = b"0123456789abcdef";

        let mut encoded = String::with_capacity(value.len().saturating_mul(4));
        for unit in value {
            for shift in [12, 8, 4, 0] {
                encoded.push(char::from(HEX[usize::from((unit >> shift) & 0xf)]));
            }
        }
        serializer.serialize_str(&encoded)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > MAX_WINDOWS_PATH_CODE_UNITS.saturating_mul(4) {
            return Err(D::Error::custom(
                "Windows path exceeds the encoded size limit",
            ));
        }
        if encoded.len() % 4 != 0 {
            return Err(D::Error::custom(
                "Windows path hex must contain UTF-16 code-unit groups",
            ));
        }

        encoded
            .as_bytes()
            .chunks_exact(4)
            .map(|group| {
                let mut unit = 0_u16;
                for nibble in group {
                    let value = decode_hex_nibble(*nibble)
                        .ok_or_else(|| D::Error::custom("Windows path hex must be lowercase"))?;
                    unit = (unit << 4) | u16::from(value);
                }
                Ok(unit)
            })
            .collect()
    }
}

/// Executable information captured without implying unavailable enrichment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableIdentity {
    /// Bounded command label supplied by the source platform.
    pub command: String,
    /// Full executable path when captured reliably.
    ///
    /// This version-1 UTF-8 field predates [`FilePath`] and remains absent in
    /// current collector output. Lossless path collection requires a versioned
    /// event migration rather than silently changing this field's wire shape.
    pub path: Option<String>,
    /// Arguments when captured under the configured privacy policy.
    pub arguments: Option<Vec<String>>,
    /// Backing object class when established without inventing a path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing: Option<ExecutableBacking>,
    /// Strength of the evidence supporting [`Self::backing`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_evidence: Option<EvidenceStrength>,
}

/// Portable backing class for an executable image.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableBacking {
    /// A Linux memory-file descriptor was correlated with successful exec.
    Memfd,
}

impl Display for ExecutableBacking {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Memfd => "memfd",
        })
    }
}

/// Strength of evidence used for a derived event field.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    /// The source directly observed the represented property.
    DirectObservation,
    /// Multiple bounded observations were correlated into an inference.
    CorrelatedInference,
}

impl Display for EvidenceStrength {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DirectObservation => "direct_observation",
            Self::CorrelatedInference => "correlated_inference",
        })
    }
}

/// Platform-specific process metadata isolated from portable core fields.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "operating_system",
    content = "metadata",
    rename_all = "snake_case"
)]
#[non_exhaustive]
pub enum ProcessPlatformMetadata {
    /// Linux-only process metadata.
    Linux(LinuxProcessMetadata),
}

/// Linux-specific process fields supplied by the initial eBPF collector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxProcessMetadata {
    /// Kernel task or thread identifier.
    pub tid: u32,
    /// Current cgroup identifier when supplied by the kernel.
    pub cgroup_id: Option<u64>,
    /// Syscall family correlated with a successful executable replacement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mechanism: Option<LinuxExecutionMechanism>,
    /// Exact task generation and exec instance read at this successful-exec hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_exec_proof: Option<LinuxKernelExecProof>,
}

/// Same-hook Linux identity that distinguishes even same-file re-executions.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxKernelExecProof {
    /// `task_struct.start_time`, not the separate fork-tracepoint timestamp.
    pub task_start_monotonic_ns: u64,
    /// `task_struct.self_exec_id` after this successful exec.
    pub self_exec_id: u64,
    /// Main executable identity from the same successful-exec hook, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_executable_file: Option<LinuxExecutableFileIdentity>,
}

/// Linux device/inode identity of the main executable at successful exec.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxExecutableFileIdentity {
    /// Device major number.
    pub device_major: u32,
    /// Device minor number.
    pub device_minor: u32,
    /// Main executable inode number.
    pub inode: u64,
}

/// Linux syscall mechanism responsible for successful executable replacement.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxExecutionMechanism {
    /// `execve` selected the executable through a pathname.
    Execve,
    /// `execveat` selected the executable relative to or directly from an fd.
    Execveat,
}

impl Display for LinuxExecutionMechanism {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Execve => "execve",
            Self::Execveat => "execveat",
        })
    }
}

fn validate_generation_schema<'a>(
    version: u32,
    host: &HostIdentity,
    identities: impl IntoIterator<Item = &'a ProcessIdentity>,
) -> Result<(), EventValidationError> {
    let exact = version == EXACT_PROCESS_IDENTITY_SCHEMA_VERSION;
    if exact && host.operating_system != OperatingSystem::Linux {
        return Err(EventValidationError::new(
            "host.operating_system",
            "exact kernel birth domain requires Linux",
        ));
    }
    for identity in identities {
        if exact == identity.generation_domain.is_legacy()
            || (exact && identity.start_time_monotonic_ns == Some(0))
        {
            return Err(EventValidationError::new(
                "process.generation_domain",
                "generation domain does not match the event schema",
            ));
        }
    }
    Ok(())
}

fn validate_process_identity(
    field: &'static str,
    process: &ProcessIdentity,
) -> Result<(), EventValidationError> {
    if process.pid == 0 {
        return Err(EventValidationError::new(field, "PID must be non-zero"));
    }
    Ok(())
}

fn validate_credential_identity(
    identity: &CredentialIdentity,
    user_field: &'static str,
    effective_user_field: &'static str,
    group_field: &'static str,
    effective_group_field: &'static str,
) -> Result<(), EventValidationError> {
    validate_event_text(user_field, &identity.user_id, 256)?;
    if let Some(user_id) = &identity.effective_user_id {
        validate_event_text(effective_user_field, user_id, 256)?;
    }
    if let Some(group_id) = &identity.primary_group_id {
        validate_event_text(group_field, group_id, 256)?;
    }
    if let Some(group_id) = &identity.effective_group_id {
        validate_event_text(effective_group_field, group_id, 256)?;
    }
    Ok(())
}

fn validate_arguments(arguments: Option<&[String]>) -> Result<(), EventValidationError> {
    let Some(arguments) = arguments else {
        return Ok(());
    };
    if arguments.len() > 256 {
        return Err(EventValidationError::new(
            "executable.arguments",
            "contains too many arguments",
        ));
    }

    let mut total_chars = 0_usize;
    for argument in arguments {
        let argument_chars = argument.chars().count();
        if argument_chars > 4_096 {
            return Err(EventValidationError::new(
                "executable.arguments",
                "argument exceeds the size limit",
            ));
        }
        if argument.chars().any(char::is_control) {
            return Err(EventValidationError::new(
                "executable.arguments",
                "contains control characters",
            ));
        }
        total_chars = total_chars.saturating_add(argument_chars);
        if total_chars > 16_384 {
            return Err(EventValidationError::new(
                "executable.arguments",
                "exceeds the aggregate size limit",
            ));
        }
    }
    Ok(())
}

fn validate_event_identifier(field: &'static str, value: &str) -> Result<(), EventValidationError> {
    validate_event_text(field, value, MAX_EVENT_ID_CHARS)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(EventValidationError::new(
            field,
            "contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_event_text(
    field: &'static str,
    value: &str,
    maximum_chars: usize,
) -> Result<(), EventValidationError> {
    let length = value.chars().count();
    if length == 0 {
        return Err(EventValidationError::new(field, "must not be empty"));
    }
    if length > maximum_chars {
        return Err(EventValidationError::new(field, "exceeds the size limit"));
    }
    if value.chars().any(char::is_control) {
        return Err(EventValidationError::new(
            field,
            "contains control characters",
        ));
    }
    Ok(())
}

/// Validation failure naming the rejected event field without echoing its value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventValidationError {
    field: &'static str,
    reason: &'static str,
}

impl EventValidationError {
    const fn new(field: &'static str, reason: &'static str) -> Self {
        Self { field, reason }
    }
}

impl Display for EventValidationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid {}: {}", self.field, self.reason)
    }
}

impl std::error::Error for EventValidationError {}

/// Detection severity independent of the logging framework's transport level.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational security state that does not indicate suspicious behavior.
    Informational,
    /// Weak signal retained for context or correlation.
    Low,
    /// Suspicious activity that merits administrator review.
    Medium,
    /// Strong malicious indicator requiring prompt investigation.
    High,
    /// Immediate, high-confidence threat to the host.
    Critical,
}

/// Detector confidence kept separate from operational severity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertConfidence {
    /// Evidence is weak or incomplete and should be used for correlation.
    Low,
    /// Evidence supports the behavior but benign explanations remain common.
    Medium,
    /// Evidence directly satisfies a narrowly defined behavioral rule.
    High,
}

/// Stable, product-owned behavior categories independent of external taxonomies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorCategory {
    /// Administrative diagnostics that do not represent detected behavior.
    Diagnostic,
    /// Process creation and executable-launch behavior.
    Execution,
    /// Exploit precursors, memory abuse, and exploit-relevant consequences.
    ExploitationAndMemoryAbuse,
    /// Mechanisms capable of retaining access across process or host lifecycle.
    Persistence,
    /// Acquisition or attempted acquisition of stronger authority.
    PrivilegeEscalation,
    /// Access to authentication material or other credentials.
    CredentialAccess,
    /// Host, identity, service, or environment enumeration.
    Discovery,
    /// Communication used to control a compromised workload.
    CommandAndControl,
    /// Behavior intended to avoid, weaken, or mislead security controls.
    DefenseEvasion,
    /// Gathering data for later use or removal.
    Collection,
    /// Movement from one identity, workload, or host to another.
    LateralMovement,
    /// Disruption, destruction, manipulation, or loss of availability.
    Impact,
}

impl Display for BehaviorCategory {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Diagnostic => "diagnostic",
            Self::Execution => "execution",
            Self::ExploitationAndMemoryAbuse => "exploitation_and_memory_abuse",
            Self::Persistence => "persistence",
            Self::PrivilegeEscalation => "privilege_escalation",
            Self::CredentialAccess => "credential_access",
            Self::Discovery => "discovery",
            Self::CommandAndControl => "command_and_control",
            Self::DefenseEvasion => "defense_evasion",
            Self::Collection => "collection",
            Self::LateralMovement => "lateral_movement",
            Self::Impact => "impact",
        })
    }
}

/// Role played by one canonical event in a local alert decision.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEvidenceRole {
    /// Canonical event that completed the rule match and anchors `event_id`.
    Primary,
    /// Additional canonical event that corroborated or contextualized the match.
    Supporting,
}

/// Explicit reference from an alert to one canonical evidence record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertEvidence {
    /// Canonical event identifier; the underlying event retains evidence strength.
    pub event_id: String,
    /// Whether this record triggered or supported the alert.
    pub role: AlertEvidenceRole,
}

/// Detector-supplied meaning of one cited canonical event. These are labels,
/// not copies of source-event bodies or assertions of malicious intent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEvidenceStepKind {
    /// Administrator-requested pipeline diagnostic, not a detection.
    DiagnosticTest,
    /// An exact downloader-labeled process execution.
    DownloaderProcessExecuted,
    /// Outbound connection associated with an exact process generation.
    OutboundConnection,
    /// A successful regular-file write.
    FileWritten,
    /// Ordinary write permission evaluated by the kernel.
    FileWritePermission,
    /// A successful execution of a matched file path.
    FileExecuted,
    /// A successful executable-memory operation.
    ExecutableMemoryOperation,
    /// A selected fatal process fault.
    FatalProcessFault,
    /// A successful cross-process access operation.
    CrossProcessAccess,
    /// A successful credential transition.
    PrivilegeTransition,
    /// Main executable image posture.
    ExecutableImagePosture,
    /// A write to a persistence-capable file path.
    PersistenceFileWrite,
    /// Successful selected regular-file size change.
    FileSizeChanged,
    /// Successful selected regular-file directory-entry removal, not data erasure.
    FileEntryRemoved,
    /// A completed rename into a selected persistence-capable destination.
    FileEntryRenamed,
    /// Exact qualified kernel script handoff and successful interpreter installation; not proof of executed statements.
    InterpreterLaunch,
    /// Positive read of a qualified direct interpreter file operand; not proof of executed statements.
    InterpreterInputRead,
    /// Exact parent execution retained by the detector.
    ParentProcessExecuted,
    /// A shell execution with a matched parent.
    ShellExecuted,
    /// Successful execution from a temporary path.
    TemporaryPathExecuted,
}

/// Why the detector placed a cited event in this explanation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEvidenceStepRelation {
    /// This event completed the rule match.
    Trigger,
    /// The rule matched this event to its trigger by a documented identity,
    /// path, or time condition; the step does not imply payload inspection.
    Correlated,
    /// Relevant preceding context; it did not change rule severity/confidence.
    ContextOnly,
}

/// One operator-readable, detector-authored step referring to existing evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertEvidenceStep {
    /// Identifier of a canonical event already cited in `evidence`.
    pub event_id: String,
    /// Detector-supplied semantic label for that event.
    pub kind: AlertEvidenceStepKind,
    /// Rule relationship, not a claim about event-body observation strength.
    pub relation: AlertEvidenceStepRelation,
}

/// Stable band derived only from the numeric local risk score.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    /// Score from 0 through 19.
    Informational,
    /// Score from 20 through 39.
    Low,
    /// Score from 40 through 59.
    Medium,
    /// Score from 60 through 79.
    High,
    /// Score from 80 through 100.
    Critical,
}

impl RiskBand {
    /// Returns the fixed band for a score in the supported 0–100 range.
    pub const fn from_score(score: u8) -> Self {
        match score {
            0..=19 => Self::Informational,
            20..=39 => Self::Low,
            40..=59 => Self::Medium,
            60..=79 => Self::High,
            _ => Self::Critical,
        }
    }
}

impl Display for RiskBand {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

/// Input family contributing an explicit number of points to a risk score.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskFactorKind {
    /// Base points derived from the rule's declared severity.
    RuleSeverity,
    /// Small adjustment derived from confidence in the rule match.
    DetectionConfidence,
    /// Adjustment for the product-owned behavior category.
    BehaviorCategory,
    /// Adjustment for distinct supporting canonical records.
    CorroboratingEvidence,
}

/// One transparent contribution to a local risk score.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RiskFactor {
    /// Stable kind used by deterministic consumers.
    pub kind: RiskFactorKind,
    /// Signed point contribution before the final 0–100 clamp.
    pub points: i16,
    /// Human-readable statement of the input and its scoring limit.
    pub reason: String,
}

/// Reproducible local risk assessment attached to an alert.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRiskAssessment {
    /// Version of the deterministic scoring weights and rules.
    pub model_version: u32,
    /// Final score after summing factors and clamping to 0–100.
    pub score: u8,
    /// Fixed display band derived from `score`.
    pub band: RiskBand,
    /// Complete ordered list of factors used to reproduce the score.
    pub factors: Vec<RiskFactor>,
}

impl Display for AlertConfidence {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

impl Display for AlertSeverity {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

/// Stable local security-alert record consumed by logging and future transports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAlert {
    /// Optional retained filesystem notification context; absent on older alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_context: Option<AlertFileContext>,
    /// Version controlling the meaning and shape of all fields in this record.
    pub schema_version: u32,
    /// Unique alert identifier generated by the agent.
    pub alert_id: String,
    /// Event identifier used to correlate this alert with its source event.
    pub event_id: String,
    /// Milliseconds since the Unix epoch when the alert was created.
    pub timestamp_unix_ms: u64,
    /// Detection severity.
    pub severity: AlertSeverity,
    /// Confidence that the available evidence satisfies the rule.
    pub confidence: AlertConfidence,
    /// Stable identifier of the rule or detector producing the alert.
    pub rule_id: String,
    /// Human-readable rule name.
    pub rule_name: String,
    /// Behavior the rule is intended to identify.
    pub description: String,
    /// Product-owned behavior category used for local grouping and later scoring.
    pub behavior_category: BehaviorCategory,
    /// Process associated with the alert.
    pub process: AlertProcessIdentity,
    /// Canonical evidence with an explicit primary/supporting distinction.
    pub evidence: Vec<AlertEvidence>,
    /// Detector-authored explanation of cited events. Empty on legacy alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_steps: Vec<AlertEvidenceStep>,
    /// Transparent deterministic risk assessment over the alert metadata.
    pub risk: AlertRiskAssessment,
    /// Bounded, administrator-facing explanation of why this evidence matched.
    pub rationale: String,
    /// Whether this is a diagnostic self-test rather than a detection.
    pub test: bool,
}

impl SecurityAlert {
    /// Rejects malformed or unbounded records before they reach a local sink.
    pub fn validate(&self) -> Result<(), AlertValidationError> {
        if let Some(context) = &self.file_context {
            context.validate()?;
            if context.trigger_event_id != self.event_id
                || context.process.pid != self.process.pid
                || context.process.start_time_monotonic_ns != self.process.start_time_monotonic_ns
                || context.process.generation_domain != self.process.generation_domain
                || self.test
                || self.schema_version == 4
            {
                return Err(AlertValidationError::new(
                    "file_context",
                    "must bind the primary file event and exact finding process",
                ));
            }
        }
        let exact = self.schema_version == EXACT_ALERT_IDENTITY_SCHEMA_VERSION;
        if exact == self.process.generation_domain.is_legacy() {
            return Err(AlertValidationError::new(
                "process.generation_domain",
                "generation domain does not match finding schema",
            ));
        }
        let schema_version = if exact {
            ALERT_SCHEMA_VERSION
        } else {
            self.schema_version
        };
        if schema_version != 4 && schema_version != ALERT_SCHEMA_VERSION {
            return Err(AlertValidationError::new(
                "schema_version",
                "unsupported alert schema version",
            ));
        }
        validate_identifier("alert_id", &self.alert_id)?;
        validate_alert_event_identifier("event_id", &self.event_id)?;
        if self.timestamp_unix_ms == 0 {
            return Err(AlertValidationError::new(
                "timestamp_unix_ms",
                "must be non-zero",
            ));
        }
        validate_identifier("rule_id", &self.rule_id)?;
        validate_text("rule_name", &self.rule_name, 256)?;
        validate_text("description", &self.description, 1_024)?;
        if self.process.pid == 0 {
            return Err(AlertValidationError::new("process.pid", "must be non-zero"));
        }
        if self.process.start_time_monotonic_ns == Some(0) {
            return Err(AlertValidationError::new(
                "process.start_time_monotonic_ns",
                "must be non-zero when present",
            ));
        }
        if let Some(executable) = &self.process.executable {
            validate_text("process.executable", executable, 1_024)?;
        }
        if self.evidence.is_empty() {
            return Err(AlertValidationError::new("evidence", "must not be empty"));
        }
        if self.evidence.len() > MAX_ALERT_SUPPORTING_EVENTS {
            return Err(AlertValidationError::new(
                "evidence",
                "exceeds the size limit",
            ));
        }
        for evidence in &self.evidence {
            validate_alert_event_identifier("evidence.event_id", &evidence.event_id)?;
        }
        let primary_count = self
            .evidence
            .iter()
            .filter(|evidence| evidence.role == AlertEvidenceRole::Primary)
            .count();
        if primary_count != 1 {
            return Err(AlertValidationError::new(
                "evidence",
                "must contain exactly one primary record",
            ));
        }
        if !self.evidence.iter().any(|evidence| {
            evidence.role == AlertEvidenceRole::Primary && evidence.event_id == self.event_id
        }) {
            return Err(AlertValidationError::new(
                "evidence",
                "primary record must match event_id",
            ));
        }
        for (index, evidence) in self.evidence.iter().enumerate() {
            if self.evidence[..index]
                .iter()
                .any(|previous| previous.event_id == evidence.event_id)
            {
                return Err(AlertValidationError::new(
                    "evidence",
                    "must not contain duplicates",
                ));
            }
        }
        if schema_version == 4 && !self.evidence_steps.is_empty() {
            return Err(AlertValidationError::new(
                "evidence_steps",
                "not supported by schema 4",
            ));
        }
        if schema_version == ALERT_SCHEMA_VERSION && self.evidence_steps.is_empty() {
            return Err(AlertValidationError::new(
                "evidence_steps",
                "schema 5 requires typed steps",
            ));
        }
        if self.evidence_steps.len() > self.evidence.len() {
            return Err(AlertValidationError::new(
                "evidence_steps",
                "exceeds cited evidence",
            ));
        }
        if !self.evidence_steps.is_empty() && self.evidence_steps.len() != self.evidence.len() {
            return Err(AlertValidationError::new(
                "evidence_steps",
                "must describe every cited event when present",
            ));
        }
        for (index, step) in self.evidence_steps.iter().enumerate() {
            validate_alert_event_identifier("evidence_steps.event_id", &step.event_id)?;
            let Some(citation) = self
                .evidence
                .iter()
                .find(|item| item.event_id == step.event_id)
            else {
                return Err(AlertValidationError::new(
                    "evidence_steps",
                    "step must cite evidence",
                ));
            };
            if (step.relation == AlertEvidenceStepRelation::Trigger)
                != (citation.role == AlertEvidenceRole::Primary)
            {
                return Err(AlertValidationError::new(
                    "evidence_steps",
                    "trigger must match primary evidence",
                ));
            }
            if self.evidence_steps[..index]
                .iter()
                .any(|previous| previous.event_id == step.event_id)
            {
                return Err(AlertValidationError::new(
                    "evidence_steps",
                    "must not contain duplicate citations",
                ));
            }
        }
        self.validate_risk()?;
        validate_text("rationale", &self.rationale, MAX_ALERT_EXPLANATION_CHARS)
    }

    fn validate_risk(&self) -> Result<(), AlertValidationError> {
        if self.risk.model_version != RISK_SCORE_MODEL_VERSION {
            return Err(AlertValidationError::new(
                "risk.model_version",
                "unsupported risk-score model version",
            ));
        }
        if self.risk.score > 100 {
            return Err(AlertValidationError::new(
                "risk.score",
                "must be between 0 and 100",
            ));
        }
        if self.risk.band != RiskBand::from_score(self.risk.score) {
            return Err(AlertValidationError::new(
                "risk.band",
                "does not match risk.score",
            ));
        }
        if self.risk.factors.is_empty() {
            return Err(AlertValidationError::new(
                "risk.factors",
                "must not be empty",
            ));
        }
        if self.risk.factors.len() > MAX_RISK_FACTORS {
            return Err(AlertValidationError::new(
                "risk.factors",
                "exceeds the size limit",
            ));
        }
        for (index, factor) in self.risk.factors.iter().enumerate() {
            validate_text("risk.factors.reason", &factor.reason, 512)?;
            if self.risk.factors[..index]
                .iter()
                .any(|previous| previous.kind == factor.kind)
            {
                return Err(AlertValidationError::new(
                    "risk.factors",
                    "must not contain duplicate factor kinds",
                ));
            }
        }
        let total = self
            .risk
            .factors
            .iter()
            .fold(0_i32, |sum, factor| {
                sum.saturating_add(i32::from(factor.points))
            })
            .clamp(0, 100);
        if total != i32::from(self.risk.score) {
            return Err(AlertValidationError::new(
                "risk.score",
                "does not equal the clamped factor sum",
            ));
        }
        Ok(())
    }
}

fn validate_alert_event_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), AlertValidationError> {
    validate_text(field, value, MAX_EVENT_ID_CHARS)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AlertValidationError::new(
            field,
            "contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), AlertValidationError> {
    validate_text(field, value, MAX_ALERT_ID_CHARS)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AlertValidationError::new(
            field,
            "contains unsupported characters",
        ));
    }
    Ok(())
}

fn validate_text(
    field: &'static str,
    value: &str,
    maximum_chars: usize,
) -> Result<(), AlertValidationError> {
    let length = value.chars().count();
    if length == 0 {
        return Err(AlertValidationError::new(field, "must not be empty"));
    }
    if length > maximum_chars {
        return Err(AlertValidationError::new(field, "exceeds the size limit"));
    }
    if value.chars().any(char::is_control) {
        return Err(AlertValidationError::new(
            field,
            "contains control characters",
        ));
    }
    Ok(())
}

/// Validation failure naming the rejected alert field without echoing its value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertValidationError {
    field: &'static str,
    reason: &'static str,
}

impl AlertValidationError {
    const fn new(field: &'static str, reason: &'static str) -> Self {
        Self { field, reason }
    }
}

impl Display for AlertValidationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid {}: {}", self.field, self.reason)
    }
}

impl std::error::Error for AlertValidationError {}
