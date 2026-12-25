//! Linux loading and bounded process, network, memory, and filesystem events.

mod binary_fingerprint;
mod current_exec;
mod exec_arguments;
pub mod exec_candidate_admission;
pub mod exec_source_owner;
mod filesystem;
mod input_access;
pub use input_access::{InputAccessCollectorHealth, LinuxInputAccessSource};
pub mod graph_exec_bridge;
#[cfg(feature = "interpreter-evidence")]
pub mod interpreter_evidence;
#[cfg(feature = "interpreter-evidence")]
pub mod interpreter_input_experiment;
mod kernel_prototype;
pub mod notification_identity;
mod notification_identity_contract;
pub mod ordered_exec_checkpoint_store;
pub mod ordered_exec_journal;
pub mod ordered_exec_work;
#[cfg(feature = "persistence-evidence")]
pub mod persistence_evidence;
#[cfg(feature = "persistence-evidence")]
pub mod persistence_experiment;
mod pre_exec;
mod pre_exec_resolved;
mod pre_exec_resolved_source;
#[cfg(feature = "interpreter-evidence")]
pub mod script_exec_experiment;
pub mod task_birth_source;

pub use binary_fingerprint::{
    ExecSourceCollectorHealth, ExecutableFingerprint, ExpectedExecSource, ExpectedExecutableFile,
    fingerprint_linux_executable, fingerprint_linux_executable_for_exec_source,
    fingerprint_linux_executable_for_exec_source_with_health,
    fingerprint_linux_executable_for_file,
};
pub use current_exec::{CurrentExecEvent, CurrentExecExitEvent, LinuxCurrentExecSource};
pub use exec_arguments::{ExecArgumentHealth, ExecArgumentObservation, LinuxExecArgumentSource};
pub use exec_source_owner::{
    ExecCoverageScope, ExecSourceOwner, ExecSourceOwnerGate, ExecSourceReadiness, ExecSourceRoute,
    ExecSourceRouteCounters,
};
pub use filesystem::{
    FilesystemCollectorHealth, LinuxExecutableAttributeSource, LinuxExecutableCreationSource,
    LinuxFilesystemCapturePolicy, LinuxFilesystemEventCategory, LinuxFilesystemEventSource,
    LinuxTemporaryExecutionSource, NormalizedFilesystemEvent, NormalizedTemporaryExecutionEvent,
    TemporaryExecutionCollectorHealth, match_closed_temporary_execution_window,
    match_identity_pinned_closed_window,
};
pub use graph_exec_bridge::{
    GraphExecCoverageRecord, GraphExecExitRecord, GraphExecFallbackRecord, GraphExecHealth,
    GraphExecRecord, GraphOrderedLifecycleRecord, LinuxGraphExecSource,
    assess_graph_record_current, assess_graph_record_current_with_bridge_health,
    assess_missing_fork_record_current_with_health, confirm_graph_fingerprint_current,
    fingerprint_graph_record_with_health,
};
pub use ordered_exec_checkpoint_store::OrderedExecCheckpointStore;
pub use ordered_exec_journal::{OrderedExecCommitJournal, OrderedExecJournalReplay};
pub use ordered_exec_work::{
    OrderedExecCheckpointActive, OrderedExecCheckpointExit, OrderedExecWorkCheckpoint,
    OrderedExecWorkGate, OrderedExecWorkToken, OrderedWorkCompletion, OrderedWorkCounters,
    OrderedWorkTransition,
};
pub use pre_exec::{JoinedPreExecObservation, PreExecAttemptJoin};
pub use pre_exec_resolved::{
    ExecEntryEvidence, ExecExitEvidence, ExecFailureEvidence, ExecFileIdentity,
    ExecSuccessEvidence, JoinedResolvedExec, RESOLVED_EXEC_IMAGE_RECORD_BYTES,
    RESOLVED_EXEC_TARGET_RECORD_BYTES, ResolvedExecEvent, ResolvedExecHealth, ResolvedExecJoin,
    ResolvedTargetEvidence, bind_joined_resolved_exec_to_canonical,
    decode_resolved_exec_ring_record,
};
pub use pre_exec_resolved_source::LinuxResolvedExecEventSource;

use std::collections::VecDeque;
use std::error::Error;
use std::fs::{self, File};
mod image_measurement;
pub use image_measurement::{ImageMeasurement, ImageMeasurementSkip};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aya::maps::{CgroupArray, Map, MapData, PerCpuArray, RingBuf};
use aya::programs::{
    CgroupAttachMode, CgroupSockAddr, FEntry, FExit, RawTracePoint, SockOps, TracePoint,
};
use aya::{Btf, Ebpf, EbpfLoader};
use darkaegis_ebpf_types::{
    EXECUTION_MECHANISM_EXECVE, EXECUTION_MECHANISM_EXECVEAT, ExecEventWire, ExitEventWire,
    FORK_TRACEPOINT_LAYOUT_DYNAMIC_COMMANDS, FORK_TRACEPOINT_LAYOUT_INLINE_COMMANDS, ForkEventWire,
    MEMORY_BACKING_ANONYMOUS, MEMORY_BACKING_FILE, MEMORY_BACKING_MEMFD, MEMORY_BACKING_UNKNOWN,
    MEMORY_OPERATION_MAPPING_CREATED, MEMORY_OPERATION_PROTECTION_CHANGED, MemoryEventWire,
    NETWORK_ADDRESS_FAMILY_IPV4, NETWORK_ADDRESS_FAMILY_IPV6, NETWORK_DIRECTION_INBOUND,
    NETWORK_DIRECTION_OUTBOUND, NETWORK_OUTCOME_FAILED, NETWORK_OUTCOME_SUCCEEDED,
    NETWORK_OUTCOME_UNKNOWN, NETWORK_PROTOCOL_TCP, NETWORK_PROTOCOL_UDP, NetworkEndpointWire,
    NetworkEventWire, NetworkFlowWire, PRIVILEGE_MECHANISM_SETRESUID, PRIVILEGE_MECHANISM_SETUID,
    PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV, PROCESS_ACCESS_MECHANISM_PTRACE, PreExecEventWire,
    PrivilegeEventWire, ProcMemWriteCandidateWire, ProcessAccessEventWire, ProcessEventWire,
    SIGNAL_DELIVER_TRACEPOINT_LAYOUT_NATIVE64,
};
use darkaegis_events::{
    ControlFlowProtectionMechanism, ControlFlowProtectionObservation, CredentialIdentity,
    EVENT_SCHEMA_VERSION, EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION, ElfHardeningMetadata,
    ElfRelroStatus, ElfStackPolicy, Event, EventTimestamp, EvidenceStrength, ExecutableBacking,
    ExecutableIdentity, ExecutableImageEvent, ExecutableImageFormat,
    ExecutableImagePlatformMetadata, ExecutableImageRole, FilePath, HostIdentity, LibraryFormat,
    LibraryPathContext, LinuxExecutableFileIdentity, LinuxExecutableImageMetadata,
    LinuxExecutionMechanism, LinuxKernelExecProof, LinuxLoadedLibraryMetadata,
    LinuxMemoryActivityMetadata, LinuxProcessAccessMechanism, LinuxProcessAccessMetadata,
    LinuxProcessFaultMetadata, LinuxProcessMetadata, LoadedLibrary,
    MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION, MemoryActivityEvent, MemoryActivityPlatformMetadata,
    MemoryBacking, MemoryEvidenceKind, MemoryOperation, MemoryProtection, NetworkConnectEvent,
    NetworkConnectionOutcome, NetworkDirection, NetworkEndpoint, NetworkFlowEvent,
    NetworkTransportProtocol, OperatingSystem, PROCESS_ACCESS_EVENT_SCHEMA_VERSION,
    PROCESS_EXEC_EVENT_SCHEMA_VERSION, PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION,
    PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION, PROCESS_FAULT_EVENT_SCHEMA_VERSION,
    PrivilegeChangeEvent, PrivilegeEventKind, PrivilegeMechanism, PrivilegeOutcome,
    ProcessAccessEvent, ProcessAccessPlatformMetadata, ProcessExecEvent, ProcessExitEvent,
    ProcessFaultEvent, ProcessFaultPlatformMetadata, ProcessForkEvent, ProcessIdentity,
    ProcessPlatformMetadata, ProtectionActivationState, ProtectionCapabilityState,
    ProtectionDeclarationState, RuntimeStackState, UserIdentity,
    process_access_operation_from_linux_ptrace, process_fault_cause_from_linux_signal_code,
    process_fault_kind_from_linux_signal,
};
use darkaegis_linux_fanotify::{
    process_generation_precision_ns as process_clock_tick_ns, process_start_time_ns,
};
use tokio::io::unix::AsyncFd;

const EXEC_PROGRAM: &str = "darkaegis_sched_process_exec";
const EXIT_PROGRAM: &str = "darkaegis_sched_process_exit";
const FAULT_EXIT_PROGRAM: &str = "darkaegis_do_exit";
const FAULT_SIGNAL_PROGRAM: &str = "darkaegis_signal_deliver";
const FORK_PROGRAM: &str = "darkaegis_sched_process_fork";
const FORK_EVENTS_ENABLED_GLOBAL: &str = "FORK_EVENTS_ENABLED";
const PRE_EXECVE_PROGRAM: &str = "darkaegis_pre_execve";
const PRE_EXECVEAT_PROGRAM: &str = "darkaegis_pre_execveat";
const PRE_EXECVE_EXIT_PROGRAM: &str = "darkaegis_pre_execve_exit";
const PRE_EXECVEAT_EXIT_PROGRAM: &str = "darkaegis_pre_execveat_exit";
const PRE_EXEC_THREAD_RECOVERY_GLOBAL: &str = "PRE_EXEC_THREAD_RECOVERY_ENABLED";
const PRE_EXEC_GROUP_EXIT_PROGRAM: &str = "darkaegis_pre_exec_group_exit";
const PRE_EXEC_RAW_SYSCALL_ENTER_PROGRAM: &str = "darkaegis_pre_exec_raw_sys_enter";
const PRE_EXEC_ATTRIBUTION_LOSS_MAP: &str = "PRE_EXEC_ATTRIBUTION_LOSSES";
const PROCESS_EVENT_MAP: &str = "PROCESS_EVENTS";
const PROCESS_EVENT_DROP_MAP: &str = "PROCESS_DROPS";
const SIGNAL_DELIVER_LAYOUT_GLOBAL: &str = "SIGNAL_DELIVER_TRACEPOINT_LAYOUT";
const MEMFD_EXECUTION_IN_PROCESS_STREAM_GLOBAL: &str = "MEMFD_EXECUTION_IN_PROCESS_STREAM";
const PRIVILEGE_SETUID_ENTER_PROGRAM: &str = "darkaegis_sys_enter_setuid";
const PRIVILEGE_SETUID_EXIT_PROGRAM: &str = "darkaegis_sys_exit_setuid";
const PRIVILEGE_SETRESUID_ENTER_PROGRAM: &str = "darkaegis_sys_enter_setresuid";
const PRIVILEGE_SETRESUID_EXIT_PROGRAM: &str = "darkaegis_sys_exit_setresuid";
const PRIVILEGE_EVENT_MAP: &str = "PRIVILEGE_EVENTS";
const PRIVILEGE_EVENT_DROP_MAP: &str = "PRIVILEGE_DROPS";
const PRIVILEGE_CORRELATION_FAILURE_MAP: &str = "PRIVILEGE_CORRELATION_FAILURES";
const PRIVILEGE_ATTRIBUTION_LOSS_MAP: &str = "PRIVILEGE_ATTRIBUTION_LOSSES";
const NETWORK_CONNECT_IPV4_PROGRAM: &str = "darkaegis_connect4";
const NETWORK_CONNECT_IPV6_PROGRAM: &str = "darkaegis_connect6";
const NETWORK_UDP_SENDMSG_IPV4_PROGRAM: &str = "darkaegis_udp_sendmsg4";
const NETWORK_UDP_SENDMSG_IPV6_PROGRAM: &str = "darkaegis_udp_sendmsg6";
const NETWORK_TCP_SOCKOPS_PROGRAM: &str = "darkaegis_tcp_sockops";
const NETWORK_ACCEPT_PROGRAM: &str = "darkaegis_inet_csk_accept";
const NETWORK_EVENT_MAP: &str = "NETWORK_EVENTS";
const NETWORK_EVENT_DROP_MAP: &str = "NETWORK_DROPS";
const NETWORK_CORRELATION_FAILURE_MAP: &str = "NETWORK_CORRELATION_FAILURES";
const NETWORK_CGROUP_MAP: &str = "NETWORK_CGROUPS";
const MEMORY_MMAP_ENTER_PROGRAM: &str = "darkaegis_sys_enter_mmap";
const MEMORY_MMAP_EXIT_PROGRAM: &str = "darkaegis_sys_exit_mmap";
const MEMORY_MPROTECT_ENTER_PROGRAM: &str = "darkaegis_sys_enter_mprotect";
const MEMORY_MPROTECT_EXIT_PROGRAM: &str = "darkaegis_sys_exit_mprotect";
const MEMORY_PTRACE_ENTER_PROGRAM: &str = "darkaegis_sys_enter_ptrace";
const MEMORY_PTRACE_EXIT_PROGRAM: &str = "darkaegis_sys_exit_ptrace";
const MEMORY_PROCESS_VM_WRITEV_ENTER_PROGRAM: &str = "darkaegis_sys_enter_process_vm_writev";
const MEMORY_PROCESS_VM_WRITEV_EXIT_PROGRAM: &str = "darkaegis_sys_exit_process_vm_writev";
const MEMORY_WRITE_ENTER_PROGRAM: &str = "darkaegis_sys_enter_write";
const MEMORY_WRITE_EXIT_PROGRAM: &str = "darkaegis_sys_exit_write";
const MEMORY_PWRITE64_ENTER_PROGRAM: &str = "darkaegis_sys_enter_pwrite64";
const MEMORY_PWRITE64_EXIT_PROGRAM: &str = "darkaegis_sys_exit_pwrite64";
const MEMORY_PROC_MEM_WRITE_PROGRAM: &str = "darkaegis_proc_mem_write";
const MEMORY_MEMFD_CREATE_ENTER_PROGRAM: &str = "darkaegis_sys_enter_memfd_create";
const MEMORY_MEMFD_CREATE_EXIT_PROGRAM: &str = "darkaegis_sys_exit_memfd_create";
const MEMORY_CLOSE_PROGRAM: &str = "darkaegis_sys_enter_close";
const MEMORY_EXECVE_ENTER_PROGRAM: &str = "darkaegis_sys_enter_execve";
const MEMORY_EXECVE_EXIT_PROGRAM: &str = "darkaegis_sys_exit_execve";
const MEMORY_EXECVEAT_ENTER_PROGRAM: &str = "darkaegis_sys_enter_execveat";
const MEMORY_EXECVEAT_EXIT_PROGRAM: &str = "darkaegis_sys_exit_execveat";
const MEMORY_EXEC_CLEANUP_PROGRAM: &str = "darkaegis_memory_sched_process_exec";
const MEMORY_EXIT_CLEANUP_PROGRAM: &str = "darkaegis_memory_sched_process_exit";
const MEMORY_EVENT_MAP: &str = "MEMORY_EVENTS";
const MEMORY_EVENT_DROP_MAP: &str = "MEMORY_DROPS";
const MEMORY_CORRELATION_FAILURE_MAP: &str = "MEMORY_CORRELATION_FAILURES";
const FORK_LAYOUT_GLOBAL: &str = "FORK_TRACEPOINT_LAYOUT";
const NETWORK_CAPTURE_INBOUND_GLOBAL: &str = "NETWORK_CAPTURE_INBOUND";
const NETWORK_CAPTURE_OUTBOUND_GLOBAL: &str = "NETWORK_CAPTURE_OUTBOUND";
const NETWORK_CAPTURE_TCP_GLOBAL: &str = "NETWORK_CAPTURE_TCP";
const NETWORK_CAPTURE_UDP_GLOBAL: &str = "NETWORK_CAPTURE_UDP";
const NETWORK_CAPTURE_FAILED_ATTEMPTS_GLOBAL: &str = "NETWORK_CAPTURE_FAILED_ATTEMPTS";
const UDP_SEND_DEDUP_WINDOW_NS_GLOBAL: &str = "UDP_SEND_DEDUP_WINDOW_NS";
const DROP_REFRESH_EVENT_INTERVAL: u16 = 256;
const DROP_REFRESH_TIME_INTERVAL: Duration = Duration::from_secs(1);
const FORK_TRACEPOINT_FORMAT_PATHS: [&str; 2] = [
    "/sys/kernel/tracing/events/sched/sched_process_fork/format",
    "/sys/kernel/debug/tracing/events/sched/sched_process_fork/format",
];
const TRACEFS_ROOTS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
const LINUX_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

struct ExecutableMemoryTracepoint {
    program: &'static str,
    event: &'static str,
    fields: &'static [(&'static str, u32, u32)],
}

// Both collector paths must track memfd creation and descriptor invalidation.
// Otherwise a memfd mmap reaches file enrichment as ordinary zero-link backing
// and can be mistaken for a deleted regular file. Exec entry/exit tracks only
// successful same-generation replacements. No memfd name/path is consumed.
const EXECUTABLE_MEMORY_TRACEPOINTS: [ExecutableMemoryTracepoint; 11] = [
    ExecutableMemoryTracepoint {
        program: MEMORY_MMAP_ENTER_PROGRAM,
        event: "sys_enter_mmap",
        fields: &[
            ("addr", 16, 8),
            ("len", 24, 8),
            ("prot", 32, 8),
            ("flags", 40, 8),
            ("fd", 48, 8),
        ],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_MMAP_EXIT_PROGRAM,
        event: "sys_exit_mmap",
        fields: &[("ret", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_MPROTECT_ENTER_PROGRAM,
        event: "sys_enter_mprotect",
        fields: &[("start", 16, 8), ("len", 24, 8), ("prot", 32, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_MPROTECT_EXIT_PROGRAM,
        event: "sys_exit_mprotect",
        fields: &[("ret", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_MEMFD_CREATE_ENTER_PROGRAM,
        event: "sys_enter_memfd_create",
        fields: &[],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_MEMFD_CREATE_EXIT_PROGRAM,
        event: "sys_exit_memfd_create",
        fields: &[("ret", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_CLOSE_PROGRAM,
        event: "sys_enter_close",
        fields: &[("fd", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_EXECVE_ENTER_PROGRAM,
        event: "sys_enter_execve",
        fields: &[("filename", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_EXECVE_EXIT_PROGRAM,
        event: "sys_exit_execve",
        fields: &[("ret", 16, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_EXECVEAT_ENTER_PROGRAM,
        event: "sys_enter_execveat",
        fields: &[("fd", 16, 8), ("flags", 48, 8)],
    },
    ExecutableMemoryTracepoint {
        program: MEMORY_EXECVEAT_EXIT_PROGRAM,
        event: "sys_exit_execveat",
        fields: &[("ret", 16, 8)],
    },
];

fn attach_executable_memory_tracepoints(
    enabled: bool,
    mut attach: impl FnMut(&str, &str) -> Result<(), String>,
) -> Result<(), String> {
    if enabled {
        for hook in &EXECUTABLE_MEMORY_TRACEPOINTS {
            attach(hook.program, hook.event)?;
        }
    }
    Ok(())
}

/// Process execution captured after a successful Linux `exec` operation.
///
/// The command is Linux's bounded task `comm` value, not a full executable
/// path. Path and argument enrichment are later process-telemetry milestones.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawProcessExecEvent {
    /// Monotonic kernel timestamp in nanoseconds.
    timestamp_ns: u64,
    /// Userspace process identifier.
    pid: u32,
    /// Kernel task/thread identifier.
    tid: u32,
    /// Parent process identifier observed at fork time, when available.
    parent_pid: Option<u32>,
    /// Monotonic fork time of this process, when observed after attachment.
    start_time_ns: Option<u64>,
    /// Monotonic fork time of the parent, when observed after attachment.
    parent_start_time_ns: Option<u64>,
    /// Current Linux user identifier.
    uid: u32,
    /// Current Linux group identifier.
    gid: u32,
    /// Current cgroup identifier.
    cgroup_id: u64,
    /// Bounded task command, decoded lossily if it contains invalid UTF-8.
    command: String,
    /// Executable backing correlated before the successful replacement.
    executable_backing: Option<ExecutableBacking>,
    /// Strength of the executable-backing evidence.
    backing_evidence: Option<EvidenceStrength>,
    /// Linux syscall mechanism retained for the successful replacement.
    execution_mechanism: Option<LinuxExecutionMechanism>,
    /// Same-hook task generation and exec ID, when a source provides them.
    kernel_exec_proof: Option<(u64, u64)>,
    /// Main executable device/inode from the same successful-exec hook.
    main_executable_file: Option<LinuxExecutableFileIdentity>,
}

impl From<ExecEventWire> for RawProcessExecEvent {
    fn from(wire: ExecEventWire) -> Self {
        let executable_backing = wire.is_memfd_backed().then_some(ExecutableBacking::Memfd);
        let backing_evidence = executable_backing.map(|_| EvidenceStrength::CorrelatedInference);
        let execution_mechanism = match wire.execution_mechanism() {
            EXECUTION_MECHANISM_EXECVE => Some(LinuxExecutionMechanism::Execve),
            EXECUTION_MECHANISM_EXECVEAT => Some(LinuxExecutionMechanism::Execveat),
            _ => None,
        };
        let kernel_exec_proof = wire.kernel_exec_proof();
        Self {
            timestamp_ns: wire.timestamp_ns,
            pid: wire.pid,
            tid: wire.tid,
            parent_pid: wire.parent_pid(),
            start_time_ns: wire.start_time_ns(),
            parent_start_time_ns: wire.parent_start_time_ns(),
            uid: wire.uid,
            gid: wire.gid,
            cgroup_id: wire.cgroup_id,
            command: String::from_utf8_lossy(wire.command_bytes()).into_owned(),
            executable_backing,
            backing_evidence,
            execution_mechanism,
            kernel_exec_proof,
            main_executable_file: None,
        }
    }
}

impl From<GraphExecRecord> for RawProcessExecEvent {
    fn from(record: GraphExecRecord) -> Self {
        Self {
            timestamp_ns: record.timestamp_ns,
            pid: record.pid,
            tid: record.tid,
            parent_pid: Some(record.parent_pid),
            start_time_ns: Some(record.graph_start_ns),
            parent_start_time_ns: (record.graph_parent_start_ns != 0)
                .then_some(record.graph_parent_start_ns),
            uid: record.uid,
            gid: record.gid,
            cgroup_id: record.cgroup_id,
            command: record.command,
            executable_backing: None,
            backing_evidence: None,
            execution_mechanism: None,
            kernel_exec_proof: Some((record.task_start_ns, record.self_exec_id)),
            main_executable_file: Some(LinuxExecutableFileIdentity {
                device_major: record.device_major,
                device_minor: record.device_minor,
                inode: record.inode,
            }),
        }
    }
}

impl From<GraphExecFallbackRecord> for RawProcessExecEvent {
    fn from(record: GraphExecFallbackRecord) -> Self {
        Self {
            timestamp_ns: record.timestamp_ns,
            pid: record.pid,
            tid: record.pid,
            parent_pid: Some(record.parent_pid),
            start_time_ns: None,
            parent_start_time_ns: None,
            uid: record.uid,
            gid: record.gid,
            cgroup_id: record.cgroup_id,
            command: record.command,
            executable_backing: None,
            backing_evidence: None,
            execution_mechanism: None,
            kernel_exec_proof: Some((record.task_start_ns, record.self_exec_id)),
            main_executable_file: Some(LinuxExecutableFileIdentity {
                device_major: record.device_major,
                device_minor: record.device_minor,
                inode: record.inode,
            }),
        }
    }
}

/// Process exit captured for a Linux thread-group leader.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawProcessExitEvent {
    /// Monotonic kernel timestamp in nanoseconds.
    timestamp_ns: u64,
    /// Userspace process identifier.
    pid: u32,
    /// Kernel task/thread identifier, equal to PID for emitted leader exits.
    tid: u32,
    /// Monotonic fork time when the collector observed process creation.
    start_time_ns: Option<u64>,
    /// Raw Linux exit status exported by `do_exit` when available.
    exit_code: Option<u32>,
    /// Signal-delivery code correlated in the kernel before termination.
    signal_code: Option<i32>,
}

impl From<ExitEventWire> for RawProcessExitEvent {
    fn from(wire: ExitEventWire) -> Self {
        Self {
            timestamp_ns: wire.timestamp_ns,
            pid: wire.pid,
            tid: wire.tid,
            start_time_ns: wire.start_time_ns(),
            exit_code: wire.exit_code(),
            signal_code: wire.signal_code(),
        }
    }
}

/// One validated raw process lifecycle record from the kernel queue.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RawProcessEvent {
    /// Linux task creation, before any possible image replacement.
    Fork(ForkEventWire),
    /// Successful executable replacement.
    Exec(RawProcessExecEvent),
    /// Final thread-group leader exit.
    Exit(RawProcessExitEvent),
    /// Optional syscall-entry observation, not a canonical lifecycle event.
    PreExec(PreExecEventWire),
}

/// One decoded lifecycle record with the latest kernel queue-loss total.
#[derive(Clone, Eq, PartialEq)]
struct CollectedProcessEvent {
    /// Decoded record read from the kernel ring buffer.
    event: RawProcessEvent,
    /// Exact validated wire record retained for internal pre-exec correlation.
    wire: ProcessEventWire,
    /// Cumulative records rejected by a full kernel ring buffer.
    kernel_dropped_events: u64,
}

impl From<ProcessEventWire> for RawProcessEvent {
    fn from(wire: ProcessEventWire) -> Self {
        match wire {
            ProcessEventWire::Fork(event) => Self::Fork(event),
            ProcessEventWire::Exec(event) => Self::Exec(event.into()),
            ProcessEventWire::BirthExec(event) => {
                let mut raw: RawProcessExecEvent = event.exec.into();
                raw.main_executable_file = Some(LinuxExecutableFileIdentity {
                    device_major: event.device_major,
                    device_minor: event.device_minor,
                    inode: event.inode,
                });
                Self::Exec(raw)
            }
            ProcessEventWire::Exit(event) => Self::Exit(event.into()),
            ProcessEventWire::PreExec(event) => Self::PreExec(event),
        }
    }
}

/// One successful direct credential transition before canonical normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawPrivilegeEvent {
    timestamp_ns: u64,
    process_start_time_ns: u64,
    pid: u32,
    tid: u32,
    requesting_uid: u32,
    requesting_gid: u32,
    target_uid: u32,
    target_gid: u32,
    requesting_effective_uid: Option<u32>,
    target_effective_uid: Option<u32>,
    mechanism: u8,
}

impl From<PrivilegeEventWire> for RawPrivilegeEvent {
    fn from(wire: PrivilegeEventWire) -> Self {
        Self {
            timestamp_ns: wire.timestamp_ns,
            process_start_time_ns: wire.process_start_time_ns,
            pid: wire.pid,
            tid: wire.tid,
            requesting_uid: wire.requesting_uid,
            requesting_gid: wire.requesting_gid,
            target_uid: wire.target_uid,
            target_gid: wire.target_gid,
            requesting_effective_uid: wire.requesting_effective_uid(),
            target_effective_uid: wire.target_effective_uid(),
            mechanism: wire.mechanism,
        }
    }
}

/// One decoded credential transition with cumulative collector health.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CollectedPrivilegeEvent {
    event: RawPrivilegeEvent,
    health: PrivilegeCollectorHealth,
}

/// One decoded Linux socket observation before host normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawNetworkEvent {
    /// Monotonic kernel timestamp in nanoseconds.
    timestamp_ns: u64,
    /// Userspace process identifier.
    pid: u32,
    /// Kernel task/thread identifier that made the socket operation.
    tid: u32,
    /// Monotonic fork time when observed after attachment.
    process_start_time_ns: Option<u64>,
    /// Transport protocol reported by the socket hook.
    protocol: NetworkTransportProtocol,
    /// Packet-flow source when available to the hook.
    source: Option<NetworkEndpoint>,
    /// Packet-flow destination requested by the process.
    destination: NetworkEndpoint,
    /// Direction relative to this host.
    direction: NetworkDirection,
    /// Result known to the hook.
    outcome: NetworkConnectionOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RawNetworkFlow {
    ended_ns: u64,
    started_ns: u64,
    process_start_time_ns: Option<u64>,
    pid: u32,
    tid: u32,
    source: NetworkEndpoint,
    destination: NetworkEndpoint,
    direction: NetworkDirection,
    tcp_bytes_acked: u64,
    tcp_bytes_received: u64,
}

impl TryFrom<NetworkFlowWire> for RawNetworkFlow {
    type Error = String;

    fn try_from(wire: NetworkFlowWire) -> Result<Self, Self::Error> {
        let direction = match wire.direction {
            NETWORK_DIRECTION_INBOUND => NetworkDirection::Inbound,
            NETWORK_DIRECTION_OUTBOUND => NetworkDirection::Outbound,
            value => return Err(format!("unsupported network flow direction {value}")),
        };
        Ok(Self {
            ended_ns: wire.ended_ns,
            started_ns: wire.started_ns,
            process_start_time_ns: wire.process_start_time_ns(),
            pid: wire.pid,
            tid: wire.tid,
            source: network_endpoint(wire.source, wire.address_family)?,
            destination: network_endpoint(wire.destination, wire.address_family)?,
            direction,
            tcp_bytes_acked: wire.tcp_bytes_acked,
            tcp_bytes_received: wire.tcp_bytes_received,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RawNetworkObservation {
    Connect(RawNetworkEvent),
    Flow(RawNetworkFlow),
}

impl TryFrom<NetworkEventWire> for RawNetworkEvent {
    type Error = String;

    fn try_from(wire: NetworkEventWire) -> Result<Self, Self::Error> {
        let protocol = match wire.protocol {
            NETWORK_PROTOCOL_TCP => NetworkTransportProtocol::Tcp,
            NETWORK_PROTOCOL_UDP => NetworkTransportProtocol::Udp,
            value => return Err(format!("unsupported network protocol {value}")),
        };
        let direction = match wire.direction {
            NETWORK_DIRECTION_OUTBOUND => NetworkDirection::Outbound,
            NETWORK_DIRECTION_INBOUND => NetworkDirection::Inbound,
            value => return Err(format!("unsupported network direction {value}")),
        };
        let outcome = match wire.outcome {
            NETWORK_OUTCOME_UNKNOWN => NetworkConnectionOutcome::Unknown,
            NETWORK_OUTCOME_SUCCEEDED => NetworkConnectionOutcome::Succeeded,
            NETWORK_OUTCOME_FAILED => NetworkConnectionOutcome::Failed,
            value => return Err(format!("unsupported network outcome {value}")),
        };
        let source = wire
            .source()
            .map(|endpoint| network_endpoint(endpoint, wire.address_family))
            .transpose()?;

        Ok(Self {
            timestamp_ns: wire.timestamp_ns,
            pid: wire.pid,
            tid: wire.tid,
            process_start_time_ns: wire.process_start_time_ns(),
            protocol,
            source,
            destination: network_endpoint(wire.destination, wire.address_family)?,
            direction,
            outcome,
        })
    }
}

/// One decoded network record with the latest kernel queue-loss total.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CollectedNetworkEvent {
    /// Decoded record read from the dedicated network ring buffer.
    event: RawNetworkObservation,
    /// Cumulative records rejected by a full network ring buffer.
    kernel_dropped_events: u64,
    /// Cumulative failures to retain TCP completion-correlation state.
    kernel_correlation_failures: u64,
}

/// One decoded successful memory syscall before host normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawMemoryEvent {
    timestamp_ns: u64,
    pid: u32,
    tid: u32,
    process_start_time_ns: Option<u64>,
    operation: MemoryOperation,
    address: u64,
    length: u64,
    protection: MemoryProtection,
    previous_protection: Option<MemoryProtection>,
    backing: MemoryBacking,
    protection_flags: u64,
    mapping_flags: Option<u64>,
    mapping_file_descriptor: Option<i32>,
    loaded_library: Option<RawLoadedLibrary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RawLoadedLibrary {
    path: Vec<u8>,
    device_id: u64,
    inode: u64,
    mode: u32,
    owner_uid: u32,
}

/// Successful cross-process ptrace operation before host normalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RawProcessAccessEvent {
    timestamp_ns: u64,
    actor_pid: u32,
    actor_tid: u32,
    actor_start_time_ns: u64,
    target_pid: u32,
    target_start_time_ns: u64,
    mechanism: RawProcessAccessMechanism,
}

/// Mechanism detail retained without copying target content or pointer data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RawProcessAccessMechanism {
    Ptrace { request: u32 },
    ProcessVmWritev,
    ProcMem,
}

/// Kernel-confirmed proc-memory write awaiting target-generation enrichment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RawProcMemWriteCandidate {
    timestamp_ns: u64,
    actor_pid: u32,
    actor_tid: u32,
    actor_start_time_ns: u64,
    file_descriptor: i32,
}

impl From<ProcMemWriteCandidateWire> for RawProcMemWriteCandidate {
    fn from(wire: ProcMemWriteCandidateWire) -> Self {
        Self {
            timestamp_ns: wire.timestamp_ns,
            actor_pid: wire.actor_pid,
            actor_tid: wire.actor_tid,
            actor_start_time_ns: wire.actor_start_time_ns,
            file_descriptor: wire.file_descriptor,
        }
    }
}

enum ProcMemEnrichment {
    Event(RawProcessAccessEvent),
    FilteredSelfAccess,
    CorrelationFailed,
}

/// Resolves only the exact descriptor confirmed by the kernel file operation.
///
/// Descriptor reuse or process exit becomes an accounted correlation failure;
/// the collector never guesses a target. The procfs path is used transiently
/// and is not retained in canonical telemetry.
fn enrich_proc_mem_write(candidate: RawProcMemWriteCandidate) -> ProcMemEnrichment {
    let Ok(quantum_ns) = process_clock_tick_ns() else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    let expected_actor_start_ns = candidate.actor_start_time_ns / quantum_ns * quantum_ns;
    let Ok(actor_start_before_ns) = process_start_time_ns(candidate.actor_pid) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    if actor_start_before_ns != expected_actor_start_ns {
        return ProcMemEnrichment::CorrelationFailed;
    }

    let descriptor_path = format!(
        "/proc/{}/fd/{}",
        candidate.actor_pid, candidate.file_descriptor
    );
    let Ok(target_path) = fs::read_link(descriptor_path) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    let Some(target_pid) = parse_proc_mem_target(target_path.as_os_str().as_bytes()) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    if target_pid == candidate.actor_pid {
        return ProcMemEnrichment::FilteredSelfAccess;
    }

    let Ok(target_start_before_ns) = process_start_time_ns(target_pid) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    let Ok(actor_start_after_ns) = process_start_time_ns(candidate.actor_pid) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    let Ok(target_start_after_ns) = process_start_time_ns(target_pid) else {
        return ProcMemEnrichment::CorrelationFailed;
    };
    if actor_start_after_ns != expected_actor_start_ns
        || target_start_after_ns != target_start_before_ns
        || target_start_before_ns == 0
    {
        return ProcMemEnrichment::CorrelationFailed;
    }

    ProcMemEnrichment::Event(RawProcessAccessEvent {
        timestamp_ns: candidate.timestamp_ns,
        actor_pid: candidate.actor_pid,
        actor_tid: candidate.actor_tid,
        actor_start_time_ns: candidate.actor_start_time_ns,
        target_pid,
        target_start_time_ns: target_start_before_ns,
        mechanism: RawProcessAccessMechanism::ProcMem,
    })
}

fn parse_proc_mem_target(path: &[u8]) -> Option<u32> {
    // GDB and other native debuggers commonly keep the task-qualified procfs
    // descriptor (`/proc/<tgid>/task/<tid>/mem`). Both forms address the same
    // process memory, so return the numeric thread-group leader while still
    // requiring every component and rejecting aliases such as `self`.
    let path = path.strip_prefix(b"/proc/")?;
    let mut components = path.split(|byte| *byte == b'/');
    let target_pid = parse_nonzero_decimal_pid(components.next()?)?;
    let next = components.next()?;
    if next == b"mem" && components.next().is_none() {
        return Some(target_pid);
    }
    if next != b"task" {
        return None;
    }
    let _target_tid = parse_nonzero_decimal_pid(components.next()?)?;
    if components.next()? != b"mem" || components.next().is_some() {
        return None;
    }
    Some(target_pid)
}

fn parse_nonzero_decimal_pid(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.iter().any(|byte| !byte.is_ascii_digit()) {
        return None;
    }
    let mut pid = 0_u32;
    for digit in digits {
        pid = pid.checked_mul(10)?.checked_add(u32::from(*digit - b'0'))?;
    }
    (pid != 0).then_some(pid)
}

impl TryFrom<ProcessAccessEventWire> for RawProcessAccessEvent {
    type Error = String;

    fn try_from(wire: ProcessAccessEventWire) -> Result<Self, Self::Error> {
        let mechanism = match wire.mechanism {
            PROCESS_ACCESS_MECHANISM_PTRACE => RawProcessAccessMechanism::Ptrace {
                request: wire.request,
            },
            PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV => {
                RawProcessAccessMechanism::ProcessVmWritev
            }
            value => return Err(format!("unsupported process-access mechanism {value}")),
        };
        Ok(Self {
            timestamp_ns: wire.timestamp_ns,
            actor_pid: wire.actor_pid,
            actor_tid: wire.actor_tid,
            actor_start_time_ns: wire.actor_start_time_ns,
            target_pid: wire.target_pid,
            target_start_time_ns: wire.target_start_time_ns,
            mechanism,
        })
    }
}

impl TryFrom<MemoryEventWire> for RawMemoryEvent {
    type Error = String;

    fn try_from(wire: MemoryEventWire) -> Result<Self, Self::Error> {
        let (operation, mapping_flags) = match wire.operation {
            MEMORY_OPERATION_MAPPING_CREATED => {
                (MemoryOperation::MappingCreated, Some(wire.mapping_flags))
            }
            MEMORY_OPERATION_PROTECTION_CHANGED => (MemoryOperation::ProtectionChanged, None),
            value => return Err(format!("unsupported memory operation {value}")),
        };
        let backing = match wire.backing {
            MEMORY_BACKING_ANONYMOUS => MemoryBacking::Anonymous,
            MEMORY_BACKING_FILE => MemoryBacking::FileBacked,
            MEMORY_BACKING_MEMFD => MemoryBacking::Memfd,
            MEMORY_BACKING_UNKNOWN => MemoryBacking::Unknown,
            value => return Err(format!("unsupported memory backing {value}")),
        };
        Ok(Self {
            timestamp_ns: wire.timestamp_ns,
            pid: wire.pid,
            tid: wire.tid,
            process_start_time_ns: wire.process_start_time_ns(),
            operation,
            address: wire.address,
            length: wire.length,
            protection: memory_protection(wire.protection_flags),
            previous_protection: wire.previous_protection_flags().map(memory_protection),
            backing,
            protection_flags: u64::from(wire.protection_flags),
            mapping_flags,
            mapping_file_descriptor: wire.mapping_file_descriptor(),
            loaded_library: None,
        })
    }
}

/// Best-effort enrichment for a regular mapping whose backing inode has no
/// remaining directory links. The operation itself remains direct kernel
/// evidence; the deleted-file classification is an explicitly bounded
/// correlation against the same live process generation and mapping fd.
fn enrich_deleted_file_backing(raw: &mut RawMemoryEvent) {
    if raw.operation != MemoryOperation::MappingCreated || raw.backing != MemoryBacking::FileBacked
    {
        return;
    }
    let (Some(start_time_ns), Some(mapping_fd)) =
        (raw.process_start_time_ns, raw.mapping_file_descriptor)
    else {
        return;
    };
    if mapping_fd < 0 {
        return;
    }

    let Ok(quantum_ns) = process_clock_tick_ns() else {
        return;
    };
    let expected_start_ns = start_time_ns / quantum_ns * quantum_ns;
    let Ok(start_before_ns) = process_start_time_ns(raw.pid) else {
        return;
    };
    if start_before_ns != expected_start_ns {
        return;
    }

    // Opening through procfs pins the referenced file while its link count is
    // checked. No filename or file content crosses the event boundary.
    let descriptor_path = format!("/proc/{}/fd/{mapping_fd}", raw.pid);
    let Some(descriptor) = open_regular_file_nonblocking(&descriptor_path) else {
        return;
    };
    let Ok(metadata) = descriptor.metadata() else {
        return;
    };
    let Ok(start_after_ns) = process_start_time_ns(raw.pid) else {
        return;
    };
    if start_after_ns == expected_start_ns && metadata.is_file() && metadata.nlink() == 0 {
        raw.backing = MemoryBacking::DeletedFile;
    }
}

/// Correlates one executable file mapping with a bounded ELF shared object.
///
/// The exact mapping descriptor is preferred while it remains open. If the
/// loader closed it, the exact mapped range is used through `map_files`.
/// Process generation is checked around all procfs and header reads. The main
/// executable is excluded by device/inode identity, so a PIE executable is not
/// mislabeled merely because it also uses ELF type `ET_DYN`.
fn enrich_loaded_library(raw: &mut RawMemoryEvent) {
    if raw.operation != MemoryOperation::MappingCreated
        || raw.backing != MemoryBacking::FileBacked
        || !raw.protection.executable
    {
        return;
    }
    let (Some(start_time_ns), Some(mapping_fd)) =
        (raw.process_start_time_ns, raw.mapping_file_descriptor)
    else {
        return;
    };
    if mapping_fd < 0 {
        return;
    }

    let Ok(quantum_ns) = process_clock_tick_ns() else {
        return;
    };
    let expected_start_ns = start_time_ns / quantum_ns * quantum_ns;
    if process_start_time_ns(raw.pid).ok() != Some(expected_start_ns) {
        return;
    }

    let descriptor_path = format!("/proc/{}/fd/{mapping_fd}", raw.pid);
    let range_end = match raw.address.checked_add(raw.length) {
        Some(end) => end,
        None => return,
    };
    let map_file_path = format!(
        "/proc/{}/map_files/{:x}-{:x}",
        raw.pid, raw.address, range_end
    );
    let Some((file, observed_path)) =
        open_mapped_file(&descriptor_path).or_else(|| open_mapped_file(&map_file_path))
    else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if !metadata.is_file() || metadata.nlink() == 0 {
        return;
    }

    // Exclude the main executable even when it is position-independent and
    // therefore encoded as ET_DYN like a shared object.
    if let Ok(main_metadata) = fs::metadata(format!("/proc/{}/exe", raw.pid)) {
        if main_metadata.dev() == metadata.dev() && main_metadata.ino() == metadata.ino() {
            return;
        }
    }
    if !is_elf_shared_object(&file) {
        return;
    }
    if process_start_time_ns(raw.pid).ok() != Some(expected_start_ns) {
        return;
    }

    raw.loaded_library = Some(RawLoadedLibrary {
        path: observed_path,
        device_id: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        owner_uid: metadata.uid(),
    });
}

fn open_regular_file_nonblocking(proc_reference: &str) -> Option<File> {
    // A target may close and reuse its mapping fd before enrichment. Reopening
    // /proc/<pid>/fd/<n> through File::open could then wait for a FIFO writer,
    // blocking the daemon's event loop and control socket. O_NONBLOCK prevents
    // that FIFO wait; the post-open type check rejects the reused descriptor.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(proc_reference)
        .ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

fn open_mapped_file(proc_reference: &str) -> Option<(File, Vec<u8>)> {
    // Open first, then resolve through our own pinned descriptor. This prevents
    // a target descriptor close/reuse race from pairing one file's identity
    // with another file's pathname.
    let file = open_regular_file_nonblocking(proc_reference)?;
    let pinned_reference = format!("/proc/self/fd/{}", file.as_raw_fd());
    let path = fs::read_link(pinned_reference).ok()?;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.first() != Some(&b'/') || bytes.contains(&0) {
        return None;
    }
    Some((file, bytes.to_vec()))
}

/// Resolves a process executable only for an exact local policy decision.
///
/// The caller must not publish the returned path merely because it was needed
/// for policy matching. The process generation is checked before and after a
/// pinned `/proc/<pid>/exe` open so PID reuse cannot associate another
/// process's image with the source event. Missing, deleted, or non-regular
/// executable references simply remain unavailable to policy.
pub fn resolve_linux_executable_path_for_policy(
    process_event: &ProcessExecEvent,
) -> Option<Vec<u8>> {
    if process_event.host.operating_system != OperatingSystem::Linux {
        return None;
    }
    let expected_start_ns = process_event.process.start_time_monotonic_ns?;
    if process_start_time_ns(process_event.process.pid).ok() != Some(expected_start_ns) {
        return None;
    }
    let proc_exe = format!("/proc/{}/exe", process_event.process.pid);
    let (file, path) = open_mapped_file(&proc_exe)?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.nlink() == 0 {
        return None;
    }
    if process_start_time_ns(process_event.process.pid).ok() != Some(expected_start_ns) {
        return None;
    }
    Some(path)
}

const ELF_CLASS_32: u8 = 1;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LITTLE: u8 = 1;
const ELF_DATA_BIG: u8 = 2;
const ELF_TYPE_EXECUTABLE: u16 = 2;
const ELF_TYPE_DYNAMIC: u16 = 3;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_MACHINE_AARCH64: u16 = 183;
const PROGRAM_TYPE_LOAD: u32 = 1;
const PROGRAM_TYPE_DYNAMIC: u32 = 2;
const PROGRAM_TYPE_NOTE: u32 = 4;
const PROGRAM_TYPE_GNU_PROPERTY: u32 = 0x6474_e553;
const PROGRAM_TYPE_GNU_STACK: u32 = 0x6474_e551;
const PROGRAM_TYPE_GNU_RELRO: u32 = 0x6474_e552;
const PROGRAM_FLAG_EXECUTE: u32 = 1;
const DYNAMIC_TAG_NULL: u64 = 0;
const DYNAMIC_TAG_BIND_NOW: u64 = 24;
const DYNAMIC_TAG_FLAGS: u64 = 30;
const DYNAMIC_TAG_FLAGS_1: u64 = 0x6fff_fffb;
const DYNAMIC_FLAG_BIND_NOW: u64 = 0x8;
const DYNAMIC_FLAG_1_NOW: u64 = 0x1;
const MAX_PROGRAM_HEADERS: usize = 128;
const MAX_PROGRAM_HEADER_SIZE: usize = 128;
const MAX_DYNAMIC_ENTRIES: usize = 512;
const MAX_PROC_MAPS_BYTES: u64 = 1_048_576;
const MAX_PROC_STATUS_BYTES: u64 = 262_144;
const MAX_PROC_SMAPS_BYTES: u64 = 8_388_608;
const MAX_CPUINFO_BYTES: u64 = 262_144;
const MAX_NOTE_SEGMENT_BYTES: u64 = 65_536;
const NOTE_TYPE_GNU_PROPERTY: u32 = 5;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 2;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: u32 = 1;
const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: u32 = 2;
const GNU_PROPERTY_AARCH64_FEATURE_1_GCS: u32 = 4;

/// Structural ELF facts retained only long enough to construct canonical
/// metadata. The parser deliberately ignores sections, symbols, strings, and
/// executable bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ParsedElfImage {
    elf_machine: u16,
    elf_type: u16,
    has_dynamic: bool,
    has_executable_load: bool,
    stack_policy: ElfStackPolicy,
    has_relro: bool,
    bind_now: bool,
    x86_feature_1: Option<u32>,
    aarch64_feature_1: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct GnuControlFlowFeatures {
    x86: u32,
    aarch64: u32,
}

/// Reads ELF identification, the fixed header, at most 128 program headers,
/// and at most 512 fixed-size dynamic entries. No section names, symbols,
/// dynamic strings, or executable content are collected or retained.
fn parse_elf_image(file: &File) -> Option<ParsedElfImage> {
    let mut header = [0_u8; 64];
    read_file_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF" || header[6] != 1 {
        return None;
    }
    let little_endian = match header[5] {
        ELF_DATA_LITTLE => true,
        ELF_DATA_BIG => false,
        _ => return None,
    };
    let elf_type = read_u16_endian(&header, 16, little_endian)?;
    let elf_machine = read_u16_endian(&header, 18, little_endian)?;
    let elf_class = header[4];
    let (
        program_offset,
        entry_size,
        entry_count,
        flags_offset,
        file_offset_offset,
        file_size_offset,
        minimum_size,
    ) = match elf_class {
        ELF_CLASS_32 => (
            u64::from(read_u32_endian(&header, 28, little_endian)?),
            usize::from(read_u16_endian(&header, 42, little_endian)?),
            usize::from(read_u16_endian(&header, 44, little_endian)?),
            24_usize,
            4_usize,
            16_usize,
            28_usize,
        ),
        ELF_CLASS_64 => (
            read_u64_endian(&header, 32, little_endian)?,
            usize::from(read_u16_endian(&header, 54, little_endian)?),
            usize::from(read_u16_endian(&header, 56, little_endian)?),
            4_usize,
            8_usize,
            32_usize,
            40_usize,
        ),
        _ => return None,
    };
    if entry_count == 0
        || entry_count > MAX_PROGRAM_HEADERS
        || entry_size < minimum_size
        || entry_size > MAX_PROGRAM_HEADER_SIZE
    {
        return None;
    }

    let mut entry = [0_u8; MAX_PROGRAM_HEADER_SIZE];
    let mut has_dynamic = false;
    let mut has_executable_load = false;
    let mut stack_policy = ElfStackPolicy::Unspecified;
    let mut has_relro = false;
    let mut dynamic_range = None;
    let mut x86_feature_1 = Some(0_u32);
    let mut aarch64_feature_1 = Some(0_u32);
    for index in 0..entry_count {
        let offset = u64::try_from(index)
            .ok()?
            .checked_mul(entry_size as u64)?
            .checked_add(program_offset)?;
        read_file_at(file, &mut entry[..entry_size], offset)?;
        let program_type = read_u32_endian(&entry, 0, little_endian)?;
        let flags = read_u32_endian(&entry, flags_offset, little_endian)?;
        has_executable_load |=
            program_type == PROGRAM_TYPE_LOAD && flags & PROGRAM_FLAG_EXECUTE != 0;
        if program_type == PROGRAM_TYPE_DYNAMIC {
            has_dynamic = true;
            let file_offset = match elf_class {
                ELF_CLASS_32 => {
                    u64::from(read_u32_endian(&entry, file_offset_offset, little_endian)?)
                }
                ELF_CLASS_64 => read_u64_endian(&entry, file_offset_offset, little_endian)?,
                _ => return None,
            };
            let file_size = match elf_class {
                ELF_CLASS_32 => {
                    u64::from(read_u32_endian(&entry, file_size_offset, little_endian)?)
                }
                ELF_CLASS_64 => read_u64_endian(&entry, file_size_offset, little_endian)?,
                _ => return None,
            };
            dynamic_range = Some((file_offset, file_size));
        }
        if matches!(program_type, PROGRAM_TYPE_NOTE | PROGRAM_TYPE_GNU_PROPERTY) {
            let note_offset = match elf_class {
                ELF_CLASS_32 => {
                    u64::from(read_u32_endian(&entry, file_offset_offset, little_endian)?)
                }
                ELF_CLASS_64 => read_u64_endian(&entry, file_offset_offset, little_endian)?,
                _ => return None,
            };
            let note_size = match elf_class {
                ELF_CLASS_32 => {
                    u64::from(read_u32_endian(&entry, file_size_offset, little_endian)?)
                }
                ELF_CLASS_64 => read_u64_endian(&entry, file_size_offset, little_endian)?,
                _ => return None,
            };
            match parse_gnu_control_flow_feature_note(
                file,
                elf_class,
                little_endian,
                note_offset,
                note_size,
            ) {
                Ok(Some(features)) => {
                    if let Some(combined) = x86_feature_1.as_mut() {
                        *combined |= features.x86;
                    }
                    if let Some(combined) = aarch64_feature_1.as_mut() {
                        *combined |= features.aarch64;
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    x86_feature_1 = None;
                    aarch64_feature_1 = None;
                }
            }
        }
        if program_type == PROGRAM_TYPE_GNU_STACK {
            stack_policy = if flags & PROGRAM_FLAG_EXECUTE != 0 {
                ElfStackPolicy::Executable
            } else {
                ElfStackPolicy::NonExecutable
            };
        }
        has_relro |= program_type == PROGRAM_TYPE_GNU_RELRO;
    }

    let bind_now = dynamic_range.is_some_and(|(offset, size)| {
        dynamic_segment_has_bind_now(file, elf_class, little_endian, offset, size)
    });
    Some(ParsedElfImage {
        elf_machine,
        elf_type,
        has_dynamic,
        has_executable_load,
        stack_policy,
        has_relro,
        bind_now,
        x86_feature_1,
        aarch64_feature_1,
    })
}

/// Reads only ELF note headers and GNU property descriptors from one limited
/// `PT_NOTE` or `PT_GNU_PROPERTY` segment. It does not inspect section names,
/// symbols, instructions, or any process memory.
fn parse_gnu_control_flow_feature_note(
    file: &File,
    elf_class: u8,
    little_endian: bool,
    offset: u64,
    size: u64,
) -> Result<Option<GnuControlFlowFeatures>, ()> {
    if size == 0 {
        return Ok(None);
    }
    if size > MAX_NOTE_SEGMENT_BYTES {
        return Err(());
    }
    let length = usize::try_from(size).map_err(|_| ())?;
    let mut bytes = vec![0_u8; length];
    read_file_at(file, &mut bytes, offset).ok_or(())?;

    let property_alignment = match elf_class {
        ELF_CLASS_32 => 4_usize,
        ELF_CLASS_64 => 8_usize,
        _ => return Err(()),
    };
    let mut cursor = 0_usize;
    let mut found_features = None::<GnuControlFlowFeatures>;
    while cursor < bytes.len() {
        let remaining = &bytes[cursor..];
        if remaining.iter().all(|byte| *byte == 0) {
            break;
        }
        if remaining.len() < 12 {
            return Err(());
        }
        let name_size = usize::try_from(read_u32_endian(&bytes, cursor, little_endian).ok_or(())?)
            .map_err(|_| ())?;
        let description_size = usize::try_from(
            read_u32_endian(&bytes, cursor.checked_add(4).ok_or(())?, little_endian).ok_or(())?,
        )
        .map_err(|_| ())?;
        let note_type =
            read_u32_endian(&bytes, cursor.checked_add(8).ok_or(())?, little_endian).ok_or(())?;
        let name_start = cursor.checked_add(12).ok_or(())?;
        let name_end = name_start.checked_add(name_size).ok_or(())?;
        let description_start = align_up(name_end, 4).ok_or(())?;
        let description_end = description_start.checked_add(description_size).ok_or(())?;
        let next_note = align_up(description_end, 4).ok_or(())?;
        if next_note > bytes.len() {
            return Err(());
        }

        if note_type == NOTE_TYPE_GNU_PROPERTY
            && bytes.get(name_start..name_end) == Some(b"GNU\0".as_slice())
        {
            let mut features = GnuControlFlowFeatures::default();
            let mut property_cursor = description_start;
            while property_cursor < description_end {
                if description_end.saturating_sub(property_cursor) < 8 {
                    if bytes[property_cursor..description_end]
                        .iter()
                        .all(|byte| *byte == 0)
                    {
                        break;
                    }
                    return Err(());
                }
                let property_type =
                    read_u32_endian(&bytes, property_cursor, little_endian).ok_or(())?;
                let data_size = usize::try_from(
                    read_u32_endian(
                        &bytes,
                        property_cursor.checked_add(4).ok_or(())?,
                        little_endian,
                    )
                    .ok_or(())?,
                )
                .map_err(|_| ())?;
                let data_start = property_cursor.checked_add(8).ok_or(())?;
                let data_end = data_start.checked_add(data_size).ok_or(())?;
                if data_end > description_end {
                    return Err(());
                }
                if property_type == GNU_PROPERTY_X86_FEATURE_1_AND {
                    if data_size != 4 {
                        return Err(());
                    }
                    features.x86 |= read_u32_endian(&bytes, data_start, little_endian).ok_or(())?;
                }
                if property_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND {
                    if data_size != 4 {
                        return Err(());
                    }
                    features.aarch64 |=
                        read_u32_endian(&bytes, data_start, little_endian).ok_or(())?;
                }
                property_cursor = align_up(data_end, property_alignment).ok_or(())?;
                if property_cursor > description_end {
                    return Err(());
                }
            }
            let combined = found_features.get_or_insert_with(GnuControlFlowFeatures::default);
            combined.x86 |= features.x86;
            combined.aarch64 |= features.aarch64;
        }
        cursor = next_note;
    }
    Ok(found_features)
}

fn align_up(value: usize, alignment: usize) -> Option<usize> {
    let mask = alignment.checked_sub(1)?;
    value.checked_add(mask).map(|aligned| aligned & !mask)
}

fn dynamic_segment_has_bind_now(
    file: &File,
    elf_class: u8,
    little_endian: bool,
    offset: u64,
    size: u64,
) -> bool {
    let entry_size = match elf_class {
        ELF_CLASS_32 => 8_u64,
        ELF_CLASS_64 => 16_u64,
        _ => return false,
    };
    let available = size / entry_size;
    let entry_count = available.min(MAX_DYNAMIC_ENTRIES as u64);
    let mut entry = [0_u8; 16];
    for index in 0..entry_count {
        let Some(entry_offset) = index
            .checked_mul(entry_size)
            .and_then(|relative| offset.checked_add(relative))
        else {
            return false;
        };
        if read_file_at(file, &mut entry[..entry_size as usize], entry_offset).is_none() {
            return false;
        }
        let (tag, value) = match elf_class {
            ELF_CLASS_32 => (
                read_u32_endian(&entry, 0, little_endian).map(u64::from),
                read_u32_endian(&entry, 4, little_endian).map(u64::from),
            ),
            ELF_CLASS_64 => (
                read_u64_endian(&entry, 0, little_endian),
                read_u64_endian(&entry, 8, little_endian),
            ),
            _ => return false,
        };
        let (Some(tag), Some(value)) = (tag, value) else {
            return false;
        };
        match tag {
            DYNAMIC_TAG_NULL => return false,
            DYNAMIC_TAG_BIND_NOW => return true,
            DYNAMIC_TAG_FLAGS if value & DYNAMIC_FLAG_BIND_NOW != 0 => return true,
            DYNAMIC_TAG_FLAGS_1 if value & DYNAMIC_FLAG_1_NOW != 0 => return true,
            _ => {}
        }
    }
    false
}

fn is_elf_shared_object(file: &File) -> bool {
    parse_elf_image(file).is_some_and(|image| {
        image.elf_type == ELF_TYPE_DYNAMIC && image.has_dynamic && image.has_executable_load
    })
}

/// Correlates one successful Linux exec with its pinned main image and emits
/// bounded ELF/runtime hardening metadata.
///
/// This is deliberately an enrichment boundary rather than a claim that the
/// observed mitigations prevent exploitation. Process generation is checked
/// before and after procfs inspection; no symbols, strings, arguments, section
/// contents, or executable bytes cross the boundary.
pub fn inspect_linux_executable_image(process_event: &ProcessExecEvent) -> Result<Event, String> {
    inspect_linux_executable_image_version(process_event, false, None, None)
}

/// Produces executable-image schema 4 with pinned-image backing and control-flow
/// declarations, host prerequisites, and process activation observations.
///
/// Daemon integration calls this entry point after x86 schema-2 validation and
/// adds AArch64 mechanism names and optional zero-link main-image evidence.
/// [`inspect_linux_executable_image`] remains available to schema-1 standalone
/// proofs and compatibility tests.
pub fn inspect_linux_executable_image_with_control_flow(
    process_event: &ProcessExecEvent,
) -> Result<Event, String> {
    inspect_linux_executable_image_version(process_event, true, None, None)
}

/// Debug-only timing of procfs executable-image inspection. These fields are
/// never included in canonical events, status, or persistent alert history.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExecutableImageInspectionTiming {
    /// Source event to inspection entry, when both clocks are available.
    pub start_age_ns: Option<u64>,
    /// Source event to the initial `/proc/PID/exe` pin attempt.
    pub pin_attempt_age_ns: Option<u64>,
    /// Source event to the end of the initial pin attempt.
    pub pin_result_age_ns: Option<u64>,
    /// Source event to the final current-image reconfirmation attempt.
    pub reconfirm_attempt_age_ns: Option<u64>,
    /// Source event to inspection return, including a failure return.
    pub finish_age_ns: Option<u64>,
}

/// Measures the source-event-to-inspection stages only when the caller has
/// explicitly enabled debug diagnostics. A failed or incompatible clock read
/// leaves the corresponding age unavailable rather than fabricating timing.
pub fn inspect_linux_executable_image_with_control_flow_timing(
    process_event: &ProcessExecEvent,
) -> (Result<Event, String>, ExecutableImageInspectionTiming) {
    let mut timing = ExecutableImageInspectionTiming::default();
    let result =
        inspect_linux_executable_image_version(process_event, true, Some(&mut timing), None);
    timing.finish_age_ns = executable_image_source_age_ns(process_event);
    (result, timing)
}

fn executable_image_source_age_ns(process_event: &ProcessExecEvent) -> Option<u64> {
    let source_ns = process_event.timestamp.source_monotonic_ns?;
    // CLOCK_MONOTONIC uses the same suspend-excluding clock domain as the
    // source's bpf_ktime_get_ns(). The safe wrapper avoids raw syscalls here.
    let clock = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let seconds = u64::try_from(clock.tv_sec).ok()?;
    let nanoseconds = u64::try_from(clock.tv_nsec).ok()?;
    if nanoseconds >= 1_000_000_000 {
        return None;
    }
    seconds
        .checked_mul(1_000_000_000)?
        .checked_add(nanoseconds)?
        .checked_sub(source_ns)
}

/// Opted-in image measurement with per-collector I/O limits.
pub fn inspect_linux_executable_image_measured(
    process_event: &ProcessExecEvent,
    budget: &mut ImageMeasurement,
    mut timing: Option<&mut ExecutableImageInspectionTiming>,
) -> Result<Event, String> {
    let result = inspect_linux_executable_image_version(
        process_event,
        true,
        timing.as_deref_mut(),
        Some(budget),
    );
    if let Some(timing) = timing {
        timing.finish_age_ns = executable_image_source_age_ns(process_event);
    }
    result
}

fn inspect_linux_executable_image_version(
    process_event: &ProcessExecEvent,
    include_control_flow: bool,
    mut timing: Option<&mut ExecutableImageInspectionTiming>,
    measurement: Option<&mut ImageMeasurement>,
) -> Result<Event, String> {
    if let Some(timing) = timing.as_deref_mut() {
        timing.start_age_ns = executable_image_source_age_ns(process_event);
    }
    Event::ProcessExec(process_event.clone())
        .validate()
        .map_err(|error| format!("invalid source exec event: {error}"))?;
    if process_event.host.operating_system != OperatingSystem::Linux {
        return Err("executable-image inspection requires a Linux exec event".to_owned());
    }
    if process_event.process.generation_domain != selected_generation_domain() {
        return Err("process generation domain differs from selected source".to_owned());
    }
    let expected_start_ns = process_event
        .process
        .start_time_monotonic_ns
        .ok_or_else(|| "exec event lacks a stable process generation".to_owned())?;
    if process_start_time_ns(process_event.process.pid).ok() != Some(expected_start_ns) {
        return Err("process generation changed before executable-image inspection".to_owned());
    }

    let proc_exe = format!("/proc/{}/exe", process_event.process.pid);
    if let Some(timing) = timing.as_deref_mut() {
        timing.pin_attempt_age_ns = executable_image_source_age_ns(process_event);
    }
    let pinned = open_mapped_file(&proc_exe);
    if let Some(timing) = timing.as_deref_mut() {
        timing.pin_result_age_ns = executable_image_source_age_ns(process_event);
    }
    let (file, path) =
        pinned.ok_or_else(|| "cannot pin or resolve the selected main executable".to_owned())?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat the pinned main executable: {error}"))?;
    if !metadata.is_file() || (!include_control_flow && metadata.nlink() == 0) {
        return Err("selected main executable is not an eligible regular file".to_owned());
    }
    let parsed = parse_elf_image(&file)
        .ok_or_else(|| "selected main executable is not a bounded valid ELF image".to_owned())?;
    if !matches!(parsed.elf_type, ELF_TYPE_EXECUTABLE | ELF_TYPE_DYNAMIC)
        || !parsed.has_executable_load
    {
        return Err("selected ELF image has no executable load segment".to_owned());
    }
    let runtime_stack = observe_runtime_stack(process_event.process.pid);
    let control_flow_protections = if include_control_flow {
        observe_control_flow_protections(
            &parsed,
            process_event.process.pid,
            metadata.dev(),
            metadata.ino(),
        )
    } else {
        Vec::new()
    };
    if process_start_time_ns(process_event.process.pid).ok() != Some(expected_start_ns) {
        return Err("process generation changed during executable-image inspection".to_owned());
    }
    // Re-exec keeps the generation. Re-open the current image and compare its
    // identity as well; a changing link count cannot establish a stable snapshot.
    if let Some(timing) = timing {
        timing.reconfirm_attempt_age_ns = executable_image_source_age_ns(process_event);
    }
    let current = fs::metadata(&proc_exe)
        .map_err(|error| format!("cannot reconfirm current executable: {error}"))?;
    let pinned = file
        .metadata()
        .map_err(|error| format!("cannot reconfirm pinned executable: {error}"))?;
    if !same_main_image_snapshot(&metadata, &pinned, &current)
        || process_start_time_ns(process_event.process.pid).ok() != Some(expected_start_ns)
    {
        return Err("main executable identity or link count changed during inspection".to_owned());
    }
    let backing = if include_control_flow
        && process_event.executable.backing != Some(darkaegis_events::ExecutableBacking::Memfd)
    {
        main_image_backing(metadata.nlink(), &path)
    } else {
        None
    };

    let source_identity = process_event
        .timestamp
        .source_monotonic_ns
        .unwrap_or(process_event.timestamp.observed_unix_ns);
    let event = Event::ExecutableImage(ExecutableImageEvent {
        schema_version: if !process_event.process.generation_domain.is_legacy() {
            darkaegis_events::EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
        } else if !include_control_flow {
            1
        } else {
            EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION
        },
        event_id: format!(
            "image:{}:{}:{}",
            process_event.host.boot_session_id, source_identity, process_event.process.pid
        ),
        timestamp: process_event.timestamp,
        host: process_event.host.clone(),
        process: process_event.process,
        role: ExecutableImageRole::MainExecutable,
        fingerprint: measurement.and_then(|budget| budget.measure(process_event, &file, &metadata)),
        path: FilePath::from_unix_bytes(path).map_err(|error| error.to_string())?,
        format: ExecutableImageFormat::Elf,
        backing,
        elf: ElfHardeningMetadata {
            position_independent: parsed.elf_type == ELF_TYPE_DYNAMIC,
            stack_policy: parsed.stack_policy,
            runtime_stack,
            relro: if !parsed.has_relro {
                ElfRelroStatus::Absent
            } else if parsed.bind_now {
                ElfRelroStatus::Full
            } else {
                ElfRelroStatus::SegmentPresent
            },
            control_flow_protections,
        },
        evidence: EvidenceStrength::CorrelatedInference,
        platform: Some(ExecutableImagePlatformMetadata::Linux(
            LinuxExecutableImageMetadata {
                device_id: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                owner_uid: metadata.uid(),
                link_count: include_control_flow.then_some(metadata.nlink()),
            },
        )),
    });
    event.validate().map_err(|error| error.to_string())?;
    Ok(event)
}

fn same_main_image_snapshot(
    before: &fs::Metadata,
    pinned: &fs::Metadata,
    current: &fs::Metadata,
) -> bool {
    [pinned, current].iter().all(|snapshot| {
        snapshot.is_file()
            && snapshot.dev() == before.dev()
            && snapshot.ino() == before.ino()
            && snapshot.nlink() == before.nlink()
    })
}

fn main_image_backing(
    link_count: u64,
    pinned_path: &[u8],
) -> Option<darkaegis_events::ExecutableImageBacking> {
    // procfs renders anonymous memfd files as /memfd:... (deleted). Exclude
    // that synthetic namespace even without the separately opt-in exec hooks.
    // Also decline O_TMPFILE's synthetic #inode names: zero links alone do not
    // prove an ordinary pathname was removed. Suffix checks are corroboration
    // only; linked files literally named '(deleted)' never qualify.
    let name = pinned_path.rsplit(|byte| *byte == b'/').next()?;
    (link_count == 0
        && pinned_path.first() == Some(&b'/')
        && !pinned_path.starts_with(b"/memfd:")
        && !name.starts_with(b"#")
        && pinned_path.ends_with(b" (deleted)"))
    .then_some(darkaegis_events::ExecutableImageBacking::DeletedFile)
}

fn observe_control_flow_protections(
    parsed: &ParsedElfImage,
    pid: u32,
    executable_device: u64,
    executable_inode: u64,
) -> Vec<ControlFlowProtectionObservation> {
    match parsed.elf_machine {
        ELF_MACHINE_X86_64 => observe_x86_control_flow_protections(parsed, pid),
        ELF_MACHINE_AARCH64 => {
            observe_arm64_control_flow_protections(parsed, pid, executable_device, executable_inode)
        }
        _ => Vec::new(),
    }
}

fn observe_x86_control_flow_protections(
    parsed: &ParsedElfImage,
    pid: u32,
) -> Vec<ControlFlowProtectionObservation> {
    let cpu_flags = read_limited_file("/proc/cpuinfo", MAX_CPUINFO_BYTES)
        .and_then(|contents| parse_first_cpu_feature_line(&contents, b"flags"));
    let thread_features = read_limited_file(&format!("/proc/{pid}/status"), MAX_PROC_STATUS_BYTES)
        .and_then(|contents| parse_x86_thread_features(&contents));

    [
        (
            ControlFlowProtectionMechanism::X86IndirectBranchTracking,
            GNU_PROPERTY_X86_FEATURE_1_IBT,
            "ibt",
            "ibt",
        ),
        (
            ControlFlowProtectionMechanism::X86ShadowStack,
            GNU_PROPERTY_X86_FEATURE_1_SHSTK,
            "user_shstk",
            "shstk",
        ),
    ]
    .into_iter()
    .map(
        |(mechanism, declaration_bit, capability_token, activation_token)| {
            let declared_compatibility =
                parsed
                    .x86_feature_1
                    .map_or(ProtectionDeclarationState::Unknown, |features| {
                        if features & declaration_bit != 0 {
                            ProtectionDeclarationState::Declared
                        } else {
                            ProtectionDeclarationState::NotDeclared
                        }
                    });
            let mut host_capability =
                cpu_flags
                    .as_ref()
                    .map_or(ProtectionCapabilityState::Unknown, |flags| {
                        if token_list_contains(flags, capability_token) {
                            ProtectionCapabilityState::Available
                        } else {
                            ProtectionCapabilityState::Unavailable
                        }
                    });
            let process_activation = match thread_features.as_ref() {
                Some(features) if token_list_contains(features, activation_token) => {
                    host_capability = ProtectionCapabilityState::Available;
                    ProtectionActivationState::Active
                }
                Some(_) if host_capability == ProtectionCapabilityState::Available => {
                    ProtectionActivationState::Inactive
                }
                Some(_) if host_capability == ProtectionCapabilityState::Unavailable => {
                    ProtectionActivationState::Unavailable
                }
                Some(_) => ProtectionActivationState::Unknown,
                None => ProtectionActivationState::Unavailable,
            };
            ControlFlowProtectionObservation {
                mechanism,
                declared_compatibility,
                host_capability,
                process_activation,
            }
        },
    )
    .collect()
}

fn observe_arm64_control_flow_protections(
    parsed: &ParsedElfImage,
    pid: u32,
    executable_device: u64,
    executable_inode: u64,
) -> Vec<ControlFlowProtectionObservation> {
    let cpu_features = read_limited_file("/proc/cpuinfo", MAX_CPUINFO_BYTES)
        .and_then(|contents| parse_first_cpu_feature_line(&contents, b"Features"));
    let bti_mapping = observe_arm64_bti_mapping(pid, executable_device, executable_inode);

    [
        (
            ControlFlowProtectionMechanism::Arm64BranchTargetIdentification,
            GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
            "bti",
        ),
        (
            ControlFlowProtectionMechanism::Arm64PointerAuthentication,
            GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
            "paca",
        ),
        (
            ControlFlowProtectionMechanism::Arm64GuardedControlStack,
            GNU_PROPERTY_AARCH64_FEATURE_1_GCS,
            "gcs",
        ),
    ]
    .into_iter()
    .map(|(mechanism, declaration_bit, capability_token)| {
        let declared_compatibility =
            parsed
                .aarch64_feature_1
                .map_or(ProtectionDeclarationState::Unknown, |features| {
                    if features & declaration_bit != 0 {
                        ProtectionDeclarationState::Declared
                    } else {
                        ProtectionDeclarationState::NotDeclared
                    }
                });
        let mut host_capability =
            cpu_features
                .as_ref()
                .map_or(ProtectionCapabilityState::Unknown, |features| {
                    if token_list_contains(features, capability_token) {
                        ProtectionCapabilityState::Available
                    } else {
                        ProtectionCapabilityState::Unavailable
                    }
                });
        let process_activation =
            if mechanism == ControlFlowProtectionMechanism::Arm64BranchTargetIdentification {
                match bti_mapping {
                    Some(true) => {
                        host_capability = ProtectionCapabilityState::Available;
                        ProtectionActivationState::Active
                    }
                    Some(false) if host_capability == ProtectionCapabilityState::Available => {
                        ProtectionActivationState::Inactive
                    }
                    Some(false) if host_capability == ProtectionCapabilityState::Unavailable => {
                        ProtectionActivationState::Unavailable
                    }
                    Some(false) => ProtectionActivationState::Unknown,
                    None => ProtectionActivationState::Unavailable,
                }
            } else {
                // Linux does not expose another process's PAC instruction use or
                // PR_GET_SHADOW_STACK_STATUS state through procfs. Declaration
                // and host support must not be promoted into activation evidence.
                ProtectionActivationState::Unavailable
            };
        ControlFlowProtectionObservation {
            mechanism,
            declared_compatibility,
            host_capability,
            process_activation,
        }
    })
    .collect()
}

fn read_limited_file(path: &str, maximum_bytes: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut contents = Vec::new();
    file.take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .ok()?;
    if contents.len() as u64 > maximum_bytes {
        return None;
    }
    Some(contents)
}

fn parse_first_cpu_feature_line(contents: &[u8], expected_name: &[u8]) -> Option<Vec<u8>> {
    contents.split(|byte| *byte == b'\n').find_map(|line| {
        let (name, values) = split_status_field(line)?;
        (name == expected_name).then(|| values.to_vec())
    })
}

fn observe_arm64_bti_mapping(pid: u32, device: u64, inode: u64) -> Option<bool> {
    let contents = read_limited_file(&format!("/proc/{pid}/smaps"), MAX_PROC_SMAPS_BYTES)?;
    arm64_bti_mapping_from_smaps(&contents, device, inode)
}

fn arm64_bti_mapping_from_smaps(contents: &[u8], device: u64, inode: u64) -> Option<bool> {
    let expected_major = u64::from(libc::major(device));
    let expected_minor = u64::from(libc::minor(device));
    let mut selected_mapping = false;
    let mut selected_mapping_observed = false;
    let mut active = false;

    for line in contents.split(|byte| *byte == b'\n') {
        if let Some((mapping_device, mapping_inode, executable)) = parse_smaps_mapping_header(line)
        {
            selected_mapping = executable
                && mapping_device == (expected_major, expected_minor)
                && mapping_inode == inode;
            continue;
        }
        if !selected_mapping {
            continue;
        }
        let Some((name, values)) = split_status_field(line) else {
            continue;
        };
        if name == b"VmFlags" {
            selected_mapping_observed = true;
            active |= token_list_contains(values, "bt");
            selected_mapping = false;
        }
    }

    selected_mapping_observed.then_some(active)
}

fn parse_smaps_mapping_header(line: &[u8]) -> Option<((u64, u64), u64, bool)> {
    let mut fields = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let range = fields.next()?;
    if !range.contains(&b'-') {
        return None;
    }
    let permissions = fields.next()?;
    let _offset = fields.next()?;
    let device = fields.next()?;
    let inode = parse_ascii_u64(fields.next()?, 10)?;
    let delimiter = device.iter().position(|byte| *byte == b':')?;
    let major = parse_ascii_u64(device.get(..delimiter)?, 16)?;
    let minor = parse_ascii_u64(device.get(delimiter.checked_add(1)?..)?, 16)?;
    Some(((major, minor), inode, permissions.get(2) == Some(&b'x')))
}

fn parse_ascii_u64(value: &[u8], radix: u32) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?;
    u64::from_str_radix(text, radix).ok()
}

fn parse_x86_thread_features(contents: &[u8]) -> Option<Vec<u8>> {
    contents.split(|byte| *byte == b'\n').find_map(|line| {
        let (name, values) = split_status_field(line)?;
        (name == b"x86_Thread_features").then(|| values.to_vec())
    })
}

fn split_status_field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let delimiter = line.iter().position(|byte| *byte == b':')?;
    let name = line.get(..delimiter)?;
    let values = line.get(delimiter.checked_add(1)?..)?;
    Some((name.trim_ascii(), values.trim_ascii()))
}

fn token_list_contains(values: &[u8], expected: &str) -> bool {
    values
        .split(|byte| byte.is_ascii_whitespace())
        .any(|token| token == expected.as_bytes())
}

fn observe_runtime_stack(pid: u32) -> RuntimeStackState {
    let Ok(file) = File::open(format!("/proc/{pid}/maps")) else {
        return RuntimeStackState::Unavailable;
    };
    let mut contents = Vec::new();
    if file
        .take(MAX_PROC_MAPS_BYTES.saturating_add(1))
        .read_to_end(&mut contents)
        .is_err()
        || contents.len() as u64 > MAX_PROC_MAPS_BYTES
    {
        return RuntimeStackState::Unavailable;
    }
    for line in contents.split(|byte| *byte == b'\n') {
        if !line.ends_with(b" [stack]") {
            continue;
        }
        let mut fields = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let _address_range = fields.next();
        let Some(permissions) = fields.next() else {
            return RuntimeStackState::Unavailable;
        };
        return if permissions.get(2) == Some(&b'x') {
            RuntimeStackState::Executable
        } else {
            RuntimeStackState::NonExecutable
        };
    }
    RuntimeStackState::Unavailable
}

fn read_file_at(file: &File, buffer: &mut [u8], offset: u64) -> Option<()> {
    let mut read = 0_usize;
    while read < buffer.len() {
        let relative = u64::try_from(read).ok()?;
        let count = file
            .read_at(&mut buffer[read..], offset.checked_add(relative)?)
            .ok()?;
        if count == 0 {
            return None;
        }
        read = read.checked_add(count)?;
    }
    Some(())
}

fn read_u16_endian(bytes: &[u8], offset: usize, little: bool) -> Option<u16> {
    let value = [*bytes.get(offset)?, *bytes.get(offset.checked_add(1)?)?];
    Some(if little {
        u16::from_le_bytes(value)
    } else {
        u16::from_be_bytes(value)
    })
}

fn read_u32_endian(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let value: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

fn read_u64_endian(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let value: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(value)
    } else {
        u64::from_be_bytes(value)
    })
}

const fn memory_protection(flags: u32) -> MemoryProtection {
    MemoryProtection {
        readable: flags & 1 != 0,
        writable: flags & 2 != 0,
        executable: flags & 4 != 0,
    }
}

/// One decoded memory record with its latest bounded-kernel health totals.
#[derive(Clone, Debug, Eq, PartialEq)]
struct CollectedMemoryEvent {
    event: RawMemoryProofEvent,
    kernel_dropped_events: u64,
    kernel_correlation_failures: u64,
}

/// Canonicalizable record emitted by the executable-memory proof source.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RawMemoryProofEvent {
    /// One successful executable memory-management operation.
    Memory(RawMemoryEvent),
    /// One post-success memfd-backed executable replacement.
    Exec(RawProcessExecEvent),
    /// One successful same-generation cross-process ptrace operation.
    ProcessAccess(RawProcessAccessEvent),
}

fn network_endpoint(
    endpoint: NetworkEndpointWire,
    address_family: u8,
) -> Result<NetworkEndpoint, String> {
    let (address, ipv6_scope_id) = match address_family {
        NETWORK_ADDRESS_FAMILY_IPV4 => (
            IpAddr::V4(Ipv4Addr::new(
                endpoint.address[0],
                endpoint.address[1],
                endpoint.address[2],
                endpoint.address[3],
            )),
            None,
        ),
        NETWORK_ADDRESS_FAMILY_IPV6 => (
            IpAddr::V6(Ipv6Addr::from(endpoint.address)),
            (endpoint.scope_id != 0).then_some(endpoint.scope_id),
        ),
        value => return Err(format!("unsupported network address family {value}")),
    };
    let normalized = NetworkEndpoint {
        address,
        port: endpoint.port,
        ipv6_scope_id,
    };
    normalized.validate().map_err(|error| error.to_string())?;
    Ok(normalized)
}

/// Converts Linux collector records into the versioned portable event schema.
#[derive(Clone)]
struct LinuxEventNormalizer {
    boot_session_id: String,
    host_id: Option<String>,
    process_start_quantum_ns: u64,
    generation_domain: darkaegis_events::ProcessGenerationDomain,
}

fn selected_generation_domain() -> darkaegis_events::ProcessGenerationDomain {
    if darkaegis_linux_fanotify::exact_process_birth_enabled() {
        darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
    } else {
        darkaegis_events::ProcessGenerationDomain::Legacy
    }
}

impl LinuxEventNormalizer {
    /// Reads the kernel boot ID and creates a normalizer for this boot session.
    fn for_current_host() -> Result<Self, String> {
        let boot_session_id = fs::read_to_string(LINUX_BOOT_ID_PATH)
            .map_err(|error| format!("failed to read {LINUX_BOOT_ID_PATH}: {error}"))?;
        let process_start_quantum_ns = process_clock_tick_ns()
            .map_err(|error| format!("failed to determine process identity precision: {error}"))?;
        let mut normalizer = Self::new_with_process_start_quantum(
            boot_session_id.trim().to_owned(),
            None,
            process_start_quantum_ns,
        )?;
        normalizer.generation_domain = selected_generation_domain();
        Ok(normalizer)
    }

    /// Creates a normalizer with an explicit shared process-start precision.
    fn new_with_process_start_quantum(
        boot_session_id: String,
        host_id: Option<String>,
        process_start_quantum_ns: u64,
    ) -> Result<Self, String> {
        validate_local_identifier("boot session ID", &boot_session_id)?;
        if let Some(host_id) = &host_id {
            validate_local_identifier("host ID", host_id)?;
        }
        if process_start_quantum_ns == 0 {
            return Err("process start-time quantum must be non-zero".to_owned());
        }
        Ok(Self {
            boot_session_id,
            host_id,
            process_start_quantum_ns,
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
        })
    }

    /// Reduces kernel nanoseconds to the precision shared with procfs.
    fn canonical_process_start(&self, value: Option<u64>) -> Option<u64> {
        value.map(|value| value / self.process_start_quantum_ns * self.process_start_quantum_ns)
    }

    fn event_schema(&self, legacy: u32) -> u32 {
        if self.generation_domain.is_legacy() {
            legacy
        } else {
            darkaegis_events::EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
        }
    }

    /// Converts either supported raw lifecycle record using the current wall clock.
    fn normalize_process_event(&self, raw: RawProcessEvent) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_process_event_at(raw, observed_unix_ns)
    }

    /// Exhaustively converts every raw lifecycle variant using one observation time.
    fn normalize_process_event_at(
        &self,
        raw: RawProcessEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        match raw {
            RawProcessEvent::Fork(event) => self.normalize_process_fork_at(event, observed_unix_ns),
            RawProcessEvent::Exec(event) => self.normalize_process_exec_at(event, observed_unix_ns),
            RawProcessEvent::Exit(event) => self.normalize_process_exit_at(event, observed_unix_ns),
            RawProcessEvent::PreExec(_) => {
                Err("pre-exec attempt is not a canonical process event".to_owned())
            }
        }
    }

    /// Converts a decoded network observation using the current wall clock.
    fn normalize_network_event(&self, raw: RawNetworkEvent) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_network_event_at(raw, observed_unix_ns)
    }

    fn normalize_network_observation(&self, raw: RawNetworkObservation) -> Result<Event, String> {
        match raw {
            RawNetworkObservation::Connect(event) => self.normalize_network_event(event),
            RawNetworkObservation::Flow(event) => {
                self.normalize_network_flow_at(event, current_unix_time_ns()?)
            }
        }
    }

    fn normalize_network_flow_at(
        &self,
        raw: RawNetworkFlow,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let event = Event::NetworkFlow(NetworkFlowEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "network_flow:{}:{}:{}:{}",
                self.boot_session_id, raw.ended_ns, raw.pid, raw.tid
            ),
            connection_event_id: format!(
                "network:{}:{}:{}:{}",
                self.boot_session_id, raw.started_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.ended_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.process_start_time_ns),
            },
            source: raw.source,
            destination: raw.destination,
            direction: raw.direction,
            started_monotonic_ns: raw.started_ns,
            duration_ns: raw.ended_ns - raw.started_ns,
            tcp_bytes_acked: raw.tcp_bytes_acked,
            tcp_bytes_received: raw.tcp_bytes_received,
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Normalizes network evidence using an explicit observation time.
    fn normalize_network_event_at(
        &self,
        raw: RawNetworkEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let event = Event::NetworkConnect(NetworkConnectEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "network:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.process_start_time_ns),
            },
            protocol: raw.protocol,
            source: raw.source,
            destination: raw.destination,
            direction: raw.direction,
            outcome: raw.outcome,
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Converts a successful memory operation using the current wall clock.
    fn normalize_memory_event(&self, raw: RawMemoryEvent) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_memory_event_at(raw, observed_unix_ns)
    }

    /// Normalizes direct memory evidence using an explicit observation time.
    fn normalize_memory_event_at(
        &self,
        raw: RawMemoryEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let evidence = if raw.previous_protection.is_some()
            || matches!(
                raw.backing,
                MemoryBacking::Memfd | MemoryBacking::DeletedFile
            ) {
            MemoryEvidenceKind::CorrelatedInference
        } else {
            MemoryEvidenceKind::DirectObservation
        };
        let (loaded_library, loaded_library_metadata) = match raw.loaded_library {
            Some(library) => {
                let path_context = LibraryPathContext::from_unix_path(&library.path);
                let path =
                    FilePath::from_unix_bytes(library.path).map_err(|error| error.to_string())?;
                (
                    Some(LoadedLibrary {
                        path,
                        format: LibraryFormat::Elf,
                        path_context,
                    }),
                    Some(LinuxLoadedLibraryMetadata {
                        device_id: library.device_id,
                        inode: library.inode,
                        mode: library.mode,
                        owner_uid: library.owner_uid,
                    }),
                )
            }
            None => (None, None),
        };
        let evidence = if loaded_library.is_some() {
            MemoryEvidenceKind::CorrelatedInference
        } else {
            evidence
        };
        let event = Event::MemoryActivity(MemoryActivityEvent {
            schema_version: self.event_schema(MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION),
            event_id: format!(
                "memory:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.process_start_time_ns),
            },
            operation: raw.operation,
            address: raw.address,
            length: raw.length,
            protection: raw.protection,
            previous_protection: raw.previous_protection,
            backing: raw.backing,
            evidence,
            loaded_library,
            platform: Some(MemoryActivityPlatformMetadata::Linux(
                LinuxMemoryActivityMetadata {
                    tid: raw.tid,
                    protection_flags: raw.protection_flags,
                    mapping_flags: raw.mapping_flags,
                    loaded_library: loaded_library_metadata,
                },
            )),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Converts successful cross-process access using the current wall clock.
    fn normalize_process_access_event(&self, raw: RawProcessAccessEvent) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_process_access_event_at(raw, observed_unix_ns)
    }

    /// Normalizes a fully identified ptrace result at one observation time.
    fn normalize_process_access_event_at(
        &self,
        raw: RawProcessAccessEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let (operation, mechanism, ptrace_request) = match raw.mechanism {
            RawProcessAccessMechanism::Ptrace { request } => {
                let request = u64::from(request);
                (
                    process_access_operation_from_linux_ptrace(request),
                    LinuxProcessAccessMechanism::Ptrace,
                    Some(request),
                )
            }
            RawProcessAccessMechanism::ProcessVmWritev => (
                darkaegis_events::ProcessAccessOperation::Write,
                LinuxProcessAccessMechanism::ProcessVmWritev,
                None,
            ),
            RawProcessAccessMechanism::ProcMem => (
                darkaegis_events::ProcessAccessOperation::Write,
                LinuxProcessAccessMechanism::ProcMem,
                None,
            ),
        };
        let event = Event::ProcessAccess(ProcessAccessEvent {
            schema_version: self.event_schema(PROCESS_ACCESS_EVENT_SCHEMA_VERSION),
            event_id: format!(
                "process_access:{}:{}:{}:{}:{}",
                self.boot_session_id,
                raw.timestamp_ns,
                raw.actor_pid,
                raw.actor_tid,
                raw.target_pid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            actor: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.actor_pid,
                start_time_monotonic_ns: self
                    .canonical_process_start(Some(raw.actor_start_time_ns)),
            },
            target: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.target_pid,
                start_time_monotonic_ns: self
                    .canonical_process_start(Some(raw.target_start_time_ns)),
            },
            operation,
            evidence: EvidenceStrength::CorrelatedInference,
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            platform: Some(ProcessAccessPlatformMetadata::Linux(
                LinuxProcessAccessMetadata {
                    write_confirmed: operation == darkaegis_events::ProcessAccessOperation::Write,
                    tid: raw.actor_tid,
                    mechanism,
                    ptrace_request,
                },
            )),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Normalizes a process exit using an explicit observation time.
    fn normalize_process_fork_at(
        &self,
        raw: ForkEventWire,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let event = Event::ProcessFork(ProcessForkEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "fork:{}:{}:{}",
                self.boot_session_id, raw.child_start_time_ns, raw.child_tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.child_tid,
                start_time_monotonic_ns: self
                    .canonical_process_start(Some(raw.child_start_time_ns)),
            },
            parent: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.parent_tgid,
                start_time_monotonic_ns: self.canonical_process_start(
                    (raw.parent_start_time_ns != 0).then_some(raw.parent_start_time_ns),
                ),
            },
            parent_task_id: raw.parent_tid,
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    fn normalize_process_exit_at(
        &self,
        raw: RawProcessExitEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let event = Event::ProcessExit(ProcessExitEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "exit:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.start_time_ns),
            },
            platform: Some(ProcessPlatformMetadata::Linux(LinuxProcessMetadata {
                tid: raw.tid,
                cgroup_id: None,
                execution_mechanism: None,
                kernel_exec_proof: None,
            })),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Converts one selected fatal-signal exit into exact crash evidence.
    ///
    /// Ordinary exits and signals outside the intentionally narrow fault set
    /// return `None`. A selected fault without fork-time identity is rejected
    /// by the standalone source before this boundary.
    fn normalize_process_fault_at(
        &self,
        raw: RawProcessExitEvent,
        observed_unix_ns: u64,
    ) -> Result<Option<Event>, String> {
        let Some(raw_exit_code) = raw.exit_code else {
            return Ok(None);
        };
        let signal = raw_exit_code & 0x7f;
        let Some(fault) = process_fault_kind_from_linux_signal(signal) else {
            return Ok(None);
        };
        let Some(start_time_monotonic_ns) = self.canonical_process_start(raw.start_time_ns) else {
            return Err("selected process fault lacks fork-time identity".to_owned());
        };
        let cause = raw.signal_code.and_then(|signal_code| {
            process_fault_cause_from_linux_signal_code(signal, signal_code)
        });
        let event = Event::ProcessFault(ProcessFaultEvent {
            schema_version: self.event_schema(PROCESS_FAULT_EVENT_SCHEMA_VERSION),
            event_id: format!(
                "fault:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: Some(start_time_monotonic_ns),
            },
            fault,
            cause,
            evidence: EvidenceStrength::CorrelatedInference,
            platform: ProcessFaultPlatformMetadata::Linux(LinuxProcessFaultMetadata {
                tid: raw.tid,
                signal,
                raw_exit_code,
                core_dump_flag: raw_exit_code & 0x80 != 0,
                signal_code: raw.signal_code,
            }),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(Some(event))
    }

    /// Converts one successful selected credential transition into canonical evidence.
    fn normalize_privilege_change_at(
        &self,
        raw: RawPrivilegeEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let mechanism_detail = match raw.mechanism {
            PRIVILEGE_MECHANISM_SETUID => "setuid",
            PRIVILEGE_MECHANISM_SETRESUID => "setresuid",
            other => return Err(format!("unsupported privilege mechanism {other}")),
        };
        let event = Event::PrivilegeChange(PrivilegeChangeEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "privilege:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self
                    .canonical_process_start(Some(raw.process_start_time_ns)),
            },
            event_kind: PrivilegeEventKind::CredentialTransition,
            mechanism: PrivilegeMechanism::CredentialSystemCall,
            mechanism_detail: Some(mechanism_detail.to_owned()),
            requesting_identity: CredentialIdentity {
                user_id: raw.requesting_uid.to_string(),
                effective_user_id: raw.requesting_effective_uid.map(|uid| uid.to_string()),
                primary_group_id: Some(raw.requesting_gid.to_string()),
                effective_group_id: None,
            },
            target_identity: Some(CredentialIdentity {
                user_id: raw.target_uid.to_string(),
                effective_user_id: raw.target_effective_uid.map(|uid| uid.to_string()),
                primary_group_id: Some(raw.target_gid.to_string()),
                effective_group_id: None,
            }),
            outcome: PrivilegeOutcome::Succeeded,
            tty_present: None,
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    /// Normalizes an event using an explicit observation time for replay and tests.
    fn normalize_process_exec_at(
        &self,
        raw: RawProcessExecEvent,
        observed_unix_ns: u64,
    ) -> Result<Event, String> {
        let event = Event::ProcessExec(ProcessExecEvent {
            schema_version: if !self.generation_domain.is_legacy() {
                darkaegis_events::EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
            } else if raw.main_executable_file.is_some() {
                if raw.start_time_ns.is_some() {
                    PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                } else {
                    PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
                }
            } else if raw.kernel_exec_proof.is_some() {
                PROCESS_EXEC_EVENT_SCHEMA_VERSION
            } else {
                EVENT_SCHEMA_VERSION
            },
            event_id: format!(
                "exec:{}:{}:{}:{}",
                self.boot_session_id, raw.timestamp_ns, raw.pid, raw.tid
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                source_monotonic_ns: Some(raw.timestamp_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.start_time_ns),
            },
            parent: raw.parent_pid.map(|pid| ProcessIdentity {
                generation_domain: self.generation_domain,
                pid,
                start_time_monotonic_ns: self.canonical_process_start(raw.parent_start_time_ns),
            }),
            user: UserIdentity {
                user_id: raw.uid.to_string(),
                primary_group_id: Some(raw.gid.to_string()),
            },
            executable: ExecutableIdentity {
                command: raw.command,
                path: None,
                arguments: None,
                backing: raw.executable_backing,
                backing_evidence: raw.backing_evidence,
            },
            platform: Some(ProcessPlatformMetadata::Linux(LinuxProcessMetadata {
                tid: raw.tid,
                cgroup_id: Some(raw.cgroup_id),
                execution_mechanism: raw.execution_mechanism,
                kernel_exec_proof: raw.kernel_exec_proof.map(
                    |(task_start_monotonic_ns, self_exec_id)| LinuxKernelExecProof {
                        task_start_monotonic_ns,
                        self_exec_id,
                        main_executable_file: raw.main_executable_file,
                    },
                ),
            })),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }
}

/// One validated canonical event collected from Linux process telemetry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedProcessEvent {
    /// Canonical event safe to pass into portable behavior and detection logic.
    event: Event,
    /// Latest cumulative records rejected by a full kernel ring buffer.
    kernel_dropped_events: u64,
}

impl NormalizedProcessEvent {
    /// Consumes the boundary record and returns its validated event and loss total.
    pub fn into_parts(self) -> (Event, u64) {
        (self.event, self.kernel_dropped_events)
    }
}

/// Cumulative health for the direct credential-transition source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PrivilegeCollectorHealth {
    /// Records rejected because the dedicated kernel ring was full.
    pub events_dropped: u64,
    /// Syscall entry state that could not be retained or matched.
    pub correlation_failures: u64,
    /// Successful transitions that lacked exact fork-time identity.
    pub attribution_losses: u64,
}

/// One canonical privilege event plus cumulative collector health.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedPrivilegeEvent {
    event: Event,
    health: PrivilegeCollectorHealth,
}

impl NormalizedPrivilegeEvent {
    /// Consumes the boundary record and returns its event and health snapshot.
    pub fn into_parts(self) -> (Event, PrivilegeCollectorHealth) {
        (self.event, self.health)
    }
}

/// Linux source for confirmed direct credential transitions.
pub struct LinuxPrivilegeEventSource {
    collector: PrivilegeEventCollector,
    normalizer: LinuxEventNormalizer,
}

impl LinuxPrivilegeEventSource {
    /// Waits for one successful transition and validates its canonical form.
    pub async fn next_event(&mut self) -> Result<NormalizedPrivilegeEvent, String> {
        let collected = self.collector.next_event().await?;
        let event = self
            .normalizer
            .normalize_privilege_change_at(collected.event, current_unix_time_ns()?)?;
        Ok(NormalizedPrivilegeEvent {
            event,
            health: collected.health,
        })
    }

    /// Refreshes loss state independently of event delivery.
    pub fn refresh_health(&mut self) -> Result<PrivilegeCollectorHealth, String> {
        self.collector.refresh_health()
    }
}

/// Linux process source whose public boundary yields only canonical events.
pub struct LinuxProcessEventSource {
    collector: ProcessEventCollector,
    normalizer: LinuxEventNormalizer,
    // Standalone sources own their loaded links. Integrated daemon sources keep
    // the shared owner separately so process and network readers use one set of
    // kernel maps and therefore one exact process-generation identity.
    _links: Option<LinuxTelemetryLinks>,
}

impl LinuxProcessEventSource {
    /// Loads the collector and binds it to the current boot identity.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        let sources = LinuxTelemetrySources::attach(object_path, true, None)?;
        let (links, process, network) = sources.into_parts();
        debug_assert!(network.is_none());
        let mut process = process
            .ok_or_else(|| "integrated loader did not create the process reader".to_owned())?;
        process._links = Some(links);
        Ok(process)
    }

    /// Waits for one record, normalizes it exhaustively, and validates the result.
    pub async fn next_event(&mut self) -> Result<NormalizedProcessEvent, String> {
        let collected = self.collector.next_event().await?;
        Ok(NormalizedProcessEvent {
            event: self.normalizer.normalize_process_event(collected.event)?,
            kernel_dropped_events: collected.kernel_dropped_events,
        })
    }
}

/// One raw process-stream observation for an opt-in pre-exec feasibility source.
/// An attempt is never a successful execution, even when followed by success.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PreExecSourceEvent {
    /// Syscall-entry metadata with exact fork-time identity.
    Attempt(PreExecEventWire),
    /// Independent post-success process execution.
    Success(ExecEventWire),
    /// Final thread-group exit, for retirement of unmatched attempts.
    Exit(ExitEventWire),
}

/// Loss accounting required before any pre-exec attempt can be studied.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreExecSourceHealth {
    /// Process-ring records rejected by kernel pressure.
    pub process_events_dropped: u64,
    /// Pre-exec entries lacking fork-time identity or a task command. This
    /// diagnostic may include unrelated processes already running at attach.
    pub attribution_losses: u64,
}

impl PreExecSourceHealth {
    /// A ring drop invalidates shared ordering. Missing per-process identity
    /// does not invalidate a different, fully observed exact-generation pair.
    pub const fn is_clean(self) -> bool {
        self.process_events_dropped == 0
    }
}

/// Separate, opt-in process source for pre-exec timing research.
///
/// It does not publish canonical events or model inputs. The current daemon
/// does not attach it. A caller must still prove unique attempt-to-success
/// pairing, failed/duplicate handling, and a pre-trigger feature snapshot.
pub struct LinuxPreExecEventSource {
    collector: ProcessEventCollector,
    attribution_losses: PerCpuArray<MapData, u64>,
    _links: LinuxTelemetryLinks,
}

impl LinuxPreExecEventSource {
    /// Attach fork, pre-exec, successful-exec, and exit hooks in one map owner.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        Self::attach_with_entry_source(object_path, false)
    }

    /// Attach the experimental raw `sys_enter` alternative on x86_64 only.
    /// It is source-only and never enabled by the daemon.
    pub fn attach_raw_syscall_entry(object_path: &Path) -> Result<Self, String> {
        Self::attach_with_entry_source(object_path, true)
    }

    fn attach_with_entry_source(
        object_path: &Path,
        raw_syscall_entry: bool,
    ) -> Result<Self, String> {
        let fork_layout = read_fork_tracepoint_layout()?;
        validate_pre_exec_success_tracepoint_layout()?;
        validate_pre_exec_final_exit_tracepoint_layout()?;
        if raw_syscall_entry {
            if std::env::consts::ARCH != "x86_64"
                || libc::SYS_execve != 59
                || libc::SYS_execveat != 322
            {
                return Err("raw pre-exec syscall source is only defined for x86_64".to_owned());
            }
            read_tracepoint_format("raw_syscalls", "sys_enter")?;
        }
        let mut loader = EbpfLoader::new();
        loader.override_global(FORK_LAYOUT_GLOBAL, &fork_layout, true);
        // The raw-entry candidate must prove exact generation without the
        // earlier old-thread recovery fallback. Its exit hook retains the
        // fork map until the thread group's final exit.
        let recovery_enabled = u8::from(!raw_syscall_entry);
        loader.override_global(PRE_EXEC_THREAD_RECOVERY_GLOBAL, &recovery_enabled, true);
        let mut ebpf = loader.load_file(object_path).map_err(|error| {
            describe_error(
                format!("failed to load eBPF object {}", object_path.display()),
                &error,
            )
        })?;
        attach_tracepoint(&mut ebpf, FORK_PROGRAM, "sched", "sched_process_fork")?;
        if raw_syscall_entry {
            attach_raw_tracepoint(&mut ebpf, PRE_EXEC_RAW_SYSCALL_ENTER_PROGRAM, "sys_enter")?;
        } else {
            attach_tracepoint(
                &mut ebpf,
                PRE_EXECVE_PROGRAM,
                "syscalls",
                "sys_enter_execve",
            )?;
            attach_tracepoint(
                &mut ebpf,
                PRE_EXECVEAT_PROGRAM,
                "syscalls",
                "sys_enter_execveat",
            )?;
        }
        attach_tracepoint(
            &mut ebpf,
            PRE_EXECVE_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_execve",
        )?;
        attach_tracepoint(
            &mut ebpf,
            PRE_EXECVEAT_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_execveat",
        )?;
        attach_tracepoint(&mut ebpf, EXEC_PROGRAM, "sched", "sched_process_exec")?;
        attach_tracepoint(
            &mut ebpf,
            PRE_EXEC_GROUP_EXIT_PROGRAM,
            "sched",
            "sched_process_exit",
        )?;
        let collector = ProcessEventCollector::from_loaded_object(&mut ebpf)?;
        let attribution_map = ebpf
            .take_map(PRE_EXEC_ATTRIBUTION_LOSS_MAP)
            .ok_or_else(|| {
                format!("eBPF object does not contain map {PRE_EXEC_ATTRIBUTION_LOSS_MAP}")
            })?;
        let attribution_losses = PerCpuArray::try_from(attribution_map).map_err(|error| {
            describe_error(
                format!("{PRE_EXEC_ATTRIBUTION_LOSS_MAP} has the wrong map type"),
                &error,
            )
        })?;
        Ok(Self {
            collector,
            attribution_losses,
            _links: LinuxTelemetryLinks { _ebpf: ebpf },
        })
    }

    /// Return one raw source record and fresh loss counters without inferring
    /// that an attempted execution succeeded.
    pub async fn next_event(
        &mut self,
    ) -> Result<(PreExecSourceEvent, PreExecSourceHealth), String> {
        loop {
            let collected = self.collector.next_event().await?;
            let event = match collected.wire {
                ProcessEventWire::PreExec(attempt) => PreExecSourceEvent::Attempt(attempt),
                ProcessEventWire::Exec(success) => PreExecSourceEvent::Success(success),
                ProcessEventWire::Exit(exit) => PreExecSourceEvent::Exit(exit),
                ProcessEventWire::Fork(_) => continue,
                ProcessEventWire::BirthExec(_) => {
                    return Err(
                        "exact-birth exec is not supported by the legacy pre-exec experiment"
                            .to_owned(),
                    );
                }
            };
            return Ok((event, self.current_health()?));
        }
    }

    /// Refresh both counters after a finite controlled window, including a
    /// final check when no additional ring record arrives.
    pub fn current_health(&mut self) -> Result<PreExecSourceHealth, String> {
        Ok(PreExecSourceHealth {
            process_events_dropped: self.collector.refresh_kernel_health()?,
            attribution_losses: read_process_event_drops(&self.attribution_losses)?,
        })
    }
}

/// One canonical lifecycle or fault event from the shared process-context source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedContextProcessEvent {
    event: Event,
    health: ProcessFaultCollectorHealth,
}

impl NormalizedContextProcessEvent {
    /// Consumes the boundary record and returns its event and fault-health snapshot.
    pub fn into_parts(self) -> (Event, ProcessFaultCollectorHealth) {
        (self.event, self.health)
    }
}

/// Linux process source that shares one fork-identity map across lifecycle and fault evidence.
///
/// A selected fatal exit yields the canonical fault first and queues its matching
/// lifecycle exit. This lets callers capture graph context before applying the
/// exit without weakening exact-generation matching or loading a second,
/// independently timestamped fork map.
pub struct LinuxContextProcessEventSource {
    collector: ProcessEventCollector,
    normalizer: LinuxEventNormalizer,
    process_faults_enabled: bool,
    health: ProcessFaultCollectorHealth,
    pending_events: VecDeque<Event>,
    _links: Option<LinuxTelemetryLinks>,
}

impl LinuxContextProcessEventSource {
    /// Loads shared exec, fork, signal-delivery, and typed exit collection.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        let sources = LinuxSignalContextSources::attach(object_path, None)?;
        let (links, mut process, network) = sources.into_parts();
        debug_assert!(network.is_none());
        process._links = Some(links);
        Ok(process)
    }

    /// Waits for one canonical lifecycle or selected fault event.
    pub async fn next_event(&mut self) -> Result<NormalizedContextProcessEvent, String> {
        if let Some(event) = self.pending_events.pop_front() {
            return Ok(NormalizedContextProcessEvent {
                event,
                health: self.health,
            });
        }

        let collected = self.collector.next_event().await?;
        self.health.kernel_dropped_events = collected.kernel_dropped_events;
        let observed_unix_ns = current_unix_time_ns()?;
        let event = match collected.event {
            RawProcessEvent::Fork(fork) => self
                .normalizer
                .normalize_process_fork_at(fork, observed_unix_ns)?,
            RawProcessEvent::Exec(exec) => self
                .normalizer
                .normalize_process_exec_at(exec, observed_unix_ns)?,
            RawProcessEvent::Exit(exit) => {
                let lifecycle = self
                    .normalizer
                    .normalize_process_exit_at(exit.clone(), observed_unix_ns)?;
                if !self.process_faults_enabled {
                    return Ok(NormalizedContextProcessEvent {
                        event: lifecycle,
                        health: self.health,
                    });
                }
                let selected = exit
                    .exit_code
                    .and_then(|code| process_fault_kind_from_linux_signal(code & 0x7f))
                    .is_some();
                if !selected {
                    self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                    lifecycle
                } else if exit.start_time_ns.is_none() {
                    self.health.attribution_losses =
                        self.health.attribution_losses.saturating_add(1);
                    lifecycle
                } else {
                    if exit.signal_code.is_none() {
                        self.health.signal_correlation_losses =
                            self.health.signal_correlation_losses.saturating_add(1);
                    }
                    let fault = self
                        .normalizer
                        .normalize_process_fault_at(exit, observed_unix_ns)?
                        .ok_or_else(|| "selected fatal exit did not normalize".to_owned())?;
                    self.pending_events.push_back(lifecycle);
                    fault
                }
            }
            RawProcessEvent::PreExec(_) => {
                return Err("pre-exec attempt reached canonical process reader".to_owned());
            }
        };
        Ok(NormalizedContextProcessEvent {
            event,
            health: self.health,
        })
    }

    /// Refreshes kernel loss state even when no later process event arrives.
    pub fn refresh_health(&mut self) -> Result<ProcessFaultCollectorHealth, String> {
        self.health.kernel_dropped_events = self.collector.refresh_kernel_health()?;
        Ok(self.health)
    }
}

/// Process/fault and optional network, privilege, and memory readers backed by
/// one identity map.
pub struct LinuxSignalContextSources {
    links: LinuxTelemetryLinks,
    process: LinuxContextProcessEventSource,
    network: Option<LinuxNetworkEventSource>,
    privilege: Option<LinuxPrivilegeEventSource>,
    memory: Option<LinuxMemoryEventSource>,
}

impl LinuxSignalContextSources {
    /// Loads the signal-context process source and optional network hooks together.
    pub fn attach(
        object_path: &Path,
        network: Option<LinuxNetworkAttachment<'_>>,
    ) -> Result<Self, String> {
        Self::attach_internal(object_path, network, true, false, false, false, None)
    }

    /// Adds selected successful credential-syscall sources to the shared object.
    pub fn attach_with_privilege(
        object_path: &Path,
        network: Option<LinuxNetworkAttachment<'_>>,
    ) -> Result<Self, String> {
        Self::attach_internal(object_path, network, true, true, false, false, None)
    }

    /// Loads the configured integrated context readers against one process map.
    pub fn attach_configured(
        object_path: &Path,
        network: Option<LinuxNetworkAttachment<'_>>,
        process_faults_enabled: bool,
        privilege_enabled: bool,
        executable_memory_enabled: bool,
        process_access_enabled: bool,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            network,
            process_faults_enabled,
            privilege_enabled,
            executable_memory_enabled,
            process_access_enabled,
            None,
        )
    }

    /// Attach one explicitly selected exact source. The caller selects its live
    /// reader before initializing normalizers and keeps the source alive for
    /// the same lifetime as the returned Rust link owner.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_configured_with_identity(
        object_path: &Path,
        network: Option<LinuxNetworkAttachment<'_>>,
        process_faults_enabled: bool,
        privilege_enabled: bool,
        executable_memory_enabled: bool,
        process_access_enabled: bool,
        identity: Option<(&mut task_birth_source::LinuxTaskBirthSource, &Path)>,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            network,
            process_faults_enabled,
            privilege_enabled,
            executable_memory_enabled,
            process_access_enabled,
            identity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_internal(
        object_path: &Path,
        network: Option<LinuxNetworkAttachment<'_>>,
        process_faults_enabled: bool,
        privilege_enabled: bool,
        executable_memory_enabled: bool,
        process_access_enabled: bool,
        mut identity: Option<(&mut task_birth_source::LinuxTaskBirthSource, &Path)>,
    ) -> Result<Self, String> {
        let exact = identity.is_some();
        if exact != darkaegis_linux_fanotify::exact_process_birth_enabled() {
            return Err("process source and live identity domain selections disagree".to_owned());
        }
        let fork_layout = if exact {
            0
        } else {
            read_fork_tracepoint_layout()?
        };
        let signal_layout = process_faults_enabled
            .then(read_signal_deliver_tracepoint_layout)
            .transpose()?;
        if privilege_enabled {
            validate_privilege_tracepoint_layouts()?;
        }
        if executable_memory_enabled {
            validate_executable_memory_tracepoint_layouts()?;
        }
        if process_access_enabled {
            validate_process_access_tracepoint_layouts()?;
        }
        let normalizer = LinuxEventNormalizer::for_current_host()?;
        let mut loader = EbpfLoader::new();
        let mut identity_pins = identity
            .as_ref()
            .map(|(source, root)| source.pin_maps(root))
            .transpose()?;
        if let Some(pins) = identity_pins.as_ref() {
            pins.configure(&mut loader);
        }
        loader.override_global(FORK_LAYOUT_GLOBAL, &fork_layout, true);
        loader.override_global(FORK_EVENTS_ENABLED_GLOBAL, &1u8, true);
        if let Some(signal_layout) = &signal_layout {
            loader.override_global(SIGNAL_DELIVER_LAYOUT_GLOBAL, signal_layout, true);
        }
        // The lifecycle hook is attached before memory cleanup below. It
        // consumes successful memfd candidates once, enriching that single
        // exec instead of emitting an unsupported duplicate on MEMORY_EVENTS.
        let memfd_process_stream = u8::from(executable_memory_enabled);
        loader.override_global(
            MEMFD_EXECUTION_IN_PROCESS_STREAM_GLOBAL,
            &memfd_process_stream,
            true,
        );
        let network_globals = network_global_overrides(network)?;
        if let Some(globals) = &network_globals {
            loader.override_global(NETWORK_CAPTURE_INBOUND_GLOBAL, &globals.inbound, true);
            loader.override_global(NETWORK_CAPTURE_OUTBOUND_GLOBAL, &globals.outbound, true);
            loader.override_global(NETWORK_CAPTURE_TCP_GLOBAL, &globals.tcp, true);
            loader.override_global(NETWORK_CAPTURE_UDP_GLOBAL, &globals.udp, true);
            loader.override_global(
                NETWORK_CAPTURE_FAILED_ATTEMPTS_GLOBAL,
                &globals.failed_attempts,
                true,
            );
            loader.override_global(
                UDP_SEND_DEDUP_WINDOW_NS_GLOBAL,
                &globals.udp_duplicate_window_ns,
                true,
            );
        }
        let mut ebpf = loader.load_file(object_path).map_err(|error| {
            describe_error(
                format!("failed to load eBPF object {}", object_path.display()),
                &error,
            )
        })?;
        drop(loader);
        if let Some(pins) = identity_pins.as_ref() {
            pins.validate(&ebpf)?;
        }
        if let Some((source, _)) = identity.as_mut() {
            source.attach(&mut ebpf)?;
        } else {
            attach_tracepoint(&mut ebpf, FORK_PROGRAM, "sched", "sched_process_fork")?;
            attach_tracepoint(&mut ebpf, EXEC_PROGRAM, "sched", "sched_process_exec")?;
        }
        if let Some(pins) = identity_pins.as_mut() {
            pins.cleanup()?;
        }
        let kernel_btf = (process_faults_enabled || process_access_enabled)
            .then(|| {
                Btf::from_sys_fs()
                    .map_err(|error| describe_error("failed to read kernel BTF".to_owned(), &error))
            })
            .transpose()?;
        if process_faults_enabled {
            attach_tracepoint(&mut ebpf, FAULT_SIGNAL_PROGRAM, "signal", "signal_deliver")?;
            if !exact {
                attach_fentry(
                    &mut ebpf,
                    FAULT_EXIT_PROGRAM,
                    "do_exit",
                    kernel_btf
                        .as_ref()
                        .ok_or_else(|| "process-fault capture requires kernel BTF".to_owned())?,
                )?;
            }
        } else if !exact {
            attach_tracepoint(&mut ebpf, EXIT_PROGRAM, "sched", "sched_process_exit")?;
        }
        let network = network
            .map(|network| attach_network_source(&mut ebpf, normalizer.clone(), network))
            .transpose()?;
        let privilege = if privilege_enabled {
            attach_tracepoint(
                &mut ebpf,
                PRIVILEGE_SETUID_ENTER_PROGRAM,
                "syscalls",
                "sys_enter_setuid",
            )?;
            attach_tracepoint(
                &mut ebpf,
                PRIVILEGE_SETUID_EXIT_PROGRAM,
                "syscalls",
                "sys_exit_setuid",
            )?;
            attach_tracepoint(
                &mut ebpf,
                PRIVILEGE_SETRESUID_ENTER_PROGRAM,
                "syscalls",
                "sys_enter_setresuid",
            )?;
            attach_tracepoint(
                &mut ebpf,
                PRIVILEGE_SETRESUID_EXIT_PROGRAM,
                "syscalls",
                "sys_exit_setresuid",
            )?;
            Some(LinuxPrivilegeEventSource {
                collector: PrivilegeEventCollector::from_loaded_object(&mut ebpf)?,
                normalizer: normalizer.clone(),
            })
        } else {
            None
        };
        let memory = if executable_memory_enabled || process_access_enabled {
            attach_context_memory_source(
                &mut ebpf,
                normalizer.clone(),
                executable_memory_enabled,
                process_access_enabled,
                kernel_btf.as_ref(),
            )?
        } else {
            None
        };
        let collector = ProcessEventCollector::from_loaded_object(&mut ebpf)?;
        let kernel_dropped_events = collector.cached_dropped_events;
        Ok(Self {
            links: LinuxTelemetryLinks { _ebpf: ebpf },
            process: LinuxContextProcessEventSource {
                collector,
                normalizer,
                process_faults_enabled,
                health: ProcessFaultCollectorHealth {
                    kernel_dropped_events,
                    ..ProcessFaultCollectorHealth::default()
                },
                pending_events: VecDeque::new(),
                _links: None,
            },
            network,
            privilege,
            memory,
        })
    }

    /// Separates the shared link owner from its independently polled readers.
    pub fn into_parts(
        self,
    ) -> (
        LinuxTelemetryLinks,
        LinuxContextProcessEventSource,
        Option<LinuxNetworkEventSource>,
    ) {
        debug_assert!(self.privilege.is_none());
        debug_assert!(self.memory.is_none());
        (self.links, self.process, self.network)
    }

    /// Separates readers when direct privilege collection was requested.
    pub fn into_parts_with_privilege(
        self,
    ) -> Result<
        (
            LinuxTelemetryLinks,
            LinuxContextProcessEventSource,
            Option<LinuxNetworkEventSource>,
            LinuxPrivilegeEventSource,
        ),
        String,
    > {
        let privilege = self.privilege.ok_or_else(|| {
            "signal-context sources were attached without privilege collection".to_owned()
        })?;
        Ok((self.links, self.process, self.network, privilege))
    }

    /// Separates every configured reader from the shared link owner.
    pub fn into_configured_parts(
        self,
    ) -> (
        LinuxTelemetryLinks,
        LinuxContextProcessEventSource,
        Option<LinuxNetworkEventSource>,
        Option<LinuxPrivilegeEventSource>,
        Option<LinuxMemoryEventSource>,
    ) {
        (
            self.links,
            self.process,
            self.network,
            self.privilege,
            self.memory,
        )
    }
}

/// Cumulative health for the standalone fatal-process-signal source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessFaultCollectorHealth {
    /// Process records rejected because the shared kernel ring was full.
    pub kernel_dropped_events: u64,
    /// Selected fatal exits that lacked exact process-generation attribution.
    pub attribution_losses: u64,
    /// Selected fatal exits lacking matching signal-delivery metadata.
    pub signal_correlation_losses: u64,
    /// Ordinary exits or non-selected signals rejected by the narrow policy.
    pub events_filtered: u64,
}

/// One validated fatal-process-signal event plus collector health totals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedProcessFaultEvent {
    event: Event,
    health: ProcessFaultCollectorHealth,
}

impl NormalizedProcessFaultEvent {
    /// Consumes the boundary record and returns its event and health snapshot.
    pub fn into_parts(self) -> (Event, ProcessFaultCollectorHealth) {
        (self.event, self.health)
    }
}

/// Standalone Linux source for selected fatal process termination signals.
///
/// Signal delivery supplies a bounded `siginfo.si_code` candidate while
/// `do_exit` remains the terminal boundary. The kernel record retains a cause
/// only when delivery, exit status, leader identity, and generation agree.
pub struct LinuxProcessFaultEventSource {
    collector: ProcessEventCollector,
    normalizer: LinuxEventNormalizer,
    health: ProcessFaultCollectorHealth,
    _links: LinuxTelemetryLinks,
}

impl LinuxProcessFaultEventSource {
    /// Loads the fork/exit collector after validating both tracepoint layouts.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        let fork_layout = read_fork_tracepoint_layout()?;
        let signal_layout = read_signal_deliver_tracepoint_layout()?;
        let normalizer = LinuxEventNormalizer::for_current_host()?;
        let mut loader = EbpfLoader::new();
        loader.override_global(FORK_LAYOUT_GLOBAL, &fork_layout, true);
        loader.override_global(SIGNAL_DELIVER_LAYOUT_GLOBAL, &signal_layout, true);
        let mut ebpf = loader.load_file(object_path).map_err(|error| {
            describe_error(
                format!("failed to load eBPF object {}", object_path.display()),
                &error,
            )
        })?;
        attach_tracepoint(&mut ebpf, FORK_PROGRAM, "sched", "sched_process_fork")?;
        attach_tracepoint(&mut ebpf, FAULT_SIGNAL_PROGRAM, "signal", "signal_deliver")?;
        let kernel_btf = Btf::from_sys_fs()
            .map_err(|error| describe_error("failed to read kernel BTF".to_owned(), &error))?;
        attach_fentry(&mut ebpf, FAULT_EXIT_PROGRAM, "do_exit", &kernel_btf)?;
        let collector = ProcessEventCollector::from_loaded_object(&mut ebpf)?;
        let kernel_dropped_events = collector.cached_dropped_events;
        Ok(Self {
            collector,
            normalizer,
            health: ProcessFaultCollectorHealth {
                kernel_dropped_events,
                ..ProcessFaultCollectorHealth::default()
            },
            _links: LinuxTelemetryLinks { _ebpf: ebpf },
        })
    }

    /// Waits until one selected, exactly attributed fatal exit is available.
    pub async fn next_event(&mut self) -> Result<NormalizedProcessFaultEvent, String> {
        loop {
            let collected = self.collector.next_event().await?;
            self.health.kernel_dropped_events = collected.kernel_dropped_events;
            let RawProcessEvent::Exit(exit) = collected.event else {
                self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                continue;
            };
            let selected = exit
                .exit_code
                .and_then(|code| process_fault_kind_from_linux_signal(code & 0x7f))
                .is_some();
            if !selected {
                self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                continue;
            }
            if exit.start_time_ns.is_none() {
                self.health.attribution_losses = self.health.attribution_losses.saturating_add(1);
                continue;
            }
            if exit.signal_code.is_none() {
                self.health.signal_correlation_losses =
                    self.health.signal_correlation_losses.saturating_add(1);
            }
            let event = self
                .normalizer
                .normalize_process_fault_at(exit, current_unix_time_ns()?)?
                .ok_or_else(|| "selected fatal exit did not normalize".to_owned())?;
            return Ok(NormalizedProcessFaultEvent {
                event,
                health: self.health,
            });
        }
    }

    /// Refreshes kernel loss state even when no later fault event arrives.
    pub fn refresh_health(&mut self) -> Result<ProcessFaultCollectorHealth, String> {
        self.health.kernel_dropped_events = self.collector.refresh_kernel_health()?;
        Ok(self.health)
    }
}

/// One validated canonical event collected from Linux network telemetry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedNetworkEvent {
    /// Canonical event safe to pass into portable behavior and detection logic.
    event: Event,
    /// Latest cumulative records rejected by the network kernel ring buffer.
    kernel_dropped_events: u64,
    /// Latest cumulative failures to retain kernel TCP correlation state.
    kernel_correlation_failures: u64,
}

impl NormalizedNetworkEvent {
    /// Consumes the boundary record and returns its event plus kernel health.
    pub fn into_parts(self) -> (Event, NetworkKernelHealth) {
        (
            self.event,
            NetworkKernelHealth {
                events_dropped: self.kernel_dropped_events,
                correlation_failures: self.kernel_correlation_failures,
            },
        )
    }
}

/// Cumulative network-collector health read directly from per-CPU kernel maps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetworkKernelHealth {
    /// Records rejected because the dedicated network ring buffer was full.
    pub events_dropped: u64,
    /// Socket observations whose TCP completion context could not be retained.
    pub correlation_failures: u64,
}

/// Linux network source whose public boundary yields only canonical events.
///
/// The source attaches cgroup socket-address and socket-operations programs to
/// the selected cgroup subtree. Outbound TCP attempts are correlated by kernel
/// socket cookie with success or failure callbacks. Successful records include
/// the assigned local endpoint. Connected UDP remains an attempt-only signal
/// with unknown outcome because socket-operations callbacks are TCP-specific.
pub struct LinuxNetworkEventSource {
    collector: NetworkEventCollector,
    normalizer: LinuxEventNormalizer,
    _links: Option<LinuxTelemetryLinks>,
}

impl LinuxNetworkEventSource {
    /// Loads the network collector and attaches it to a cgroup-v2 subtree.
    pub fn attach(object_path: &Path, cgroup_path: &Path) -> Result<Self, String> {
        let network = LinuxNetworkAttachment {
            cgroup_path,
            policy: LinuxNetworkCapturePolicy::all(),
        };
        let sources = LinuxTelemetrySources::attach(object_path, false, Some(network))?;
        let (links, process, network) = sources.into_parts();
        debug_assert!(process.is_none());
        let mut network = network
            .ok_or_else(|| "integrated loader did not create the network reader".to_owned())?;
        network._links = Some(links);
        Ok(network)
    }

    /// Waits for one record, normalizes it exhaustively, and validates the result.
    pub async fn next_event(&mut self) -> Result<NormalizedNetworkEvent, String> {
        let collected = self.collector.next_event().await?;
        Ok(NormalizedNetworkEvent {
            event: self
                .normalizer
                .normalize_network_observation(collected.event)?,
            kernel_dropped_events: collected.kernel_dropped_events,
            kernel_correlation_failures: collected.kernel_correlation_failures,
        })
    }

    /// Refreshes kernel health even when no later event arrives to carry it.
    pub fn refresh_kernel_health(&mut self) -> Result<NetworkKernelHealth, String> {
        self.collector.refresh_kernel_health()
    }
}

/// One validated canonical memory event plus bounded kernel health totals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedMemoryEvent {
    /// Canonical event safe to pass into portable behavior and detection logic.
    event: Event,
    /// Latest cumulative records rejected by the memory kernel ring buffer.
    kernel_dropped_events: u64,
    /// Latest cumulative kernel or bounded user-space correlation failures.
    kernel_correlation_failures: u64,
}

impl NormalizedMemoryEvent {
    /// Consumes the boundary record and returns its event plus kernel health.
    pub fn into_parts(self) -> (Event, MemoryKernelHealth) {
        (
            self.event,
            MemoryKernelHealth {
                events_dropped: self.kernel_dropped_events,
                correlation_failures: self.kernel_correlation_failures,
            },
        )
    }
}

/// Cumulative health from bounded kernel state and local target enrichment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryKernelHealth {
    /// Records rejected because the dedicated memory ring buffer was full.
    pub events_dropped: u64,
    /// Kernel state or local target identity that could not be correlated.
    pub correlation_failures: u64,
}

/// Standalone Linux executable-memory and memfd-execution proof source.
///
/// Only successful `mmap` and `mprotect` operations whose requested final
/// protection includes execute permission cross this boundary. The source
/// reports final protection directly. Previous protection is present only for
/// an exact process-generation, address, and length match against the latest
/// bounded successful range observation. A `memfd` backing is likewise a
/// bounded process-generation and descriptor correlation. Both are labeled as
/// inferences rather than direct backing or VMA observations. A direct-fd
/// `execveat` crosses this boundary only after `sched_process_exec` confirms
/// that the exact same-generation memfd candidate replaced the process image.
/// Path-based `execve` additionally requires a tracked same-generation memfd
/// and a post-success numeric kernel command equal to that descriptor; it does
/// not claim the userspace pathname. Successful cross-process `ptrace` and
/// positive-byte `process_vm_writev` operations require exact known actor and
/// target process generations and retain no target address, register, iovec,
/// pointer, or memory content. Positive-byte `/proc/<pid>/mem` writes also
/// require kernel file-operation confirmation followed by exact-descriptor
/// and stable dual-generation enrichment.
pub struct LinuxMemoryEventSource {
    collector: MemoryEventCollector,
    normalizer: LinuxEventNormalizer,
    _links: Option<LinuxTelemetryLinks>,
}

impl LinuxMemoryEventSource {
    /// Loads and attaches the executable-memory proof-of-concept collector.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        validate_memory_tracepoint_layouts()?;
        let fork_layout = read_fork_tracepoint_layout()?;
        let normalizer = LinuxEventNormalizer::for_current_host()?;
        let mut loader = EbpfLoader::new();
        loader.override_global(FORK_LAYOUT_GLOBAL, &fork_layout, true);
        let mut ebpf = loader.load_file(object_path).map_err(|error| {
            describe_error(
                format!("failed to load eBPF object {}", object_path.display()),
                &error,
            )
        })?;

        // Fork observation gives later memory operations the same bounded
        // process-generation identity used by the other Linux collectors.
        attach_tracepoint(&mut ebpf, FORK_PROGRAM, "sched", "sched_process_fork")?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_EXEC_CLEANUP_PROGRAM,
            "sched",
            "sched_process_exec",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_EXIT_CLEANUP_PROGRAM,
            "sched",
            "sched_process_exit",
        )?;
        attach_executable_memory_tracepoints(true, |program, event| {
            attach_tracepoint(&mut ebpf, program, "syscalls", event)
        })?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PTRACE_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_ptrace",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PTRACE_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_ptrace",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PROCESS_VM_WRITEV_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_process_vm_writev",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PROCESS_VM_WRITEV_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_process_vm_writev",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_WRITE_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_write",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_WRITE_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_write",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PWRITE64_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_pwrite64",
        )?;
        attach_tracepoint(
            &mut ebpf,
            MEMORY_PWRITE64_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_pwrite64",
        )?;
        let kernel_btf = Btf::from_sys_fs()
            .map_err(|error| describe_error("failed to read kernel BTF".to_owned(), &error))?;
        attach_fentry(
            &mut ebpf,
            MEMORY_PROC_MEM_WRITE_PROGRAM,
            "mem_write",
            &kernel_btf,
        )?;
        let collector = MemoryEventCollector::from_loaded_object(&mut ebpf)?;
        Ok(Self {
            collector,
            normalizer,
            _links: Some(LinuxTelemetryLinks { _ebpf: ebpf }),
        })
    }

    /// Waits for one bounded proof record, normalizes it, and validates it.
    pub async fn next_event(&mut self) -> Result<NormalizedMemoryEvent, String> {
        let collected = self.collector.next_event().await?;
        let event = match collected.event {
            RawMemoryProofEvent::Memory(event) => self.normalizer.normalize_memory_event(event)?,
            RawMemoryProofEvent::Exec(event) => self
                .normalizer
                .normalize_process_event(RawProcessEvent::Exec(event))?,
            RawMemoryProofEvent::ProcessAccess(event) => {
                self.normalizer.normalize_process_access_event(event)?
            }
        };
        Ok(NormalizedMemoryEvent {
            event,
            kernel_dropped_events: collected.kernel_dropped_events,
            kernel_correlation_failures: collected.kernel_correlation_failures,
        })
    }

    /// Refreshes kernel health even when no later event arrives to carry it.
    pub fn refresh_kernel_health(&mut self) -> Result<MemoryKernelHealth, String> {
        self.collector.refresh_kernel_health()
    }
}

fn attach_context_memory_source(
    ebpf: &mut Ebpf,
    normalizer: LinuxEventNormalizer,
    executable_memory_enabled: bool,
    process_access_enabled: bool,
    kernel_btf: Option<&Btf>,
) -> Result<Option<LinuxMemoryEventSource>, String> {
    let exact = !normalizer.generation_domain.is_legacy();
    if !exact {
        attach_tracepoint(
            ebpf,
            MEMORY_EXEC_CLEANUP_PROGRAM,
            "sched",
            "sched_process_exec",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_EXIT_CLEANUP_PROGRAM,
            "sched",
            "sched_process_exit",
        )?;
    }
    attach_executable_memory_tracepoints(executable_memory_enabled, |program, event| {
        if exact
            && !matches!(
                event,
                "sys_enter_mmap" | "sys_exit_mmap" | "sys_enter_mprotect" | "sys_exit_mprotect"
            )
        {
            Ok(())
        } else {
            attach_tracepoint(ebpf, program, "syscalls", event)
        }
    })?;
    if process_access_enabled {
        attach_tracepoint(
            ebpf,
            MEMORY_PTRACE_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_ptrace",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_PTRACE_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_ptrace",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_PROCESS_VM_WRITEV_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_process_vm_writev",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_PROCESS_VM_WRITEV_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_process_vm_writev",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_WRITE_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_write",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_WRITE_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_write",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_PWRITE64_ENTER_PROGRAM,
            "syscalls",
            "sys_enter_pwrite64",
        )?;
        attach_tracepoint(
            ebpf,
            MEMORY_PWRITE64_EXIT_PROGRAM,
            "syscalls",
            "sys_exit_pwrite64",
        )?;
        attach_fentry(
            ebpf,
            MEMORY_PROC_MEM_WRITE_PROGRAM,
            "mem_write",
            kernel_btf.ok_or_else(|| "process-access capture requires kernel BTF".to_owned())?,
        )?;
    }
    Ok(Some(LinuxMemoryEventSource {
        collector: MemoryEventCollector::from_loaded_object(ebpf)?,
        normalizer,
        _links: None,
    }))
}

/// Network hook policy applied before the eBPF programs are loaded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxNetworkCapturePolicy {
    /// Observe accepted inbound TCP connections.
    pub inbound: bool,
    /// Observe outbound socket activity.
    pub outbound: bool,
    /// Observe TCP socket activity.
    pub tcp: bool,
    /// Observe connected and explicitly addressed UDP activity.
    pub udp: bool,
    /// Emit failed outbound TCP attempts.
    pub failed_attempts: bool,
    /// Suppress repeated UDP observations for this many seconds.
    pub udp_duplicate_window_seconds: u64,
}

impl LinuxNetworkCapturePolicy {
    /// Complete observation policy used by the standalone validation collector.
    pub const fn all() -> Self {
        Self {
            inbound: true,
            outbound: true,
            tcp: true,
            udp: true,
            failed_attempts: true,
            udp_duplicate_window_seconds: 30,
        }
    }

    fn udp_duplicate_window_ns(self) -> Result<u64, String> {
        self.udp_duplicate_window_seconds
            .checked_mul(1_000_000_000)
            .filter(|window| *window != 0)
            .ok_or_else(|| "UDP duplicate window is outside the kernel range".to_owned())
    }
}

/// Cgroup and effective capture policy for an integrated network source.
#[derive(Clone, Copy, Debug)]
pub struct LinuxNetworkAttachment<'a> {
    /// Cgroup-v2 subtree whose socket operations are observed.
    pub cgroup_path: &'a Path,
    /// Validated directions, protocols, and failed-attempt policy.
    pub policy: LinuxNetworkCapturePolicy,
}

/// Owner of loaded programs and links shared by integrated event readers.
///
/// This value must remain alive until every reader has stopped. Dropping it
/// detaches the eBPF programs from their tracepoints and cgroup hooks.
pub struct LinuxTelemetryLinks {
    _ebpf: Ebpf,
}

/// Short-lived bpffs pin used solely to transfer ownership of the live map FD.
/// Dropping this guard removes the pin, not the map held by the two collectors.
pub struct ProcessGraphPin {
    directory: PathBuf,
    path: PathBuf,
    map_id: u32,
    armed: bool,
}

impl ProcessGraphPin {
    /// Private map pin used by `LinuxGraphExecSource::attach`.
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Kernel ID of the exact main collector map.
    pub fn map_id(&self) -> u32 {
        self.map_id
    }

    /// Remove the short-lived pin and fail startup if cleanup does not finish.
    pub fn cleanup(&mut self) -> Result<(), String> {
        if !self.armed {
            return Ok(());
        }
        match fs::remove_file(&self.path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => {
                return Err(format!(
                    "cannot remove temporary process graph pin: {error}"
                ));
            }
        }
        match fs::remove_dir(&self.directory) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => {
                return Err(format!(
                    "cannot remove temporary graph pin directory: {error}"
                ));
            }
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for ProcessGraphPin {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl LinuxTelemetryLinks {
    /// Pin the exact main fork map only long enough for the GPL bridge to reuse it.
    pub fn pin_process_graph(&self, bpffs_root: &Path) -> Result<ProcessGraphPin, String> {
        let root = fs::canonicalize(bpffs_root)
            .map_err(|error| format!("cannot resolve graph bpffs root: {error}"))?;
        let map = match self._ebpf.map("PROCESS_STATES") {
            Some(Map::LruHashMap(map)) => map,
            _ => return Err("main LRU process graph map is unavailable".to_owned()),
        };
        let info = map
            .info()
            .map_err(|error| format!("cannot inspect main graph map: {error}"))?;
        if info.key_size() != 4 || info.value_size() != 24 || info.max_entries() != 65_536 {
            return Err("main process graph map layout differs from bridge ABI".to_owned());
        }
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("cannot timestamp graph pin: {error}"))?
            .as_nanos();
        let directory = root.join(format!(
            "darkaegis_graph_exec_{}_{}",
            std::process::id(),
            unique
        ));
        fs::create_dir(&directory)
            .map_err(|error| format!("cannot create private graph pin directory: {error}"))?;
        let guard = ProcessGraphPin {
            path: directory.join("PROCESS_STATES"),
            directory,
            map_id: info.id(),
            armed: true,
        };
        map.pin(&guard.path)
            .map_err(|error| format!("cannot pin main process graph: {error}"))?;
        Ok(guard)
    }
}

struct NetworkGlobalOverrides {
    inbound: u8,
    outbound: u8,
    tcp: u8,
    udp: u8,
    failed_attempts: u8,
    udp_duplicate_window_ns: u64,
}

fn network_global_overrides(
    network: Option<LinuxNetworkAttachment<'_>>,
) -> Result<Option<NetworkGlobalOverrides>, String> {
    let Some(network) = network else {
        return Ok(None);
    };
    let policy = network.policy;
    Ok(Some(NetworkGlobalOverrides {
        inbound: u8::from(policy.inbound),
        outbound: u8::from(policy.outbound),
        tcp: u8::from(policy.tcp),
        udp: u8::from(policy.udp),
        failed_attempts: u8::from(policy.failed_attempts),
        udp_duplicate_window_ns: policy.udp_duplicate_window_ns()?,
    }))
}

fn attach_network_source(
    ebpf: &mut Ebpf,
    normalizer: LinuxEventNormalizer,
    network: LinuxNetworkAttachment<'_>,
) -> Result<LinuxNetworkEventSource, String> {
    let policy = network.policy;
    let cgroup = File::open(network.cgroup_path).map_err(|error| {
        format!(
            "failed to open network telemetry cgroup {}: {error}",
            network.cgroup_path.display()
        )
    })?;

    // The accepted-socket fexit program is host-global. Register the same
    // cgroup subtree used by cgroup-scoped hooks before attaching it.
    let cgroup_map = ebpf
        .map_mut(NETWORK_CGROUP_MAP)
        .ok_or_else(|| format!("eBPF object does not contain map {NETWORK_CGROUP_MAP}"))?;
    let mut monitored_cgroups = CgroupArray::try_from(cgroup_map).map_err(|error| {
        describe_error(
            format!("{NETWORK_CGROUP_MAP} has the wrong map type"),
            &error,
        )
    })?;
    monitored_cgroups
        .set(0, cgroup.as_fd(), 0)
        .map_err(|error| {
            describe_error(
                format!(
                    "failed to register network telemetry cgroup {}",
                    network.cgroup_path.display()
                ),
                &error,
            )
        })?;

    if policy.inbound && policy.tcp {
        let kernel_btf = Btf::from_sys_fs().map_err(|error| {
            describe_error(
                "failed to read kernel BTF required for accepted TCP attribution".to_owned(),
                &error,
            )
        })?;
        attach_fexit(ebpf, NETWORK_ACCEPT_PROGRAM, "inet_csk_accept", &kernel_btf)?;
    }
    if policy.tcp && (policy.inbound || policy.outbound) {
        attach_sock_ops(ebpf, NETWORK_TCP_SOCKOPS_PROGRAM, &cgroup)?;
    }
    if policy.outbound {
        attach_cgroup_sock_addr(ebpf, NETWORK_CONNECT_IPV4_PROGRAM, &cgroup)?;
        attach_cgroup_sock_addr(ebpf, NETWORK_CONNECT_IPV6_PROGRAM, &cgroup)?;
        if policy.udp {
            attach_cgroup_sock_addr(ebpf, NETWORK_UDP_SENDMSG_IPV4_PROGRAM, &cgroup)?;
            attach_cgroup_sock_addr(ebpf, NETWORK_UDP_SENDMSG_IPV6_PROGRAM, &cgroup)?;
        }
    }

    Ok(LinuxNetworkEventSource {
        collector: NetworkEventCollector::from_loaded_object(ebpf)?,
        normalizer,
        _links: None,
    })
}

/// Process and network readers loaded from one eBPF object instance.
pub struct LinuxTelemetrySources {
    links: LinuxTelemetryLinks,
    process: Option<LinuxProcessEventSource>,
    network: Option<LinuxNetworkEventSource>,
}

impl LinuxTelemetrySources {
    /// Loads one shared object and attaches only the requested collector hooks.
    pub fn attach(
        object_path: &Path,
        process_enabled: bool,
        network: Option<LinuxNetworkAttachment<'_>>,
    ) -> Result<Self, String> {
        if !process_enabled && network.is_none() {
            return Err("at least one Linux telemetry source must be requested".to_owned());
        }
        let fork_layout = read_fork_tracepoint_layout()?;
        let normalizer = LinuxEventNormalizer::for_current_host()?;
        let mut loader = EbpfLoader::new();
        loader.override_global(FORK_LAYOUT_GLOBAL, &fork_layout, true);
        let fork_events_enabled = u8::from(process_enabled);
        loader.override_global(FORK_EVENTS_ENABLED_GLOBAL, &fork_events_enabled, true);
        let network_globals = network
            .map(|network| {
                let policy = network.policy;
                Ok::<_, String>((
                    u8::from(policy.inbound),
                    u8::from(policy.outbound),
                    u8::from(policy.tcp),
                    u8::from(policy.udp),
                    u8::from(policy.failed_attempts),
                    policy.udp_duplicate_window_ns()?,
                ))
            })
            .transpose()?;
        if let Some((inbound, outbound, tcp, udp, failed_attempts, udp_window_ns)) =
            &network_globals
        {
            loader.override_global(NETWORK_CAPTURE_INBOUND_GLOBAL, inbound, true);
            loader.override_global(NETWORK_CAPTURE_OUTBOUND_GLOBAL, outbound, true);
            loader.override_global(NETWORK_CAPTURE_TCP_GLOBAL, tcp, true);
            loader.override_global(NETWORK_CAPTURE_UDP_GLOBAL, udp, true);
            loader.override_global(
                NETWORK_CAPTURE_FAILED_ATTEMPTS_GLOBAL,
                failed_attempts,
                true,
            );
            loader.override_global(UDP_SEND_DEDUP_WINDOW_NS_GLOBAL, udp_window_ns, true);
        }
        let mut ebpf = loader.load_file(object_path).map_err(|error| {
            describe_error(
                format!("failed to load eBPF object {}", object_path.display()),
                &error,
            )
        })?;

        // Both event families use this one map population, ensuring that an
        // exec and its socket activity carry the exact same fork-time identity.
        attach_tracepoint(&mut ebpf, FORK_PROGRAM, "sched", "sched_process_fork")?;

        let process = if process_enabled {
            attach_tracepoint(&mut ebpf, EXEC_PROGRAM, "sched", "sched_process_exec")?;
            attach_tracepoint(&mut ebpf, EXIT_PROGRAM, "sched", "sched_process_exit")?;
            Some(LinuxProcessEventSource {
                collector: ProcessEventCollector::from_loaded_object(&mut ebpf)?,
                normalizer: normalizer.clone(),
                _links: None,
            })
        } else {
            None
        };

        let network_source = if let Some(network) = network {
            let policy = network.policy;
            let cgroup = File::open(network.cgroup_path).map_err(|error| {
                format!(
                    "failed to open network telemetry cgroup {}: {error}",
                    network.cgroup_path.display()
                )
            })?;

            // The accepted-socket fexit program is host-global. Give it the
            // same cgroup subtree as the cgroup-scoped socket programs so it
            // can distinguish an in-scope missing correlation record from an
            // unrelated accept elsewhere on the host.
            let cgroup_map = ebpf
                .map_mut(NETWORK_CGROUP_MAP)
                .ok_or_else(|| format!("eBPF object does not contain map {NETWORK_CGROUP_MAP}"))?;
            let mut monitored_cgroups = CgroupArray::try_from(cgroup_map).map_err(|error| {
                describe_error(
                    format!("{NETWORK_CGROUP_MAP} has the wrong map type"),
                    &error,
                )
            })?;
            monitored_cgroups
                .set(0, cgroup.as_fd(), 0)
                .map_err(|error| {
                    describe_error(
                        format!(
                            "failed to register network telemetry cgroup {}",
                            network.cgroup_path.display()
                        ),
                        &error,
                    )
                })?;

            if policy.inbound && policy.tcp {
                let kernel_btf = Btf::from_sys_fs().map_err(|error| {
                    describe_error(
                        "failed to read kernel BTF required for accepted TCP attribution"
                            .to_owned(),
                        &error,
                    )
                })?;
                attach_fexit(
                    &mut ebpf,
                    NETWORK_ACCEPT_PROGRAM,
                    "inet_csk_accept",
                    &kernel_btf,
                )?;
            }
            if policy.tcp && (policy.inbound || policy.outbound) {
                attach_sock_ops(&mut ebpf, NETWORK_TCP_SOCKOPS_PROGRAM, &cgroup)?;
            }
            if policy.outbound {
                attach_cgroup_sock_addr(&mut ebpf, NETWORK_CONNECT_IPV4_PROGRAM, &cgroup)?;
                attach_cgroup_sock_addr(&mut ebpf, NETWORK_CONNECT_IPV6_PROGRAM, &cgroup)?;
                if policy.udp {
                    attach_cgroup_sock_addr(&mut ebpf, NETWORK_UDP_SENDMSG_IPV4_PROGRAM, &cgroup)?;
                    attach_cgroup_sock_addr(&mut ebpf, NETWORK_UDP_SENDMSG_IPV6_PROGRAM, &cgroup)?;
                }
            }

            Some(LinuxNetworkEventSource {
                collector: NetworkEventCollector::from_loaded_object(&mut ebpf)?,
                normalizer,
                _links: None,
            })
        } else {
            None
        };

        Ok(Self {
            links: LinuxTelemetryLinks { _ebpf: ebpf },
            process,
            network: network_source,
        })
    }

    /// Separates the link owner from independently polled event readers.
    pub fn into_parts(
        self,
    ) -> (
        LinuxTelemetryLinks,
        Option<LinuxProcessEventSource>,
        Option<LinuxNetworkEventSource>,
    ) {
        (self.links, self.process, self.network)
    }
}

fn current_unix_time_ns() -> Result<u64, String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch".to_owned())?;
    u64::try_from(elapsed.as_nanos())
        .map_err(|_| "system clock exceeds the event timestamp range".to_owned())
}

fn validate_local_identifier(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.len() > 128 {
        return Err(format!("{field} exceeds the size limit"));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(format!("{field} contains unsupported characters"));
    }
    Ok(())
}

/// Loaded process lifecycle tracepoints and their asynchronous event queue.
struct ProcessEventCollector {
    events: AsyncFd<RingBuf<MapData>>,
    drop_counters: PerCpuArray<MapData, u64>,
    cached_dropped_events: u64,
    events_since_drop_refresh: u16,
    last_drop_refresh: Instant,
}

impl ProcessEventCollector {
    /// Takes process maps from an object whose programs are already attached.
    fn from_loaded_object(ebpf: &mut Ebpf) -> Result<Self, String> {
        let map = ebpf
            .take_map(PROCESS_EVENT_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {PROCESS_EVENT_MAP}"))?;
        let ring = RingBuf::try_from(map).map_err(|error| {
            describe_error(
                format!("{PROCESS_EVENT_MAP} has the wrong map type"),
                &error,
            )
        })?;
        let events = AsyncFd::new(ring).map_err(|error| {
            format!("failed to register {PROCESS_EVENT_MAP} for polling: {error}")
        })?;
        let drop_map = ebpf
            .take_map(PROCESS_EVENT_DROP_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {PROCESS_EVENT_DROP_MAP}"))?;
        let drop_counters = PerCpuArray::try_from(drop_map).map_err(|error| {
            describe_error(
                format!("{PROCESS_EVENT_DROP_MAP} has the wrong map type"),
                &error,
            )
        })?;
        let cached_dropped_events = read_process_event_drops(&drop_counters)?;

        Ok(Self {
            events,
            drop_counters,
            cached_dropped_events,
            events_since_drop_refresh: 0,
            last_drop_refresh: Instant::now(),
        })
    }

    /// Waits for and decodes the next process lifecycle event and loss total.
    async fn next_event(&mut self) -> Result<CollectedProcessEvent, String> {
        loop {
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("failed to poll {PROCESS_EVENT_MAP}: {error}"))?;

            if let Some(item) = ready.get_inner_mut().next() {
                let wire = ProcessEventWire::decode(&item)
                    .ok_or_else(|| "received an invalid process lifecycle record".to_owned())?;
                self.events_since_drop_refresh = self.events_since_drop_refresh.saturating_add(1);
                if self.events_since_drop_refresh >= DROP_REFRESH_EVENT_INTERVAL
                    || self.last_drop_refresh.elapsed() >= DROP_REFRESH_TIME_INTERVAL
                {
                    self.cached_dropped_events = read_process_event_drops(&self.drop_counters)?;
                    self.events_since_drop_refresh = 0;
                    self.last_drop_refresh = Instant::now();
                }
                return Ok(CollectedProcessEvent {
                    event: wire.into(),
                    wire,
                    kernel_dropped_events: self.cached_dropped_events,
                });
            }

            // epoll readiness is level-triggered; clear the cached state only
            // after the queue is observed empty so Tokio can wait again.
            ready.clear_ready();
        }
    }

    /// Refreshes the cumulative kernel ring-loss counter immediately.
    fn refresh_kernel_health(&mut self) -> Result<u64, String> {
        self.cached_dropped_events = read_process_event_drops(&self.drop_counters)?;
        self.events_since_drop_refresh = 0;
        self.last_drop_refresh = Instant::now();
        Ok(self.cached_dropped_events)
    }
}

/// Loaded direct-credential tracepoints and their dedicated event queue.
struct PrivilegeEventCollector {
    events: AsyncFd<RingBuf<MapData>>,
    drop_counters: PerCpuArray<MapData, u64>,
    correlation_failure_counters: PerCpuArray<MapData, u64>,
    attribution_loss_counters: PerCpuArray<MapData, u64>,
    cached_health: PrivilegeCollectorHealth,
    events_since_health_refresh: u16,
    last_health_refresh: Instant,
}

impl PrivilegeEventCollector {
    fn from_loaded_object(ebpf: &mut Ebpf) -> Result<Self, String> {
        let map = ebpf
            .take_map(PRIVILEGE_EVENT_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {PRIVILEGE_EVENT_MAP}"))?;
        let ring = RingBuf::try_from(map).map_err(|error| {
            describe_error(
                format!("{PRIVILEGE_EVENT_MAP} has the wrong map type"),
                &error,
            )
        })?;
        let events = AsyncFd::new(ring).map_err(|error| {
            format!("failed to register {PRIVILEGE_EVENT_MAP} for polling: {error}")
        })?;
        let drop_counters = take_per_cpu_counter(ebpf, PRIVILEGE_EVENT_DROP_MAP)?;
        let correlation_failure_counters =
            take_per_cpu_counter(ebpf, PRIVILEGE_CORRELATION_FAILURE_MAP)?;
        let attribution_loss_counters = take_per_cpu_counter(ebpf, PRIVILEGE_ATTRIBUTION_LOSS_MAP)?;
        let cached_health = read_privilege_health(
            &drop_counters,
            &correlation_failure_counters,
            &attribution_loss_counters,
        )?;
        Ok(Self {
            events,
            drop_counters,
            correlation_failure_counters,
            attribution_loss_counters,
            cached_health,
            events_since_health_refresh: 0,
            last_health_refresh: Instant::now(),
        })
    }

    async fn next_event(&mut self) -> Result<CollectedPrivilegeEvent, String> {
        loop {
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("failed to poll {PRIVILEGE_EVENT_MAP}: {error}"))?;
            let Some(item) = ready.get_inner_mut().next() else {
                ready.clear_ready();
                continue;
            };
            let wire = PrivilegeEventWire::decode(&item)
                .ok_or_else(|| "received an invalid privilege record".to_owned())?;
            drop(item);
            drop(ready);
            self.events_since_health_refresh = self.events_since_health_refresh.saturating_add(1);
            if self.events_since_health_refresh >= DROP_REFRESH_EVENT_INTERVAL
                || self.last_health_refresh.elapsed() >= DROP_REFRESH_TIME_INTERVAL
            {
                let _health = self.refresh_health()?;
            }
            return Ok(CollectedPrivilegeEvent {
                event: wire.into(),
                health: self.cached_health,
            });
        }
    }

    fn refresh_health(&mut self) -> Result<PrivilegeCollectorHealth, String> {
        self.cached_health = read_privilege_health(
            &self.drop_counters,
            &self.correlation_failure_counters,
            &self.attribution_loss_counters,
        )?;
        self.events_since_health_refresh = 0;
        self.last_health_refresh = Instant::now();
        Ok(self.cached_health)
    }
}

/// Loaded cgroup hooks and their dedicated asynchronous network-event queue.
struct NetworkEventCollector {
    events: AsyncFd<RingBuf<MapData>>,
    drop_counters: PerCpuArray<MapData, u64>,
    correlation_failure_counters: PerCpuArray<MapData, u64>,
    cached_dropped_events: u64,
    cached_correlation_failures: u64,
    events_since_drop_refresh: u16,
    last_drop_refresh: Instant,
}

impl NetworkEventCollector {
    /// Takes network maps from an object whose selected hooks are attached.
    fn from_loaded_object(ebpf: &mut Ebpf) -> Result<Self, String> {
        let map = ebpf
            .take_map(NETWORK_EVENT_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {NETWORK_EVENT_MAP}"))?;
        let ring = RingBuf::try_from(map).map_err(|error| {
            describe_error(
                format!("{NETWORK_EVENT_MAP} has the wrong map type"),
                &error,
            )
        })?;
        let events = AsyncFd::new(ring).map_err(|error| {
            format!("failed to register {NETWORK_EVENT_MAP} for polling: {error}")
        })?;
        let drop_map = ebpf
            .take_map(NETWORK_EVENT_DROP_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {NETWORK_EVENT_DROP_MAP}"))?;
        let drop_counters = PerCpuArray::try_from(drop_map).map_err(|error| {
            describe_error(
                format!("{NETWORK_EVENT_DROP_MAP} has the wrong map type"),
                &error,
            )
        })?;
        let cached_dropped_events = read_network_event_drops(&drop_counters)?;
        let correlation_failure_map =
            ebpf.take_map(NETWORK_CORRELATION_FAILURE_MAP)
                .ok_or_else(|| {
                    format!("eBPF object does not contain map {NETWORK_CORRELATION_FAILURE_MAP}")
                })?;
        let correlation_failure_counters =
            PerCpuArray::try_from(correlation_failure_map).map_err(|error| {
                describe_error(
                    format!("{NETWORK_CORRELATION_FAILURE_MAP} has the wrong map type"),
                    &error,
                )
            })?;
        let cached_correlation_failures =
            read_network_correlation_failures(&correlation_failure_counters)?;

        Ok(Self {
            events,
            drop_counters,
            correlation_failure_counters,
            cached_dropped_events,
            cached_correlation_failures,
            events_since_drop_refresh: 0,
            last_drop_refresh: Instant::now(),
        })
    }

    /// Waits for and decodes the next network event and loss total.
    async fn next_event(&mut self) -> Result<CollectedNetworkEvent, String> {
        loop {
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("failed to poll {NETWORK_EVENT_MAP}: {error}"))?;

            let Some(item) = ready.get_inner_mut().next() else {
                ready.clear_ready();
                continue;
            };
            let decoded = if let Some(wire) = NetworkEventWire::decode(&item) {
                RawNetworkObservation::Connect(wire.try_into()?)
            } else if let Some(wire) = NetworkFlowWire::decode(&item) {
                RawNetworkObservation::Flow(wire.try_into()?)
            } else {
                return Err("received an invalid network record".to_owned());
            };
            // Release both ring-item and readiness borrows before refreshing
            // sibling maps through a mutable collector method.
            drop(item);
            drop(ready);
            self.events_since_drop_refresh = self.events_since_drop_refresh.saturating_add(1);
            if self.events_since_drop_refresh >= DROP_REFRESH_EVENT_INTERVAL
                || self.last_drop_refresh.elapsed() >= DROP_REFRESH_TIME_INTERVAL
            {
                let _health = self.refresh_kernel_health()?;
            }
            return Ok(CollectedNetworkEvent {
                event: decoded,
                kernel_dropped_events: self.cached_dropped_events,
                kernel_correlation_failures: self.cached_correlation_failures,
            });
        }
    }

    /// Reads health maps independently of event delivery and refreshes caches.
    fn refresh_kernel_health(&mut self) -> Result<NetworkKernelHealth, String> {
        self.cached_dropped_events = read_network_event_drops(&self.drop_counters)?;
        self.cached_correlation_failures =
            read_network_correlation_failures(&self.correlation_failure_counters)?;
        self.events_since_drop_refresh = 0;
        self.last_drop_refresh = Instant::now();
        Ok(NetworkKernelHealth {
            events_dropped: self.cached_dropped_events,
            correlation_failures: self.cached_correlation_failures,
        })
    }
}

/// Loaded tracepoints and their dedicated executable-memory event queue.
struct MemoryEventCollector {
    events: AsyncFd<RingBuf<MapData>>,
    drop_counters: PerCpuArray<MapData, u64>,
    correlation_failure_counters: PerCpuArray<MapData, u64>,
    cached_dropped_events: u64,
    cached_correlation_failures: u64,
    userspace_correlation_failures: u64,
    events_since_drop_refresh: u16,
    last_drop_refresh: Instant,
}

impl MemoryEventCollector {
    /// Takes memory maps from an object whose tracepoints are attached.
    fn from_loaded_object(ebpf: &mut Ebpf) -> Result<Self, String> {
        let map = ebpf
            .take_map(MEMORY_EVENT_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {MEMORY_EVENT_MAP}"))?;
        let ring = RingBuf::try_from(map).map_err(|error| {
            describe_error(format!("{MEMORY_EVENT_MAP} has the wrong map type"), &error)
        })?;
        let events = AsyncFd::new(ring).map_err(|error| {
            format!("failed to register {MEMORY_EVENT_MAP} for polling: {error}")
        })?;

        let drop_map = ebpf
            .take_map(MEMORY_EVENT_DROP_MAP)
            .ok_or_else(|| format!("eBPF object does not contain map {MEMORY_EVENT_DROP_MAP}"))?;
        let drop_counters = PerCpuArray::try_from(drop_map).map_err(|error| {
            describe_error(
                format!("{MEMORY_EVENT_DROP_MAP} has the wrong map type"),
                &error,
            )
        })?;

        let correlation_map = ebpf
            .take_map(MEMORY_CORRELATION_FAILURE_MAP)
            .ok_or_else(|| {
                format!("eBPF object does not contain map {MEMORY_CORRELATION_FAILURE_MAP}")
            })?;
        let correlation_failure_counters =
            PerCpuArray::try_from(correlation_map).map_err(|error| {
                describe_error(
                    format!("{MEMORY_CORRELATION_FAILURE_MAP} has the wrong map type"),
                    &error,
                )
            })?;

        let cached_dropped_events = read_memory_event_drops(&drop_counters)?;
        let cached_correlation_failures =
            read_memory_correlation_failures(&correlation_failure_counters)?;
        Ok(Self {
            events,
            drop_counters,
            correlation_failure_counters,
            cached_dropped_events,
            cached_correlation_failures,
            userspace_correlation_failures: 0,
            events_since_drop_refresh: 0,
            last_drop_refresh: Instant::now(),
        })
    }

    /// Waits for and decodes the next memory or memfd-execution proof.
    async fn next_event(&mut self) -> Result<CollectedMemoryEvent, String> {
        loop {
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("failed to poll {MEMORY_EVENT_MAP}: {error}"))?;
            let Some(item) = ready.get_inner_mut().next() else {
                ready.clear_ready();
                continue;
            };
            let proc_mem_candidate = ProcMemWriteCandidateWire::decode(&item);
            let event = if let Some(wire) = MemoryEventWire::decode(&item) {
                let mut raw = wire.try_into()?;
                enrich_deleted_file_backing(&mut raw);
                enrich_loaded_library(&mut raw);
                Some(RawMemoryProofEvent::Memory(raw))
            } else if let Some(wire) = ProcessAccessEventWire::decode(&item) {
                Some(RawMemoryProofEvent::ProcessAccess(wire.try_into()?))
            } else if proc_mem_candidate.is_some() {
                None
            } else {
                match ProcessEventWire::decode(&item) {
                    Some(ProcessEventWire::Exec(wire)) if wire.is_memfd_backed() => {
                        Some(RawMemoryProofEvent::Exec(wire.into()))
                    }
                    Some(ProcessEventWire::Exec(_))
                    | Some(ProcessEventWire::Fork(_))
                    | Some(ProcessEventWire::BirthExec(_))
                    | Some(ProcessEventWire::Exit(_))
                    | Some(ProcessEventWire::PreExec(_))
                    | None => {
                        return Err("received an invalid executable-memory proof record".to_owned());
                    }
                }
            };
            drop(item);
            drop(ready);

            let event = if let Some(candidate) = proc_mem_candidate {
                match enrich_proc_mem_write(candidate.into()) {
                    ProcMemEnrichment::Event(event) => RawMemoryProofEvent::ProcessAccess(event),
                    ProcMemEnrichment::FilteredSelfAccess => continue,
                    ProcMemEnrichment::CorrelationFailed => {
                        self.userspace_correlation_failures =
                            self.userspace_correlation_failures.saturating_add(1);
                        self.cached_correlation_failures =
                            self.cached_correlation_failures.saturating_add(1);
                        continue;
                    }
                }
            } else {
                let Some(event) = event else {
                    return Err("received an empty executable-memory proof record".to_owned());
                };
                event
            };

            self.events_since_drop_refresh = self.events_since_drop_refresh.saturating_add(1);
            if self.events_since_drop_refresh >= DROP_REFRESH_EVENT_INTERVAL
                || self.last_drop_refresh.elapsed() >= DROP_REFRESH_TIME_INTERVAL
            {
                let _health = self.refresh_kernel_health()?;
            }
            return Ok(CollectedMemoryEvent {
                event,
                kernel_dropped_events: self.cached_dropped_events,
                kernel_correlation_failures: self.cached_correlation_failures,
            });
        }
    }

    /// Reads health maps independently of event delivery and refreshes caches.
    fn refresh_kernel_health(&mut self) -> Result<MemoryKernelHealth, String> {
        self.cached_dropped_events = read_memory_event_drops(&self.drop_counters)?;
        self.cached_correlation_failures =
            read_memory_correlation_failures(&self.correlation_failure_counters)?
                .saturating_add(self.userspace_correlation_failures);
        self.events_since_drop_refresh = 0;
        self.last_drop_refresh = Instant::now();
        Ok(MemoryKernelHealth {
            events_dropped: self.cached_dropped_events,
            correlation_failures: self.cached_correlation_failures,
        })
    }
}

fn take_per_cpu_counter(
    ebpf: &mut Ebpf,
    map_name: &str,
) -> Result<PerCpuArray<MapData, u64>, String> {
    let map = ebpf
        .take_map(map_name)
        .ok_or_else(|| format!("eBPF object does not contain map {map_name}"))?;
    PerCpuArray::try_from(map)
        .map_err(|error| describe_error(format!("{map_name} has the wrong map type"), &error))
}

fn read_per_cpu_total(counters: &PerCpuArray<MapData, u64>, map_name: &str) -> Result<u64, String> {
    let values = counters
        .get(&0, 0)
        .map_err(|error| describe_error(format!("failed to read {map_name}"), &error))?;
    Ok(values
        .iter()
        .fold(0_u64, |total, value| total.saturating_add(*value)))
}

fn read_privilege_health(
    drops: &PerCpuArray<MapData, u64>,
    correlation_failures: &PerCpuArray<MapData, u64>,
    attribution_losses: &PerCpuArray<MapData, u64>,
) -> Result<PrivilegeCollectorHealth, String> {
    Ok(PrivilegeCollectorHealth {
        events_dropped: read_per_cpu_total(drops, PRIVILEGE_EVENT_DROP_MAP)?,
        correlation_failures: read_per_cpu_total(
            correlation_failures,
            PRIVILEGE_CORRELATION_FAILURE_MAP,
        )?,
        attribution_losses: read_per_cpu_total(attribution_losses, PRIVILEGE_ATTRIBUTION_LOSS_MAP)?,
    })
}

fn read_process_event_drops(counters: &PerCpuArray<MapData, u64>) -> Result<u64, String> {
    let values = counters.get(&0, 0).map_err(|error| {
        describe_error(format!("failed to read {PROCESS_EVENT_DROP_MAP}"), &error)
    })?;
    Ok(sum_process_event_drops(&values))
}

fn read_network_event_drops(counters: &PerCpuArray<MapData, u64>) -> Result<u64, String> {
    let values = counters.get(&0, 0).map_err(|error| {
        describe_error(format!("failed to read {NETWORK_EVENT_DROP_MAP}"), &error)
    })?;
    Ok(sum_network_event_drops(&values))
}

fn read_network_correlation_failures(counters: &PerCpuArray<MapData, u64>) -> Result<u64, String> {
    let values = counters.get(&0, 0).map_err(|error| {
        describe_error(
            format!("failed to read {NETWORK_CORRELATION_FAILURE_MAP}"),
            &error,
        )
    })?;
    Ok(sum_network_correlation_failures(&values))
}

fn read_memory_event_drops(counters: &PerCpuArray<MapData, u64>) -> Result<u64, String> {
    let values = counters.get(&0, 0).map_err(|error| {
        describe_error(format!("failed to read {MEMORY_EVENT_DROP_MAP}"), &error)
    })?;
    Ok(sum_memory_event_drops(&values))
}

fn read_memory_correlation_failures(counters: &PerCpuArray<MapData, u64>) -> Result<u64, String> {
    let values = counters.get(&0, 0).map_err(|error| {
        describe_error(
            format!("failed to read {MEMORY_CORRELATION_FAILURE_MAP}"),
            &error,
        )
    })?;
    Ok(sum_memory_correlation_failures(&values))
}

fn sum_process_event_drops(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0, |total, value| total.saturating_add(*value))
}

fn sum_network_event_drops(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0, |total, value| total.saturating_add(*value))
}

fn sum_network_correlation_failures(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0, |total, value| total.saturating_add(*value))
}

fn sum_memory_event_drops(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0, |total, value| total.saturating_add(*value))
}

fn sum_memory_correlation_failures(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0, |total, value| total.saturating_add(*value))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TracepointFieldLayout {
    offset: u32,
    size: u32,
}

fn read_fork_tracepoint_layout() -> Result<u32, String> {
    for path in FORK_TRACEPOINT_FORMAT_PATHS {
        match fs::read_to_string(path) {
            Ok(format) => {
                return parse_fork_tracepoint_layout(&format)
                    .map_err(|error| format!("unsupported {path}: {error}"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("failed to read {path}: {error}")),
        }
    }

    Err("sched_process_fork tracepoint format is unavailable in tracefs".to_owned())
}

fn read_signal_deliver_tracepoint_layout() -> Result<u32, String> {
    let format = read_tracepoint_format("signal", "signal_deliver")?;
    parse_signal_deliver_tracepoint_layout(&format)
        .map_err(|error| format!("unsupported signal_deliver: {error}"))
}

fn validate_pre_exec_success_tracepoint_layout() -> Result<(), String> {
    let format = read_tracepoint_format("sched", "sched_process_exec")?;
    parse_pre_exec_success_tracepoint_layout(&format)
}

fn parse_pre_exec_success_tracepoint_layout(format: &str) -> Result<(), String> {
    validate_tracepoint_fields(
        "sched_process_exec",
        format,
        &[("pid", 12, 4), ("old_pid", 16, 4)],
    )
}

fn validate_pre_exec_final_exit_tracepoint_layout() -> Result<(), String> {
    let format = read_tracepoint_format("sched", "sched_process_exit")?;
    parse_pre_exec_final_exit_tracepoint_layout(&format)
}

fn parse_pre_exec_final_exit_tracepoint_layout(format: &str) -> Result<(), String> {
    validate_tracepoint_fields(
        "sched_process_exit",
        format,
        &[("pid", 24, 4), ("group_dead", 32, 1)],
    )
}

fn parse_signal_deliver_tracepoint_layout(format: &str) -> Result<u32, String> {
    let signal = parse_tracepoint_field(format, "sig")
        .ok_or_else(|| "sig field is missing or malformed".to_owned())?;
    let code = parse_tracepoint_field(format, "code")
        .ok_or_else(|| "code field is missing or malformed".to_owned())?;
    let handler = parse_tracepoint_field(format, "sa_handler")
        .ok_or_else(|| "sa_handler field is missing or malformed".to_owned())?;
    if signal.size != 4 || code.size != 4 || handler.size != 8 {
        return Err(format!(
            "field sizes are sig={}, code={}, sa_handler={}; expected 4, 4, 8",
            signal.size, code.size, handler.size
        ));
    }
    if signal.offset != 8 || code.offset != 16 || handler.offset != 24 {
        return Err(format!(
            "unknown field offsets: sig={}, code={}, sa_handler={}; expected 8, 16, 24",
            signal.offset, code.offset, handler.offset
        ));
    }
    Ok(SIGNAL_DELIVER_TRACEPOINT_LAYOUT_NATIVE64)
}

fn validate_privilege_tracepoint_layouts() -> Result<(), String> {
    let setuid_enter = read_tracepoint_format("syscalls", "sys_enter_setuid")?;
    validate_tracepoint_fields("sys_enter_setuid", &setuid_enter, &[("uid", 16, 8)])?;
    let setuid_exit = read_tracepoint_format("syscalls", "sys_exit_setuid")?;
    validate_tracepoint_fields("sys_exit_setuid", &setuid_exit, &[("ret", 16, 8)])?;
    let setresuid_enter = read_tracepoint_format("syscalls", "sys_enter_setresuid")?;
    validate_tracepoint_fields(
        "sys_enter_setresuid",
        &setresuid_enter,
        &[("ruid", 16, 8), ("euid", 24, 8), ("suid", 32, 8)],
    )?;
    let setresuid_exit = read_tracepoint_format("syscalls", "sys_exit_setresuid")?;
    validate_tracepoint_fields("sys_exit_setresuid", &setresuid_exit, &[("ret", 16, 8)])
}

fn validate_memory_tracepoint_layouts() -> Result<(), String> {
    validate_executable_memory_tracepoint_layouts()?;

    let ptrace_enter = read_tracepoint_format("syscalls", "sys_enter_ptrace")?;
    validate_tracepoint_fields(
        "sys_enter_ptrace",
        &ptrace_enter,
        &[("request", 16, 8), ("pid", 24, 8)],
    )?;
    let ptrace_exit = read_tracepoint_format("syscalls", "sys_exit_ptrace")?;
    validate_tracepoint_fields("sys_exit_ptrace", &ptrace_exit, &[("ret", 16, 8)])?;

    let process_vm_writev_enter =
        read_tracepoint_format("syscalls", "sys_enter_process_vm_writev")?;
    // Deliberately validate and read only the target PID. The iovec pointer,
    // count, and flags fields remain outside the collector boundary.
    validate_tracepoint_fields(
        "sys_enter_process_vm_writev",
        &process_vm_writev_enter,
        &[("pid", 16, 8)],
    )?;
    let process_vm_writev_exit = read_tracepoint_format("syscalls", "sys_exit_process_vm_writev")?;
    validate_tracepoint_fields(
        "sys_exit_process_vm_writev",
        &process_vm_writev_exit,
        &[("ret", 16, 8)],
    )?;

    for syscall in ["write", "pwrite64"] {
        let enter_name = format!("sys_enter_{syscall}");
        let enter = read_tracepoint_format("syscalls", &enter_name)?;
        // Only the descriptor is consumed. User buffer, byte count, and file
        // position stay outside both bounded state and emitted records.
        validate_tracepoint_fields(&enter_name, &enter, &[("fd", 16, 8)])?;
        let exit_name = format!("sys_exit_{syscall}");
        let exit = read_tracepoint_format("syscalls", &exit_name)?;
        validate_tracepoint_fields(&exit_name, &exit, &[("ret", 16, 8)])?;
    }

    let execveat_enter = read_tracepoint_format("syscalls", "sys_enter_execveat")?;
    validate_tracepoint_fields(
        "sys_enter_execveat",
        &execveat_enter,
        &[("fd", 16, 8), ("flags", 48, 8)],
    )?;
    let execveat_exit = read_tracepoint_format("syscalls", "sys_exit_execveat")?;
    validate_tracepoint_fields("sys_exit_execveat", &execveat_exit, &[("ret", 16, 8)])?;

    // The proprietary BPF object does not copy the user pathname. The entry
    // layout is still checked so an unexpected syscall tracepoint ABI fails
    // closed before the candidate-only hook is attached.
    let execve_enter = read_tracepoint_format("syscalls", "sys_enter_execve")?;
    validate_tracepoint_fields("sys_enter_execve", &execve_enter, &[("filename", 16, 8)])?;
    let execve_exit = read_tracepoint_format("syscalls", "sys_exit_execve")?;
    validate_tracepoint_fields("sys_exit_execve", &execve_exit, &[("ret", 16, 8)])
}

fn validate_process_access_tracepoint_layouts() -> Result<(), String> {
    let ptrace_enter = read_tracepoint_format("syscalls", "sys_enter_ptrace")?;
    validate_tracepoint_fields(
        "sys_enter_ptrace",
        &ptrace_enter,
        &[("request", 16, 8), ("pid", 24, 8)],
    )?;
    let ptrace_exit = read_tracepoint_format("syscalls", "sys_exit_ptrace")?;
    validate_tracepoint_fields("sys_exit_ptrace", &ptrace_exit, &[("ret", 16, 8)])?;

    let process_vm_writev_enter =
        read_tracepoint_format("syscalls", "sys_enter_process_vm_writev")?;
    validate_tracepoint_fields(
        "sys_enter_process_vm_writev",
        &process_vm_writev_enter,
        &[("pid", 16, 8)],
    )?;
    let process_vm_writev_exit = read_tracepoint_format("syscalls", "sys_exit_process_vm_writev")?;
    validate_tracepoint_fields(
        "sys_exit_process_vm_writev",
        &process_vm_writev_exit,
        &[("ret", 16, 8)],
    )?;

    for syscall in ["write", "pwrite64"] {
        let enter_name = format!("sys_enter_{syscall}");
        let enter = read_tracepoint_format("syscalls", &enter_name)?;
        validate_tracepoint_fields(&enter_name, &enter, &[("fd", 16, 8)])?;
        let exit_name = format!("sys_exit_{syscall}");
        let exit = read_tracepoint_format("syscalls", &exit_name)?;
        validate_tracepoint_fields(&exit_name, &exit, &[("ret", 16, 8)])?;
    }
    Ok(())
}

fn validate_executable_memory_tracepoint_layouts() -> Result<(), String> {
    validate_executable_memory_tracepoint_layouts_with(|event| {
        read_tracepoint_format("syscalls", event)
    })
}

fn validate_executable_memory_tracepoint_layouts_with(
    mut read_format: impl FnMut(&str) -> Result<String, String>,
) -> Result<(), String> {
    for hook in &EXECUTABLE_MEMORY_TRACEPOINTS {
        let format = read_format(hook.event)?;
        validate_tracepoint_fields(hook.event, &format, hook.fields)?;
    }
    Ok(())
}

fn read_tracepoint_format(category: &str, event: &str) -> Result<String, String> {
    for root in TRACEFS_ROOTS {
        let path = format!("{root}/events/{category}/{event}/format");
        match fs::read_to_string(&path) {
            Ok(format) => return Ok(format),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("failed to read {path}: {error}")),
        }
    }
    Err(format!(
        "{category}/{event} tracepoint format is unavailable in tracefs"
    ))
}

fn validate_tracepoint_fields(
    event: &str,
    format: &str,
    required: &[(&str, u32, u32)],
) -> Result<(), String> {
    for (name, expected_offset, expected_size) in required {
        let actual = parse_tracepoint_field(format, name)
            .ok_or_else(|| format!("unsupported {event}: {name} is missing or malformed"))?;
        if actual.offset != *expected_offset || actual.size != *expected_size {
            return Err(format!(
                "unsupported {event}: {name} offset {} size {}, expected offset {expected_offset} size {expected_size}",
                actual.offset, actual.size
            ));
        }
    }
    Ok(())
}

fn parse_fork_tracepoint_layout(format: &str) -> Result<u32, String> {
    let parent = parse_tracepoint_field(format, "parent_pid")
        .ok_or_else(|| "parent_pid field is missing or malformed".to_owned())?;
    let child = parse_tracepoint_field(format, "child_pid")
        .ok_or_else(|| "child_pid field is missing or malformed".to_owned())?;

    match (parent, child) {
        (
            TracepointFieldLayout {
                offset: 12,
                size: 4,
            },
            TracepointFieldLayout {
                offset: 20,
                size: 4,
            },
        ) => Ok(FORK_TRACEPOINT_LAYOUT_DYNAMIC_COMMANDS),
        (
            TracepointFieldLayout {
                offset: 24,
                size: 4,
            },
            TracepointFieldLayout {
                offset: 44,
                size: 4,
            },
        ) => Ok(FORK_TRACEPOINT_LAYOUT_INLINE_COMMANDS),
        _ => Err(format!(
            "unknown pid field layout: parent offset {} size {}, child offset {} size {}",
            parent.offset, parent.size, child.offset, child.size
        )),
    }
}

fn parse_tracepoint_field(format: &str, field_name: &str) -> Option<TracepointFieldLayout> {
    for line in format.lines() {
        let mut components = line.trim().split(';');
        let Some(declaration) = components
            .next()
            .and_then(|value| value.trim().strip_prefix("field:"))
        else {
            continue;
        };
        if declaration.split_ascii_whitespace().last() != Some(field_name) {
            continue;
        }

        let mut offset = None;
        let mut size = None;
        for component in components {
            let component = component.trim();
            if let Some(value) = component.strip_prefix("offset:") {
                offset = value.trim().parse().ok();
            } else if let Some(value) = component.strip_prefix("size:") {
                size = value.trim().parse().ok();
            }
        }
        return Some(TracepointFieldLayout {
            offset: offset?,
            size: size?,
        });
    }
    None
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    event: &str,
) -> Result<(), String> {
    let program: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load().map_err(|error| {
        describe_error(
            format!("failed to load {program_name} into the kernel"),
            &error,
        )
    })?;
    program
        .attach(category, event)
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn attach_raw_tracepoint(ebpf: &mut Ebpf, program_name: &str, event: &str) -> Result<(), String> {
    let program: &mut RawTracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load().map_err(|error| {
        describe_error(
            format!("failed to load {program_name} into the kernel"),
            &error,
        )
    })?;
    program
        .attach(event)
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn attach_cgroup_sock_addr(
    ebpf: &mut Ebpf,
    program_name: &str,
    cgroup: &File,
) -> Result<(), String> {
    let program: &mut CgroupSockAddr = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load().map_err(|error| {
        describe_error(
            format!("failed to load {program_name} into the kernel"),
            &error,
        )
    })?;
    // Cgroup BPF links are multi-program attachments by kernel definition.
    // Aya's `Single` mode means "pass no legacy attach flags" here; using
    // `AllowMultiple` redundantly supplies BPF_F_ALLOW_MULTI, which kernels
    // predating the cgroup multi-program ordering API reject with EINVAL.
    program
        .attach(cgroup, CgroupAttachMode::Single)
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn attach_sock_ops(ebpf: &mut Ebpf, program_name: &str, cgroup: &File) -> Result<(), String> {
    let program: &mut SockOps = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load().map_err(|error| {
        describe_error(
            format!("failed to load {program_name} into the kernel"),
            &error,
        )
    })?;
    // Like socket-address cgroup programs, sockops links need no legacy
    // BPF_F_ALLOW_MULTI flag on kernels with native multi-program ordering.
    program
        .attach(cgroup, CgroupAttachMode::Single)
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn attach_fexit(
    ebpf: &mut Ebpf,
    program_name: &str,
    function_name: &str,
    kernel_btf: &Btf,
) -> Result<(), String> {
    let program: &mut FExit = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load(function_name, kernel_btf).map_err(|error| {
        describe_error(
            format!("failed to load {program_name} for {function_name}"),
            &error,
        )
    })?;
    program
        .attach()
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn attach_fentry(
    ebpf: &mut Ebpf,
    program_name: &str,
    function_name: &str,
    kernel_btf: &Btf,
) -> Result<(), String> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("eBPF object does not contain program {program_name}"))?
        .try_into()
        .map_err(|error| {
            describe_error(format!("{program_name} has the wrong program type"), &error)
        })?;
    program.load(function_name, kernel_btf).map_err(|error| {
        describe_error(
            format!("failed to load {program_name} for {function_name}"),
            &error,
        )
    })?;
    program
        .attach()
        .map_err(|error| describe_error(format!("failed to attach {program_name}"), &error))?;
    Ok(())
}

fn describe_error(mut context: String, error: &dyn Error) -> String {
    context.push_str(": ");
    context.push_str(&error.to_string());

    // Error implementations should be acyclic, but cap traversal so a broken
    // dependency cannot allocate an unbounded diagnostic.
    let mut source = error.source();
    for _ in 0..8 {
        let Some(current) = source else {
            break;
        };
        context.push_str(": ");
        context.push_str(&current.to_string());
        source = current.source();
    }
    context
}
