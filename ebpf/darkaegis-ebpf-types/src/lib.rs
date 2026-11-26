#![no_std]
//! Stable, allocation-free wire types shared by eBPF and user space.

/// Schema version of [`ExecEventWire`].
///
/// Version 5 reserves optional same-hook kernel task/exec proof.
pub const EXEC_EVENT_SCHEMA_VERSION: u16 = 5;

/// Schema version of [`ExitEventWire`].
///
/// Version 3 adds the optional signal-delivery code used to distinguish
/// architecture-specific fault causes from the terminating signal alone.
pub const EXIT_EVENT_SCHEMA_VERSION: u16 = 3;

/// Schema version of [`NetworkEventWire`].
pub const NETWORK_EVENT_SCHEMA_VERSION: u16 = 1;

/// Schema version of [`NetworkFlowWire`].
pub const NETWORK_FLOW_SCHEMA_VERSION: u16 = 1;

/// Schema version of [`MemoryEventWire`].
pub const MEMORY_EVENT_SCHEMA_VERSION: u16 = 3;

/// Schema version of [`ProcessAccessEventWire`].
pub const PROCESS_ACCESS_EVENT_SCHEMA_VERSION: u16 = 2;

/// Schema version of [`ProcMemWriteCandidateWire`].
pub const PROC_MEM_WRITE_CANDIDATE_SCHEMA_VERSION: u16 = 1;

/// Schema version of [`PrivilegeEventWire`].
///
/// Version 2 adds optional confirmed effective-user identities and distinguishes
/// direct `setuid` from `setresuid` transitions.
pub const PRIVILEGE_EVENT_SCHEMA_VERSION: u16 = 2;

/// Schema version of [`PreExecEventWire`].
pub const PRE_EXEC_EVENT_SCHEMA_VERSION: u16 = 1;

/// Schema version of [`ForkEventWire`].
pub const FORK_EVENT_SCHEMA_VERSION: u16 = 1;

/// Event-kind discriminator for a successful process execution.
pub const EXEC_EVENT_KIND: u16 = 1;

/// Event-kind discriminator for a process exit.
pub const EXIT_EVENT_KIND: u16 = 2;

/// Event-kind discriminator for a network connection observation.
pub const NETWORK_EVENT_KIND: u16 = 3;

/// Event-kind discriminator for a successful memory-management operation.
pub const MEMORY_EVENT_KIND: u16 = 4;

/// Event-kind discriminator for successful cross-process access.
pub const PROCESS_ACCESS_EVENT_KIND: u16 = 5;

/// Internal event-kind discriminator for a confirmed `/proc/<pid>/mem` write.
pub const PROC_MEM_WRITE_CANDIDATE_EVENT_KIND: u16 = 6;

/// Event-kind discriminator for a confirmed credential transition.
pub const PRIVILEGE_EVENT_KIND: u16 = 7;

/// Internal pre-exec syscall-entry observation; not a successful execution.
pub const PRE_EXEC_EVENT_KIND: u16 = 8;

/// Linux task creation observed at sched_process_fork.
pub const FORK_EVENT_KIND: u16 = 9;

/// Event-kind discriminator for an attributed TCP close summary.
pub const NETWORK_FLOW_EVENT_KIND: u16 = 10;

/// Successful exec carrying exact group birth and same-hook main-file proof.
pub const BIRTH_EXEC_EVENT_KIND: u16 = 11;
/// First version of the exact-birth exec record; legacy exec wire is unchanged.
pub const BIRTH_EXEC_EVENT_SCHEMA_VERSION: u16 = 1;
/// Fixed byte length of [`BirthExecEventWire`].
pub const BIRTH_EXEC_EVENT_WIRE_SIZE: usize = 112;

/// Marker identifying exact-birth entries in the shared process-state map.
pub const BIRTH_STATE_MARKER: u32 = 0x42495254;
/// Native x86-64 memfd-create syscall selector, checked against libc by the loader.
pub const BIRTH_X86_64_NR_MEMFD_CREATE: u32 = 319;

/// Scalar-only metadata passed synchronously from the GPL source to Rust.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelLifecycleContext {
    /// Hook observation time, distinct from birth.
    pub timestamp_ns: u64,
    /// Exact group-leader monotonic birth.
    pub start_time_ns: u64,
    /// Actual parent's birth, or creator birth on fork.
    pub parent_start_time_ns: u64,
    /// Successful exec epoch.
    pub self_exec_id: u64,
    /// Main executable inode at successful exec.
    pub inode: u64,
    /// Global thread-group identifier.
    pub pid: u32,
    /// Global task identifier.
    pub tid: u32,
    /// Parent or fork creator thread-group identifier.
    pub parent_pid: u32,
    /// Fork creator task identifier.
    pub parent_tid: u32,
    /// Fork=1, successful exec=2, thread exit=3.
    pub kind: u32,
    /// Exit flag bit zero means the last live thread has exited.
    pub flags: u32,
    /// Linux wait status at exit, including signal group status when present.
    pub exit_code: u32,
    /// Main executable device major.
    pub device_major: u32,
    /// Main executable device minor.
    pub device_minor: u32,
    /// Must be zero.
    pub reserved: u32,
}
const _: [(); 80] = [(); core::mem::size_of::<KernelLifecycleContext>()];

/// Scalar metadata for the explicitly selected x86-64 memfd syscall path.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelBirthSyscallContext {
    /// Kernel current process/task pair, checked again by the Rust target.
    pub pid_tgid: u64,
    /// Descriptor argument for close/execveat; zero for other calls.
    pub arg0: u64,
    /// Execveat flags; zero otherwise.
    pub arg4: u64,
    /// Signed syscall return represented as kernel-native bits.
    pub result: u64,
    /// Native x86-64 syscall number, never a user pointer.
    pub syscall: u32,
    /// Entry=1 or return=2.
    pub kind: u32,
}
const _: [(); 40] = [(); core::mem::size_of::<KernelBirthSyscallContext>()];

/// A successful `setuid` changed the process's real user identity.
pub const PRIVILEGE_MECHANISM_SETUID: u8 = 1;

/// A successful `setresuid` changed a selected real or effective identity.
pub const PRIVILEGE_MECHANISM_SETRESUID: u8 = 2;

/// The requesting effective UID was confirmed from prior successful evidence.
pub const PRIVILEGE_EVENT_FLAG_REQUESTING_EFFECTIVE_UID_VALID: u32 = 1 << 0;

/// The resulting effective UID was confirmed by syscall-success semantics.
pub const PRIVILEGE_EVENT_FLAG_TARGET_EFFECTIVE_UID_VALID: u32 = 1 << 1;

/// A successful Linux `ptrace` request accessed another process.
pub const PROCESS_ACCESS_MECHANISM_PTRACE: u8 = 1;

/// A successful Linux `process_vm_writev` call wrote into another process.
pub const PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV: u8 = 2;

/// Linux task command length, including its terminating null byte.
pub const TASK_COMMAND_LENGTH: usize = 16;

/// Fixed byte length of an encoded [`ExecEventWire`].
pub const EXEC_EVENT_WIRE_SIZE: usize = 96;

/// Fixed byte length of an encoded [`ExitEventWire`].
pub const EXIT_EVENT_WIRE_SIZE: usize = 48;

/// Fixed byte length of an encoded [`NetworkEventWire`].
pub const NETWORK_EVENT_WIRE_SIZE: usize = 88;

/// Fixed byte length of an encoded [`NetworkFlowWire`].
pub const NETWORK_FLOW_WIRE_SIZE: usize = 112;

/// Fixed byte length of an encoded [`MemoryEventWire`].
pub const MEMORY_EVENT_WIRE_SIZE: usize = 80;

/// Fixed byte length of an encoded [`ProcessAccessEventWire`].
pub const PROCESS_ACCESS_EVENT_WIRE_SIZE: usize = 64;

/// Fixed byte length of an encoded [`ProcMemWriteCandidateWire`].
pub const PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE: usize = 40;

/// Fixed byte length of an encoded [`PrivilegeEventWire`].
pub const PRIVILEGE_EVENT_WIRE_SIZE: usize = 80;

/// Fixed byte length of an encoded [`PreExecEventWire`].
pub const PRE_EXEC_EVENT_WIRE_SIZE: usize = 80;

/// Fixed byte length of an encoded [`ForkEventWire`].
pub const FORK_EVENT_WIRE_SIZE: usize = 48;

/// A fork-time parent identity is available on a pre-exec record.
pub const PRE_EXEC_FLAG_PARENT_VALID: u32 = 1 << 0;

/// The parent's fork-time generation is available on a pre-exec record.
pub const PRE_EXEC_FLAG_PARENT_START_VALID: u32 = 1 << 1;

/// This pre-exec attempt used `execveat`, rather than `execve`.
pub const PRE_EXEC_FLAG_EXECVEAT: u32 = 1 << 2;

/// The pre-exec task command was read successfully.
pub const PRE_EXEC_FLAG_COMMAND_VALID: u32 = 1 << 3;

/// The parent PID field contains an observed process identifier.
pub const EXEC_EVENT_FLAG_PARENT_VALID: u32 = 1 << 0;

/// The executing process has a fork-time monotonic identity.
pub const EXEC_EVENT_FLAG_START_TIME_VALID: u32 = 1 << 1;

/// The parent process has a fork-time monotonic identity.
pub const EXEC_EVENT_FLAG_PARENT_START_TIME_VALID: u32 = 1 << 2;

/// The executable was correlated with a successful `memfd_create` descriptor.
pub const EXEC_EVENT_FLAG_MEMFD_BACKED: u32 = 1 << 3;

/// The executable replacement used the `execve` syscall.
pub const EXEC_EVENT_FLAG_EXECVE: u32 = 1 << 4;

/// The executable replacement used the `execveat` syscall.
pub const EXEC_EVENT_FLAG_EXECVEAT: u32 = 1 << 5;

/// Both same-hook kernel task-start and self-exec counter fields are valid.
pub const EXEC_EVENT_FLAG_KERNEL_PROOF_VALID: u32 = 1 << 6;

/// No syscall mechanism was retained for this execution record.
pub const EXECUTION_MECHANISM_UNKNOWN: u8 = 0;

/// The executable replacement used `execve`.
pub const EXECUTION_MECHANISM_EXECVE: u8 = 1;

/// The executable replacement used `execveat`.
pub const EXECUTION_MECHANISM_EXECVEAT: u8 = 2;

/// The exiting process has a fork-time monotonic identity.
pub const EXIT_EVENT_FLAG_START_TIME_VALID: u32 = 1 << 0;

/// The exit record contains the raw Linux process exit status.
pub const EXIT_EVENT_FLAG_EXIT_CODE_VALID: u32 = 1 << 1;

/// The exit record contains a correlated Linux signal-delivery code.
pub const EXIT_EVENT_FLAG_SIGNAL_CODE_VALID: u32 = 1 << 2;

/// The network event contains a complete packet-flow source endpoint.
pub const NETWORK_EVENT_FLAG_SOURCE_VALID: u32 = 1 << 0;

/// The network event contains a fork-time monotonic process identity.
pub const NETWORK_EVENT_FLAG_START_TIME_VALID: u32 = 1 << 1;

/// The memory event contains a fork-time monotonic process identity.
pub const MEMORY_EVENT_FLAG_START_TIME_VALID: u32 = 1 << 0;

/// A bounded exact-range correlation established the previous protection.
pub const MEMORY_EVENT_FLAG_PREVIOUS_PROTECTION_VALID: u32 = 1 << 1;

/// A mapping-created event contains the descriptor supplied to `mmap`.
pub const MEMORY_EVENT_FLAG_MAPPING_FD_VALID: u32 = 1 << 2;

/// A successful executable mapping was created.
pub const MEMORY_OPERATION_MAPPING_CREATED: u8 = 1;

/// Protections on an existing range changed successfully.
pub const MEMORY_OPERATION_PROTECTION_CHANGED: u8 = 2;

/// The new mapping has no file backing object.
pub const MEMORY_BACKING_ANONYMOUS: u8 = 1;

/// The new mapping uses a file descriptor or equivalent backing object.
pub const MEMORY_BACKING_FILE: u8 = 2;

/// The collection point cannot establish the existing range's backing.
pub const MEMORY_BACKING_UNKNOWN: u8 = 3;

/// The mapping descriptor was correlated with a successful `memfd_create`.
pub const MEMORY_BACKING_MEMFD: u8 = 4;

/// Linux executable-page protection bit.
pub const MEMORY_PROTECTION_EXECUTE: u32 = 1 << 2;

/// Linux anonymous-mapping flag used on supported native architectures.
pub const MEMORY_MAPPING_ANONYMOUS: u64 = 0x20;

/// IPv4 address-family discriminator used in network wire records.
pub const NETWORK_ADDRESS_FAMILY_IPV4: u8 = 4;

/// IPv6 address-family discriminator used in network wire records.
pub const NETWORK_ADDRESS_FAMILY_IPV6: u8 = 6;

/// TCP IP-protocol number used in network wire records.
pub const NETWORK_PROTOCOL_TCP: u8 = 6;

/// UDP IP-protocol number used in network wire records.
pub const NETWORK_PROTOCOL_UDP: u8 = 17;

/// Outbound direction discriminator used in network wire records.
pub const NETWORK_DIRECTION_OUTBOUND: u8 = 1;

/// Inbound direction discriminator used in network wire records.
pub const NETWORK_DIRECTION_INBOUND: u8 = 2;

/// The collection source did not observe the connection result.
pub const NETWORK_OUTCOME_UNKNOWN: u8 = 0;

/// The collection source observed a successful connection operation.
pub const NETWORK_OUTCOME_SUCCEEDED: u8 = 1;

/// The collection source observed a failed connection operation.
pub const NETWORK_OUTCOME_FAILED: u8 = 2;

/// Fork tracepoint layout using dynamic command-string locations.
pub const FORK_TRACEPOINT_LAYOUT_DYNAMIC_COMMANDS: u32 = 1;

/// Fork tracepoint layout using inline 16-byte command strings.
pub const FORK_TRACEPOINT_LAYOUT_INLINE_COMMANDS: u32 = 2;

/// Native 64-bit signal-delivery layout with fields at 8, 16, and 24.
pub const SIGNAL_DELIVER_TRACEPOINT_LAYOUT_NATIVE64: u32 = 1;

/// Fixed-layout event emitted after a successful Linux process execution.
///
/// An attempted executable replacement observed at syscall entry.
///
/// This is strictly pre-success metadata. A failed or repeated attempt must
/// not become an execution event or an admitted pre-trigger snapshot without
/// an independently joined successful-exec record and clean source health.
/// Paths, arguments, executable bytes, and memory contents are never copied.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreExecEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp at syscall entry.
    pub timestamp_ns: u64,
    /// Exact monotonic fork time of the process.
    pub start_time_ns: u64,
    /// Exact monotonic fork time of its parent, when known.
    pub parent_start_time_ns: u64,
    /// Current cgroup identifier.
    pub cgroup_id: u64,
    /// Thread-group identifier.
    pub pid: u32,
    /// Calling task identifier; may differ from `pid` before `de_thread`.
    pub tid: u32,
    /// Parent PID when the fork source retained one.
    pub parent_pid: u32,
    /// Real user identity at entry.
    pub uid: u32,
    /// Real group identity at entry.
    pub gid: u32,
    /// Presence and syscall-mechanism flags.
    pub flags: u32,
    /// Pre-exec task command, not the new executable path or arguments.
    pub command: [u8; TASK_COMMAND_LENGTH],
}

impl PreExecEventWire {
    /// Constructs a fully identified pre-exec attempt for kernel emission.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new(
        timestamp_ns: u64,
        start_time_ns: u64,
        parent_start_time_ns: u64,
        cgroup_id: u64,
        pid: u32,
        tid: u32,
        parent_pid: u32,
        uid: u32,
        gid: u32,
        execveat: bool,
        command: Option<[u8; TASK_COMMAND_LENGTH]>,
    ) -> Self {
        let mut flags = if parent_pid != 0 {
            PRE_EXEC_FLAG_PARENT_VALID
        } else {
            0
        };
        if parent_pid != 0 && parent_start_time_ns != 0 {
            flags |= PRE_EXEC_FLAG_PARENT_START_VALID;
        }
        if execveat {
            flags |= PRE_EXEC_FLAG_EXECVEAT;
        }
        let command = match command {
            Some(command) if command[0] != 0 => {
                flags |= PRE_EXEC_FLAG_COMMAND_VALID;
                command
            }
            Some(_) | None => [0; TASK_COMMAND_LENGTH],
        };
        Self {
            schema_version: PRE_EXEC_EVENT_SCHEMA_VERSION,
            event_kind: PRE_EXEC_EVENT_KIND,
            record_size: PRE_EXEC_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            start_time_ns,
            parent_start_time_ns: if parent_pid != 0 {
                parent_start_time_ns
            } else {
                0
            },
            cgroup_id,
            pid,
            tid,
            parent_pid,
            uid,
            gid,
            flags,
            command,
        }
    }

    /// Decodes one native-endian pre-exec record without admitting it as success.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PRE_EXEC_EVENT_WIRE_SIZE {
            return None;
        }
        let mut command = [0; TASK_COMMAND_LENGTH];
        command.copy_from_slice(bytes.get(64..80)?);
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            start_time_ns: read_u64(bytes, 16)?,
            parent_start_time_ns: read_u64(bytes, 24)?,
            cgroup_id: read_u64(bytes, 32)?,
            pid: read_u32(bytes, 40)?,
            tid: read_u32(bytes, 44)?,
            parent_pid: read_u32(bytes, 48)?,
            uid: read_u32(bytes, 52)?,
            gid: read_u32(bytes, 56)?,
            flags: read_u32(bytes, 60)?,
            command,
        };
        if event.schema_version != PRE_EXEC_EVENT_SCHEMA_VERSION
            || event.event_kind != PRE_EXEC_EVENT_KIND
            || event.record_size as usize != PRE_EXEC_EVENT_WIRE_SIZE
            || event.timestamp_ns == 0
            || event.start_time_ns == 0
            || event.pid == 0
            || event.tid == 0
            || event.flags
                & !(PRE_EXEC_FLAG_PARENT_VALID
                    | PRE_EXEC_FLAG_PARENT_START_VALID
                    | PRE_EXEC_FLAG_EXECVEAT
                    | PRE_EXEC_FLAG_COMMAND_VALID)
                != 0
            || (event.flags & PRE_EXEC_FLAG_PARENT_VALID != 0) != (event.parent_pid != 0)
            || (event.flags & PRE_EXEC_FLAG_PARENT_START_VALID != 0)
                != (event.parent_start_time_ns != 0)
            || event.parent_start_time_ns != 0 && event.parent_pid == 0
            || (event.flags & PRE_EXEC_FLAG_COMMAND_VALID == 0
                && event.command != [0; TASK_COMMAND_LENGTH])
            || (event.flags & PRE_EXEC_FLAG_COMMAND_VALID != 0 && event.command[0] == 0)
        {
            return None;
        }
        Some(event)
    }

    /// The observed syscall mechanism, not proof that execution succeeded.
    pub const fn mechanism(&self) -> u8 {
        if self.flags & PRE_EXEC_FLAG_EXECVEAT != 0 {
            EXECUTION_MECHANISM_EXECVEAT
        } else {
            EXECUTION_MECHANISM_EXECVE
        }
    }

    /// A pre-exec label only, never a verified new executable or command line.
    pub fn command_bytes(&self) -> Option<&[u8]> {
        if self.flags & PRE_EXEC_FLAG_COMMAND_VALID == 0 {
            return None;
        }
        let end = self
            .command
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(TASK_COMMAND_LENGTH);
        Some(&self.command[..end])
    }
}

const _: [(); PRE_EXEC_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<PreExecEventWire>()];

/// Integer fields use the native byte order of the compiled eBPF object and
/// consuming process. DarkAegis builds the object for the target host's
/// endianness. Field ordering intentionally leaves no implicit padding.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct ExecEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Userspace process identifier (kernel thread-group identifier).
    pub pid: u32,
    /// Kernel task/thread identifier.
    pub tid: u32,
    /// Parent process identifier when [`EXEC_EVENT_FLAG_PARENT_VALID`] is set.
    pub parent_pid: u32,
    /// Optional-field presence flags.
    pub flags: u32,
    /// Current Linux user identifier reported by the BPF helper.
    pub uid: u32,
    /// Current Linux group identifier reported by the BPF helper.
    pub gid: u32,
    /// Current cgroup identifier reported by the kernel.
    pub cgroup_id: u64,
    /// Monotonic fork time for this process when known.
    pub start_time_ns: u64,
    /// Monotonic fork time for the parent process when known.
    pub parent_start_time_ns: u64,
    /// Null-terminated Linux task command, which may be truncated.
    pub command: [u8; TASK_COMMAND_LENGTH],
    /// Exact kernel task start, only with `KERNEL_PROOF_VALID`.
    pub kernel_task_start_ns: u64,
    /// Kernel counter distinguishing successive execs in one task generation.
    pub self_exec_id: u64,
}

impl ExecEventWire {
    /// Constructs an initialized execution event for kernel emission.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new(
        timestamp_ns: u64,
        pid: u32,
        tid: u32,
        parent_pid: Option<u32>,
        start_time_ns: Option<u64>,
        parent_start_time_ns: Option<u64>,
        uid: u32,
        gid: u32,
        cgroup_id: u64,
        command: [u8; TASK_COMMAND_LENGTH],
    ) -> Self {
        let (parent_pid, mut flags) = match parent_pid {
            Some(parent_pid) if parent_pid != 0 => (parent_pid, EXEC_EVENT_FLAG_PARENT_VALID),
            Some(_) | None => (0, 0),
        };
        let start_time_ns = match start_time_ns {
            Some(value) if value != 0 => {
                flags |= EXEC_EVENT_FLAG_START_TIME_VALID;
                value
            }
            Some(_) | None => 0,
        };
        let parent_start_time_ns = match parent_start_time_ns {
            Some(value) if value != 0 && parent_pid != 0 => {
                flags |= EXEC_EVENT_FLAG_PARENT_START_TIME_VALID;
                value
            }
            Some(_) | None => 0,
        };
        Self {
            schema_version: EXEC_EVENT_SCHEMA_VERSION,
            event_kind: EXEC_EVENT_KIND,
            record_size: EXEC_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            pid,
            tid,
            parent_pid,
            flags,
            uid,
            gid,
            cgroup_id,
            start_time_ns,
            parent_start_time_ns,
            command,
            kernel_task_start_ns: 0,
            self_exec_id: 0,
        }
    }

    /// Adds exact fields read from the task at this successful-exec hook.
    ///
    /// A partial or zero read cannot become a valid proof.
    pub const fn with_kernel_exec_proof(mut self, task_start_ns: u64, self_exec_id: u64) -> Self {
        if task_start_ns != 0 && self_exec_id != 0 {
            self.kernel_task_start_ns = task_start_ns;
            self.self_exec_id = self_exec_id;
            self.flags |= EXEC_EVENT_FLAG_KERNEL_PROOF_VALID;
        }
        self
    }

    /// Marks this post-success record as a correlated memfd-backed `execveat`.
    pub const fn with_memfd_execveat(mut self) -> Self {
        self.flags |= EXEC_EVENT_FLAG_MEMFD_BACKED | EXEC_EVENT_FLAG_EXECVEAT;
        self
    }

    /// Marks this post-success record as a correlated memfd-backed `execve`.
    pub const fn with_memfd_execve(mut self) -> Self {
        self.flags |= EXEC_EVENT_FLAG_MEMFD_BACKED | EXEC_EVENT_FLAG_EXECVE;
        self
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != EXEC_EVENT_WIRE_SIZE {
            return None;
        }

        let schema_version = read_u16(bytes, 0)?;
        let event_kind = read_u16(bytes, 2)?;
        let record_size = read_u32(bytes, 4)?;
        if schema_version != EXEC_EVENT_SCHEMA_VERSION
            || event_kind != EXEC_EVENT_KIND
            || record_size as usize != EXEC_EVENT_WIRE_SIZE
        {
            return None;
        }

        let parent_pid = read_u32(bytes, 24)?;
        let flags = read_u32(bytes, 28)?;
        if flags
            & !(EXEC_EVENT_FLAG_PARENT_VALID
                | EXEC_EVENT_FLAG_START_TIME_VALID
                | EXEC_EVENT_FLAG_PARENT_START_TIME_VALID
                | EXEC_EVENT_FLAG_MEMFD_BACKED
                | EXEC_EVENT_FLAG_EXECVE
                | EXEC_EVENT_FLAG_EXECVEAT
                | EXEC_EVENT_FLAG_KERNEL_PROOF_VALID)
            != 0
            || (flags & EXEC_EVENT_FLAG_PARENT_VALID != 0) != (parent_pid != 0)
            || (flags & EXEC_EVENT_FLAG_START_TIME_VALID != 0) != (read_u64(bytes, 48)? != 0)
            || (flags & EXEC_EVENT_FLAG_PARENT_START_TIME_VALID != 0) != (read_u64(bytes, 56)? != 0)
            || flags & EXEC_EVENT_FLAG_PARENT_START_TIME_VALID != 0
                && flags & EXEC_EVENT_FLAG_PARENT_VALID == 0
            || (flags & EXEC_EVENT_FLAG_MEMFD_BACKED != 0)
                != ((flags & EXEC_EVENT_FLAG_EXECVE != 0)
                    || (flags & EXEC_EVENT_FLAG_EXECVEAT != 0))
            || flags & EXEC_EVENT_FLAG_EXECVE != 0 && flags & EXEC_EVENT_FLAG_EXECVEAT != 0
            || (flags & EXEC_EVENT_FLAG_KERNEL_PROOF_VALID != 0)
                != (read_u64(bytes, 80)? != 0 && read_u64(bytes, 88)? != 0)
        {
            return None;
        }

        let mut command = [0; TASK_COMMAND_LENGTH];
        command.copy_from_slice(bytes.get(64..80)?);

        Some(Self {
            schema_version,
            event_kind,
            record_size,
            timestamp_ns: read_u64(bytes, 8)?,
            pid: read_u32(bytes, 16)?,
            tid: read_u32(bytes, 20)?,
            parent_pid,
            flags,
            uid: read_u32(bytes, 32)?,
            gid: read_u32(bytes, 36)?,
            cgroup_id: read_u64(bytes, 40)?,
            start_time_ns: read_u64(bytes, 48)?,
            parent_start_time_ns: read_u64(bytes, 56)?,
            command,
            kernel_task_start_ns: read_u64(bytes, 80)?,
            self_exec_id: read_u64(bytes, 88)?,
        })
    }

    /// Returns the observed parent PID when the producer marked it valid.
    pub const fn parent_pid(&self) -> Option<u32> {
        if self.flags & EXEC_EVENT_FLAG_PARENT_VALID != 0 && self.parent_pid != 0 {
            Some(self.parent_pid)
        } else {
            None
        }
    }

    /// Returns the process's monotonic fork time when observed.
    pub const fn start_time_ns(&self) -> Option<u64> {
        if self.flags & EXEC_EVENT_FLAG_START_TIME_VALID != 0 && self.start_time_ns != 0 {
            Some(self.start_time_ns)
        } else {
            None
        }
    }

    /// Returns the parent's monotonic fork time when observed.
    pub const fn parent_start_time_ns(&self) -> Option<u64> {
        if self.flags & EXEC_EVENT_FLAG_PARENT_START_TIME_VALID != 0
            && self.parent_start_time_ns != 0
        {
            Some(self.parent_start_time_ns)
        } else {
            None
        }
    }

    /// Returns whether bounded syscall state identified a memfd backing.
    pub const fn is_memfd_backed(&self) -> bool {
        self.flags & EXEC_EVENT_FLAG_MEMFD_BACKED != 0
    }

    /// Returns the retained syscall mechanism when one was correlated.
    pub const fn execution_mechanism(&self) -> u8 {
        if self.flags & EXEC_EVENT_FLAG_EXECVE != 0 {
            EXECUTION_MECHANISM_EXECVE
        } else if self.flags & EXEC_EVENT_FLAG_EXECVEAT != 0 {
            EXECUTION_MECHANISM_EXECVEAT
        } else {
            EXECUTION_MECHANISM_UNKNOWN
        }
    }

    /// Same-hook kernel proof, or `None` when the opt-in read was unavailable.
    pub const fn kernel_exec_proof(&self) -> Option<(u64, u64)> {
        if self.flags & EXEC_EVENT_FLAG_KERNEL_PROOF_VALID != 0
            && self.kernel_task_start_ns != 0
            && self.self_exec_id != 0
        {
            Some((self.kernel_task_start_ns, self.self_exec_id))
        } else {
            None
        }
    }

    /// Returns the task command without its first null byte and trailing data.
    pub fn command_bytes(&self) -> &[u8] {
        let length = self
            .command
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(TASK_COMMAND_LENGTH);
        &self.command[..length]
    }
}

const _: [(); EXEC_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<ExecEventWire>()];

/// Exact-birth exec variant. The distinct discriminator prevents a legacy
/// reader from assigning fork-marker semantics to this source's generations.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct BirthExecEventWire {
    /// Common exec fields; header identifies the enclosing variant.
    pub exec: ExecEventWire,
    /// Inode of the main executable read at this successful-exec hook.
    pub inode: u64,
    /// Device major of that inode.
    pub device_major: u32,
    /// Device minor of that inode.
    pub device_minor: u32,
}
impl BirthExecEventWire {
    /// Completes the scalar metadata boundary without altering legacy ABI.
    pub const fn new(
        mut exec: ExecEventWire,
        inode: u64,
        device_major: u32,
        device_minor: u32,
    ) -> Self {
        exec.schema_version = BIRTH_EXEC_EVENT_SCHEMA_VERSION;
        exec.event_kind = BIRTH_EXEC_EVENT_KIND;
        exec.record_size = BIRTH_EXEC_EVENT_WIRE_SIZE as u32;
        Self {
            exec,
            inode,
            device_major,
            device_minor,
        }
    }
    /// Decodes with the common strict validator and exact-source requirements.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BIRTH_EXEC_EVENT_WIRE_SIZE
            || read_u16(bytes, 0)? != BIRTH_EXEC_EVENT_SCHEMA_VERSION
            || read_u16(bytes, 2)? != BIRTH_EXEC_EVENT_KIND
            || read_u32(bytes, 4)? as usize != BIRTH_EXEC_EVENT_WIRE_SIZE
        {
            return None;
        }
        let mut base = [0u8; EXEC_EVENT_WIRE_SIZE];
        base.copy_from_slice(&bytes[..EXEC_EVENT_WIRE_SIZE]);
        base[0..2].copy_from_slice(&EXEC_EVENT_SCHEMA_VERSION.to_ne_bytes());
        base[2..4].copy_from_slice(&EXEC_EVENT_KIND.to_ne_bytes());
        base[4..8].copy_from_slice(&(EXEC_EVENT_WIRE_SIZE as u32).to_ne_bytes());
        let exec = ExecEventWire::decode(&base)?;
        let (birth, epoch) = exec.kernel_exec_proof()?;
        let inode = read_u64(bytes, 96)?;
        if exec.pid == 0
            || exec.tid != exec.pid
            || exec.start_time_ns() != Some(birth)
            || birth > exec.timestamp_ns
            || epoch == 0
            || inode == 0
        {
            return None;
        }
        Some(Self::new(
            exec,
            inode,
            read_u32(bytes, 104)?,
            read_u32(bytes, 108)?,
        ))
    }
}
const _: [(); BIRTH_EXEC_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<BirthExecEventWire>()];

/// Fixed-layout event emitted as a Linux process exits.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct ExitEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Userspace process identifier.
    pub pid: u32,
    /// Kernel task/thread identifier.
    pub tid: u32,
    /// Monotonic fork time for this process when known.
    pub start_time_ns: u64,
    /// Optional-field presence flags.
    pub flags: u32,
    /// Raw Linux exit status when [`EXIT_EVENT_FLAG_EXIT_CODE_VALID`] is set.
    pub exit_code: u32,
    /// Linux `siginfo.si_code` when [`EXIT_EVENT_FLAG_SIGNAL_CODE_VALID`] is set.
    pub signal_code: i32,
    /// Explicit padding reserved for a later wire-schema version.
    pub reserved: u32,
}

impl ExitEventWire {
    /// Constructs an initialized process-exit event for kernel emission.
    pub const fn new(timestamp_ns: u64, pid: u32, tid: u32, start_time_ns: Option<u64>) -> Self {
        let (start_time_ns, flags) = match start_time_ns {
            Some(value) if value != 0 => (value, EXIT_EVENT_FLAG_START_TIME_VALID),
            Some(_) | None => (0, 0),
        };
        Self {
            schema_version: EXIT_EVENT_SCHEMA_VERSION,
            event_kind: EXIT_EVENT_KIND,
            record_size: EXIT_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            pid,
            tid,
            start_time_ns,
            flags,
            exit_code: 0,
            signal_code: 0,
            reserved: 0,
        }
    }

    /// Adds the tracepoint's raw Linux exit status to the record.
    pub const fn with_exit_code(mut self, exit_code: u32) -> Self {
        self.flags |= EXIT_EVENT_FLAG_EXIT_CODE_VALID;
        self.exit_code = exit_code;
        self
    }

    /// Adds a signal-delivery code correlated with the terminating status.
    pub const fn with_signal_code(mut self, signal_code: i32) -> Self {
        self.flags |= EXIT_EVENT_FLAG_SIGNAL_CODE_VALID;
        self.signal_code = signal_code;
        self
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != EXIT_EVENT_WIRE_SIZE {
            return None;
        }
        let schema_version = read_u16(bytes, 0)?;
        let event_kind = read_u16(bytes, 2)?;
        let record_size = read_u32(bytes, 4)?;
        let start_time_ns = read_u64(bytes, 24)?;
        let flags = read_u32(bytes, 32)?;
        let exit_code = read_u32(bytes, 36)?;
        let signal_code = read_i32(bytes, 40)?;
        let reserved = read_u32(bytes, 44)?;
        if schema_version != EXIT_EVENT_SCHEMA_VERSION
            || event_kind != EXIT_EVENT_KIND
            || record_size as usize != EXIT_EVENT_WIRE_SIZE
            || flags
                & !(EXIT_EVENT_FLAG_START_TIME_VALID
                    | EXIT_EVENT_FLAG_EXIT_CODE_VALID
                    | EXIT_EVENT_FLAG_SIGNAL_CODE_VALID)
                != 0
            || (flags & EXIT_EVENT_FLAG_START_TIME_VALID != 0) != (start_time_ns != 0)
            || (flags & EXIT_EVENT_FLAG_EXIT_CODE_VALID == 0 && exit_code != 0)
            || (flags & EXIT_EVENT_FLAG_SIGNAL_CODE_VALID == 0 && signal_code != 0)
            || (flags & EXIT_EVENT_FLAG_SIGNAL_CODE_VALID != 0
                && flags & EXIT_EVENT_FLAG_EXIT_CODE_VALID == 0)
            || reserved != 0
        {
            return None;
        }
        Some(Self {
            schema_version,
            event_kind,
            record_size,
            timestamp_ns: read_u64(bytes, 8)?,
            pid: read_u32(bytes, 16)?,
            tid: read_u32(bytes, 20)?,
            start_time_ns,
            flags,
            exit_code,
            signal_code,
            reserved,
        })
    }

    /// Returns the process's monotonic fork time when observed.
    pub const fn start_time_ns(&self) -> Option<u64> {
        if self.flags & EXIT_EVENT_FLAG_START_TIME_VALID != 0 && self.start_time_ns != 0 {
            Some(self.start_time_ns)
        } else {
            None
        }
    }

    /// Returns the raw Linux exit status when captured from the tracepoint.
    pub const fn exit_code(&self) -> Option<u32> {
        if self.flags & EXIT_EVENT_FLAG_EXIT_CODE_VALID != 0 {
            Some(self.exit_code)
        } else {
            None
        }
    }

    /// Returns the correlated Linux signal-delivery code when available.
    pub const fn signal_code(&self) -> Option<i32> {
        if self.flags & EXIT_EVENT_FLAG_SIGNAL_CODE_VALID != 0 {
            Some(self.signal_code)
        } else {
            None
        }
    }
}

const _: [(); EXIT_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<ExitEventWire>()];

/// One fixed-layout numeric endpoint embedded in a network wire record.
///
/// IPv4 addresses occupy the first four bytes and require the remaining bytes
/// and scope identifier to be zero. IPv6 addresses use all sixteen bytes. The
/// reserved field makes padding explicit and must remain zero.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct NetworkEndpointWire {
    /// Address bytes in network order.
    pub address: [u8; 16],
    /// IPv6 interface scope, or zero when absent or when using IPv4.
    pub scope_id: u32,
    /// Transport port in host byte order.
    pub port: u16,
    /// Reserved for a future fixed-layout field and required to be zero.
    pub reserved: u16,
}

impl NetworkEndpointWire {
    /// Constructs an IPv4 endpoint in canonical wire representation.
    pub const fn ipv4(address: [u8; 4], port: u16) -> Self {
        Self {
            address: [
                address[0], address[1], address[2], address[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            scope_id: 0,
            port,
            reserved: 0,
        }
    }

    /// Constructs an IPv6 endpoint in canonical wire representation.
    pub const fn ipv6(address: [u8; 16], port: u16, scope_id: u32) -> Self {
        Self {
            address,
            scope_id,
            port,
            reserved: 0,
        }
    }

    /// Returns the all-zero representation required for an absent source.
    pub const fn absent() -> Self {
        Self {
            address: [0; 16],
            scope_id: 0,
            port: 0,
            reserved: 0,
        }
    }

    const fn is_absent(&self) -> bool {
        self.address[0] == 0
            && self.address[1] == 0
            && self.address[2] == 0
            && self.address[3] == 0
            && self.address[4] == 0
            && self.address[5] == 0
            && self.address[6] == 0
            && self.address[7] == 0
            && self.address[8] == 0
            && self.address[9] == 0
            && self.address[10] == 0
            && self.address[11] == 0
            && self.address[12] == 0
            && self.address[13] == 0
            && self.address[14] == 0
            && self.address[15] == 0
            && self.scope_id == 0
            && self.port == 0
            && self.reserved == 0
    }

    const fn is_valid_for_family(&self, address_family: u8) -> bool {
        if self.reserved != 0 {
            return false;
        }
        match address_family {
            NETWORK_ADDRESS_FAMILY_IPV4 => {
                self.scope_id == 0
                    && self.address[4] == 0
                    && self.address[5] == 0
                    && self.address[6] == 0
                    && self.address[7] == 0
                    && self.address[8] == 0
                    && self.address[9] == 0
                    && self.address[10] == 0
                    && self.address[11] == 0
                    && self.address[12] == 0
                    && self.address[13] == 0
                    && self.address[14] == 0
                    && self.address[15] == 0
            }
            NETWORK_ADDRESS_FAMILY_IPV6 => true,
            _ => false,
        }
    }
}

const _: [(); 24] = [(); core::mem::size_of::<NetworkEndpointWire>()];

/// Fixed-layout process-associated network observation.
///
/// Integer fields use the target's native byte order, while address bytes are
/// always in network order. Source and destination use packet-flow semantics.
/// The source may be absent only when the hook cannot observe it; consumers
/// must not infer an unspecified address or port.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct NetworkEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Monotonic fork time for the associated process when known.
    pub process_start_time_ns: u64,
    /// Userspace process identifier.
    pub pid: u32,
    /// Kernel task/thread identifier.
    pub tid: u32,
    /// Optional-field presence flags.
    pub flags: u32,
    /// IP protocol number: TCP or UDP.
    pub protocol: u8,
    /// Address-family discriminator shared by both endpoints.
    pub address_family: u8,
    /// Direction relative to the monitored host.
    pub direction: u8,
    /// Result known to the collection source.
    pub outcome: u8,
    /// Packet-flow source, or the all-zero representation when absent.
    pub source: NetworkEndpointWire,
    /// Packet-flow destination.
    pub destination: NetworkEndpointWire,
}

impl NetworkEventWire {
    /// Constructs a fully initialized network record for kernel emission.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new(
        timestamp_ns: u64,
        pid: u32,
        tid: u32,
        process_start_time_ns: Option<u64>,
        protocol: u8,
        address_family: u8,
        direction: u8,
        outcome: u8,
        source: Option<NetworkEndpointWire>,
        destination: NetworkEndpointWire,
    ) -> Self {
        let (process_start_time_ns, mut flags) = match process_start_time_ns {
            Some(value) if value != 0 => (value, NETWORK_EVENT_FLAG_START_TIME_VALID),
            Some(_) | None => (0, 0),
        };
        let source = match source {
            Some(value) => {
                flags |= NETWORK_EVENT_FLAG_SOURCE_VALID;
                value
            }
            None => NetworkEndpointWire::absent(),
        };
        Self {
            schema_version: NETWORK_EVENT_SCHEMA_VERSION,
            event_kind: NETWORK_EVENT_KIND,
            record_size: NETWORK_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            process_start_time_ns,
            pid,
            tid,
            flags,
            protocol,
            address_family,
            direction,
            outcome,
            source,
            destination,
        }
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != NETWORK_EVENT_WIRE_SIZE {
            return None;
        }

        let source = read_network_endpoint(bytes, 40)?;
        let destination = read_network_endpoint(bytes, 64)?;
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            process_start_time_ns: read_u64(bytes, 16)?,
            pid: read_u32(bytes, 24)?,
            tid: read_u32(bytes, 28)?,
            flags: read_u32(bytes, 32)?,
            protocol: *bytes.get(36)?,
            address_family: *bytes.get(37)?,
            direction: *bytes.get(38)?,
            outcome: *bytes.get(39)?,
            source,
            destination,
        };
        event.is_valid().then_some(event)
    }

    /// Returns the packet-flow source when the producer marked it valid.
    pub const fn source(&self) -> Option<NetworkEndpointWire> {
        if self.flags & NETWORK_EVENT_FLAG_SOURCE_VALID != 0 {
            Some(self.source)
        } else {
            None
        }
    }

    /// Returns the process's monotonic fork time when observed.
    pub const fn process_start_time_ns(&self) -> Option<u64> {
        if self.flags & NETWORK_EVENT_FLAG_START_TIME_VALID != 0 && self.process_start_time_ns != 0
        {
            Some(self.process_start_time_ns)
        } else {
            None
        }
    }

    fn is_valid(&self) -> bool {
        let source_valid = self.flags & NETWORK_EVENT_FLAG_SOURCE_VALID != 0;
        self.schema_version == NETWORK_EVENT_SCHEMA_VERSION
            && self.event_kind == NETWORK_EVENT_KIND
            && self.record_size as usize == NETWORK_EVENT_WIRE_SIZE
            && self.timestamp_ns != 0
            && self.pid != 0
            && self.tid != 0
            && self.flags & !(NETWORK_EVENT_FLAG_SOURCE_VALID | NETWORK_EVENT_FLAG_START_TIME_VALID)
                == 0
            && (self.flags & NETWORK_EVENT_FLAG_START_TIME_VALID != 0)
                == (self.process_start_time_ns != 0)
            && matches!(self.protocol, NETWORK_PROTOCOL_TCP | NETWORK_PROTOCOL_UDP)
            && matches!(
                self.address_family,
                NETWORK_ADDRESS_FAMILY_IPV4 | NETWORK_ADDRESS_FAMILY_IPV6
            )
            && matches!(
                self.direction,
                NETWORK_DIRECTION_OUTBOUND | NETWORK_DIRECTION_INBOUND
            )
            && matches!(
                self.outcome,
                NETWORK_OUTCOME_UNKNOWN | NETWORK_OUTCOME_SUCCEEDED | NETWORK_OUTCOME_FAILED
            )
            && self.destination.is_valid_for_family(self.address_family)
            && if source_valid {
                self.source.is_valid_for_family(self.address_family)
            } else {
                self.source.is_absent()
            }
            && (self.outcome != NETWORK_OUTCOME_SUCCEEDED || source_valid)
    }
}

const _: [(); NETWORK_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<NetworkEventWire>()];

/// Fixed-layout TCP close summary. Counters are kernel TCP counters for the
/// local socket, not application payload length or packet capture.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct NetworkFlowWire {
    pub schema_version: u16,
    pub event_kind: u16,
    pub record_size: u32,
    pub ended_ns: u64,
    pub started_ns: u64,
    pub process_start_time_ns: u64,
    pub tcp_bytes_acked: u64,
    pub tcp_bytes_received: u64,
    pub pid: u32,
    pub tid: u32,
    pub flags: u32,
    pub address_family: u8,
    pub direction: u8,
    pub reserved: [u8; 2],
    pub source: NetworkEndpointWire,
    pub destination: NetworkEndpointWire,
}

impl NetworkFlowWire {
    #[allow(clippy::too_many_arguments, reason = "fixed kernel wire fields")]
    pub const fn new(
        ended_ns: u64,
        started_ns: u64,
        process_start_time_ns: Option<u64>,
        tcp_bytes_acked: u64,
        tcp_bytes_received: u64,
        pid: u32,
        tid: u32,
        address_family: u8,
        direction: u8,
        source: NetworkEndpointWire,
        destination: NetworkEndpointWire,
    ) -> Self {
        let (process_start_time_ns, flags) = match process_start_time_ns {
            Some(value) if value != 0 => (value, NETWORK_EVENT_FLAG_START_TIME_VALID),
            Some(_) | None => (0, 0),
        };
        Self {
            schema_version: NETWORK_FLOW_SCHEMA_VERSION,
            event_kind: NETWORK_FLOW_EVENT_KIND,
            record_size: NETWORK_FLOW_WIRE_SIZE as u32,
            ended_ns,
            started_ns,
            process_start_time_ns,
            tcp_bytes_acked,
            tcp_bytes_received,
            pid,
            tid,
            flags,
            address_family,
            direction,
            reserved: [0; 2],
            source,
            destination,
        }
    }

    /// Decodes and validates one native-endian ring record.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != NETWORK_FLOW_WIRE_SIZE {
            return None;
        }
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            ended_ns: read_u64(bytes, 8)?,
            started_ns: read_u64(bytes, 16)?,
            process_start_time_ns: read_u64(bytes, 24)?,
            tcp_bytes_acked: read_u64(bytes, 32)?,
            tcp_bytes_received: read_u64(bytes, 40)?,
            pid: read_u32(bytes, 48)?,
            tid: read_u32(bytes, 52)?,
            flags: read_u32(bytes, 56)?,
            address_family: *bytes.get(60)?,
            direction: *bytes.get(61)?,
            reserved: [*bytes.get(62)?, *bytes.get(63)?],
            source: read_network_endpoint(bytes, 64)?,
            destination: read_network_endpoint(bytes, 88)?,
        };
        event.is_valid().then_some(event)
    }

    pub const fn process_start_time_ns(&self) -> Option<u64> {
        if self.flags & NETWORK_EVENT_FLAG_START_TIME_VALID != 0 {
            Some(self.process_start_time_ns)
        } else {
            None
        }
    }

    fn is_valid(&self) -> bool {
        self.schema_version == NETWORK_FLOW_SCHEMA_VERSION
            && self.event_kind == NETWORK_FLOW_EVENT_KIND
            && self.record_size as usize == NETWORK_FLOW_WIRE_SIZE
            && self.ended_ns != 0
            && self.started_ns != 0
            && self.ended_ns >= self.started_ns
            && self.pid != 0
            && self.tid != 0
            && self.flags & !NETWORK_EVENT_FLAG_START_TIME_VALID == 0
            && (self.flags & NETWORK_EVENT_FLAG_START_TIME_VALID != 0)
                == (self.process_start_time_ns != 0)
            && self.reserved == [0; 2]
            && matches!(
                self.address_family,
                NETWORK_ADDRESS_FAMILY_IPV4 | NETWORK_ADDRESS_FAMILY_IPV6
            )
            && matches!(
                self.direction,
                NETWORK_DIRECTION_INBOUND | NETWORK_DIRECTION_OUTBOUND
            )
            && !self.source.is_absent()
            && !self.destination.is_absent()
            && self.source.is_valid_for_family(self.address_family)
            && self.destination.is_valid_for_family(self.address_family)
    }
}

const _: [(); NETWORK_FLOW_WIRE_SIZE] = [(); core::mem::size_of::<NetworkFlowWire>()];

/// Fixed-layout successful Linux memory-management observation.
///
/// The record intentionally contains only range metadata and protection bits;
/// it never copies process memory or mapped file contents. Integer fields use
/// the target's native byte order.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct MemoryEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp observed after syscall success.
    pub timestamp_ns: u64,
    /// Monotonic fork time for the associated process when known.
    pub process_start_time_ns: u64,
    /// Start of the affected virtual-memory range.
    pub address: u64,
    /// Length of the affected range in bytes.
    pub length: u64,
    /// Userspace process identifier.
    pub pid: u32,
    /// Kernel task/thread identifier that performed the operation.
    pub tid: u32,
    /// Optional-field presence flags.
    pub flags: u32,
    /// Raw Linux protection flags from the successful syscall.
    pub protection_flags: u32,
    /// Raw Linux mapping flags, or zero for a protection change.
    pub mapping_flags: u64,
    /// Previous raw protection flags when exact-range correlation succeeded.
    pub previous_protection_flags: u32,
    /// Descriptor supplied to `mmap`, or -1 when it is not applicable.
    pub mapping_file_descriptor: i32,
    /// Mapping-created or protection-changed discriminator.
    pub operation: u8,
    /// Anonymous, file-backed, or unknown backing discriminator.
    pub backing: u8,
    /// Reserved for future fixed-layout fields and required to be zero.
    pub reserved: [u8; 6],
}

impl MemoryEventWire {
    /// Constructs one fully initialized direct memory-operation record.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new(
        timestamp_ns: u64,
        pid: u32,
        tid: u32,
        process_start_time_ns: Option<u64>,
        operation: u8,
        address: u64,
        length: u64,
        protection_flags: u32,
        mapping_flags: u64,
        mapping_file_descriptor: Option<i32>,
        previous_protection_flags: Option<u32>,
        backing: u8,
    ) -> Self {
        let (process_start_time_ns, mut flags) = match process_start_time_ns {
            Some(value) if value != 0 => (value, MEMORY_EVENT_FLAG_START_TIME_VALID),
            Some(_) | None => (0, 0),
        };
        let previous_protection_flags = match previous_protection_flags {
            Some(value) => {
                flags |= MEMORY_EVENT_FLAG_PREVIOUS_PROTECTION_VALID;
                value
            }
            None => 0,
        };
        let mapping_file_descriptor = match mapping_file_descriptor {
            Some(value) if value >= 0 => {
                flags |= MEMORY_EVENT_FLAG_MAPPING_FD_VALID;
                value
            }
            Some(_) | None => -1,
        };
        Self {
            schema_version: MEMORY_EVENT_SCHEMA_VERSION,
            event_kind: MEMORY_EVENT_KIND,
            record_size: MEMORY_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            process_start_time_ns,
            address,
            length,
            pid,
            tid,
            flags,
            protection_flags,
            mapping_flags,
            previous_protection_flags,
            mapping_file_descriptor,
            operation,
            backing,
            reserved: [0; 6],
        }
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != MEMORY_EVENT_WIRE_SIZE {
            return None;
        }
        let mut reserved = [0; 6];
        reserved.copy_from_slice(bytes.get(74..80)?);
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            process_start_time_ns: read_u64(bytes, 16)?,
            address: read_u64(bytes, 24)?,
            length: read_u64(bytes, 32)?,
            pid: read_u32(bytes, 40)?,
            tid: read_u32(bytes, 44)?,
            flags: read_u32(bytes, 48)?,
            protection_flags: read_u32(bytes, 52)?,
            mapping_flags: read_u64(bytes, 56)?,
            previous_protection_flags: read_u32(bytes, 64)?,
            mapping_file_descriptor: read_i32(bytes, 68)?,
            operation: *bytes.get(72)?,
            backing: *bytes.get(73)?,
            reserved,
        };
        event.is_valid().then_some(event)
    }

    /// Returns the process's monotonic fork time when observed.
    pub const fn process_start_time_ns(&self) -> Option<u64> {
        if self.flags & MEMORY_EVENT_FLAG_START_TIME_VALID != 0 && self.process_start_time_ns != 0 {
            Some(self.process_start_time_ns)
        } else {
            None
        }
    }

    /// Returns correlated prior protection flags when exact state was known.
    pub const fn previous_protection_flags(&self) -> Option<u32> {
        if self.flags & MEMORY_EVENT_FLAG_PREVIOUS_PROTECTION_VALID != 0 {
            Some(self.previous_protection_flags)
        } else {
            None
        }
    }

    /// Returns the descriptor supplied to a successful file-backed `mmap`.
    pub const fn mapping_file_descriptor(&self) -> Option<i32> {
        if self.flags & MEMORY_EVENT_FLAG_MAPPING_FD_VALID != 0 && self.mapping_file_descriptor >= 0
        {
            Some(self.mapping_file_descriptor)
        } else {
            None
        }
    }

    fn is_valid(&self) -> bool {
        let start_valid = self.flags & MEMORY_EVENT_FLAG_START_TIME_VALID != 0;
        let previous_valid = self.flags & MEMORY_EVENT_FLAG_PREVIOUS_PROTECTION_VALID != 0;
        let mapping_fd_valid = self.flags & MEMORY_EVENT_FLAG_MAPPING_FD_VALID != 0;
        let common_valid = self.schema_version == MEMORY_EVENT_SCHEMA_VERSION
            && self.event_kind == MEMORY_EVENT_KIND
            && self.record_size as usize == MEMORY_EVENT_WIRE_SIZE
            && self.timestamp_ns != 0
            && self.pid != 0
            && self.tid != 0
            && self.length != 0
            && self.address.checked_add(self.length).is_some()
            && self.flags
                & !(MEMORY_EVENT_FLAG_START_TIME_VALID
                    | MEMORY_EVENT_FLAG_PREVIOUS_PROTECTION_VALID
                    | MEMORY_EVENT_FLAG_MAPPING_FD_VALID)
                == 0
            && start_valid == (self.process_start_time_ns != 0)
            && (previous_valid || self.previous_protection_flags == 0)
            && mapping_fd_valid == (self.mapping_file_descriptor >= 0)
            && self.protection_flags & MEMORY_PROTECTION_EXECUTE != 0
            && self.reserved == [0; 6];
        common_valid
            && match self.operation {
                MEMORY_OPERATION_MAPPING_CREATED => {
                    matches!(
                        self.backing,
                        MEMORY_BACKING_ANONYMOUS | MEMORY_BACKING_FILE | MEMORY_BACKING_MEMFD
                    ) && !previous_valid
                        && (self.mapping_flags & MEMORY_MAPPING_ANONYMOUS != 0)
                            == (self.backing == MEMORY_BACKING_ANONYMOUS)
                        && mapping_fd_valid == (self.backing != MEMORY_BACKING_ANONYMOUS)
                }
                MEMORY_OPERATION_PROTECTION_CHANGED => {
                    self.backing == MEMORY_BACKING_UNKNOWN
                        && self.mapping_flags == 0
                        && !mapping_fd_valid
                }
                _ => false,
            }
    }
}

const _: [(); MEMORY_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<MemoryEventWire>()];

/// Fixed-layout successful cross-process access observation.
///
/// The record retains only identities, a mechanism discriminator, and bounded
/// mechanism detail. It does not contain target memory, registers, addresses,
/// iovec descriptions, or syscall pointer data.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct ProcessAccessEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp observed after syscall success.
    pub timestamp_ns: u64,
    /// Monotonic fork time for the accessing process.
    pub actor_start_time_ns: u64,
    /// Monotonic fork time for the target process.
    pub target_start_time_ns: u64,
    /// Thread-group identifier of the accessing process.
    pub actor_pid: u32,
    /// Kernel task identifier that performed the operation.
    pub actor_tid: u32,
    /// Thread-group identifier named by the successful operation.
    pub target_pid: u32,
    /// Numeric Linux `ptrace` request, or zero for mechanisms without one.
    pub request: u32,
    /// Kernel mechanism that performed the cross-process access.
    pub mechanism: u8,
    /// Reserved for future fixed-layout fields and required to be zero.
    pub reserved: [u8; 15],
}

impl ProcessAccessEventWire {
    /// Constructs one fully identified successful `ptrace` operation.
    pub const fn new_ptrace(
        timestamp_ns: u64,
        actor_pid: u32,
        actor_tid: u32,
        actor_start_time_ns: u64,
        target_pid: u32,
        target_start_time_ns: u64,
        request: u32,
    ) -> Self {
        Self {
            schema_version: PROCESS_ACCESS_EVENT_SCHEMA_VERSION,
            event_kind: PROCESS_ACCESS_EVENT_KIND,
            record_size: PROCESS_ACCESS_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            actor_start_time_ns,
            target_start_time_ns,
            actor_pid,
            actor_tid,
            target_pid,
            request,
            mechanism: PROCESS_ACCESS_MECHANISM_PTRACE,
            reserved: [0; 15],
        }
    }

    /// Constructs one successful positive-byte `process_vm_writev` operation.
    pub const fn new_process_vm_writev(
        timestamp_ns: u64,
        actor_pid: u32,
        actor_tid: u32,
        actor_start_time_ns: u64,
        target_pid: u32,
        target_start_time_ns: u64,
    ) -> Self {
        Self {
            schema_version: PROCESS_ACCESS_EVENT_SCHEMA_VERSION,
            event_kind: PROCESS_ACCESS_EVENT_KIND,
            record_size: PROCESS_ACCESS_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            actor_start_time_ns,
            target_start_time_ns,
            actor_pid,
            actor_tid,
            target_pid,
            request: 0,
            mechanism: PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV,
            reserved: [0; 15],
        }
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PROCESS_ACCESS_EVENT_WIRE_SIZE {
            return None;
        }
        let mut reserved = [0; 15];
        reserved.copy_from_slice(bytes.get(49..64)?);
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            actor_start_time_ns: read_u64(bytes, 16)?,
            target_start_time_ns: read_u64(bytes, 24)?,
            actor_pid: read_u32(bytes, 32)?,
            actor_tid: read_u32(bytes, 36)?,
            target_pid: read_u32(bytes, 40)?,
            request: read_u32(bytes, 44)?,
            mechanism: *bytes.get(48)?,
            reserved,
        };
        event.is_valid().then_some(event)
    }

    fn is_valid(&self) -> bool {
        self.schema_version == PROCESS_ACCESS_EVENT_SCHEMA_VERSION
            && self.event_kind == PROCESS_ACCESS_EVENT_KIND
            && self.record_size as usize == PROCESS_ACCESS_EVENT_WIRE_SIZE
            && self.timestamp_ns != 0
            && self.actor_start_time_ns != 0
            && self.target_start_time_ns != 0
            && self.actor_pid != 0
            && self.actor_tid != 0
            && self.target_pid != 0
            && self.actor_pid != self.target_pid
            && match self.mechanism {
                PROCESS_ACCESS_MECHANISM_PTRACE => true,
                PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV => self.request == 0,
                _ => false,
            }
            && self.reserved == [0; 15]
    }
}

const _: [(); PROCESS_ACCESS_EVENT_WIRE_SIZE] =
    [(); core::mem::size_of::<ProcessAccessEventWire>()];

/// Internal successful-write record awaiting exact procfs target enrichment.
///
/// The kernel proves that the syscall reached the proc-memory file operation
/// and returned a positive byte count. Only the exact descriptor and actor
/// identity cross this boundary. User space resolves the descriptor without
/// retaining its path, and no address, byte count, buffer, or memory content
/// is ever copied into this record.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct ProcMemWriteCandidateWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp observed after syscall success.
    pub timestamp_ns: u64,
    /// Monotonic fork time for the writing process.
    pub actor_start_time_ns: u64,
    /// Thread-group identifier of the writing process.
    pub actor_pid: u32,
    /// Kernel task identifier that performed the write.
    pub actor_tid: u32,
    /// Exact descriptor confirmed to use the proc-memory file operation.
    pub file_descriptor: i32,
    /// Reserved for future fixed-layout fields and required to be zero.
    pub reserved: [u8; 4],
}

impl ProcMemWriteCandidateWire {
    /// Constructs a successful positive-byte proc-memory write candidate.
    pub const fn new(
        timestamp_ns: u64,
        actor_pid: u32,
        actor_tid: u32,
        actor_start_time_ns: u64,
        file_descriptor: i32,
    ) -> Self {
        Self {
            schema_version: PROC_MEM_WRITE_CANDIDATE_SCHEMA_VERSION,
            event_kind: PROC_MEM_WRITE_CANDIDATE_EVENT_KIND,
            record_size: PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE as u32,
            timestamp_ns,
            actor_start_time_ns,
            actor_pid,
            actor_tid,
            file_descriptor,
            reserved: [0; 4],
        }
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE {
            return None;
        }
        let mut reserved = [0; 4];
        reserved.copy_from_slice(bytes.get(36..40)?);
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            actor_start_time_ns: read_u64(bytes, 16)?,
            actor_pid: read_u32(bytes, 24)?,
            actor_tid: read_u32(bytes, 28)?,
            file_descriptor: read_i32(bytes, 32)?,
            reserved,
        };
        event.is_valid().then_some(event)
    }

    fn is_valid(&self) -> bool {
        self.schema_version == PROC_MEM_WRITE_CANDIDATE_SCHEMA_VERSION
            && self.event_kind == PROC_MEM_WRITE_CANDIDATE_EVENT_KIND
            && self.record_size as usize == PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE
            && self.timestamp_ns != 0
            && self.actor_start_time_ns != 0
            && self.actor_pid != 0
            && self.actor_tid != 0
            && self.file_descriptor >= 0
            && self.reserved == [0; 4]
    }
}

const _: [(); PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE] =
    [(); core::mem::size_of::<ProcMemWriteCandidateWire>()];

/// Fixed-layout confirmed Linux credential transition.
///
/// Version 2 covers successful selected `setuid` and `setresuid` transitions.
/// Effective identities cross the boundary only when their validity flags are
/// set. Failed attempts, authentication data, terminal state, saved IDs, and
/// syscall pointer data do not cross this boundary.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct PrivilegeEventWire {
    /// Wire-schema version.
    pub schema_version: u16,
    /// Event-kind discriminator.
    pub event_kind: u16,
    /// Total wire-record length in bytes.
    pub record_size: u32,
    /// Monotonic kernel timestamp observed after syscall success.
    pub timestamp_ns: u64,
    /// Monotonic fork time for the associated process.
    pub process_start_time_ns: u64,
    /// Userspace process identifier.
    pub pid: u32,
    /// Kernel task/thread identifier that performed the operation.
    pub tid: u32,
    /// Real UID before the successful transition.
    pub requesting_uid: u32,
    /// Real GID before the successful transition.
    pub requesting_gid: u32,
    /// Real UID observed after the successful transition.
    pub target_uid: u32,
    /// Real GID observed after the successful transition.
    pub target_gid: u32,
    /// Effective UID before the transition, valid only when flagged.
    pub requesting_effective_uid: u32,
    /// Effective UID after the transition, valid only when flagged.
    pub target_effective_uid: u32,
    /// Validity bits for optional credential fields.
    pub flags: u32,
    /// Kernel mechanism that produced the transition.
    pub mechanism: u8,
    /// Reserved for future fixed-layout fields and required to be zero.
    pub reserved: [u8; 19],
}

impl PrivilegeEventWire {
    /// Constructs one exact-generation, successful real-UID transition.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new_setuid(
        timestamp_ns: u64,
        process_start_time_ns: u64,
        pid: u32,
        tid: u32,
        requesting_uid: u32,
        requesting_gid: u32,
        target_uid: u32,
        target_gid: u32,
    ) -> Self {
        Self {
            schema_version: PRIVILEGE_EVENT_SCHEMA_VERSION,
            event_kind: PRIVILEGE_EVENT_KIND,
            record_size: PRIVILEGE_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            process_start_time_ns,
            pid,
            tid,
            requesting_uid,
            requesting_gid,
            target_uid,
            target_gid,
            requesting_effective_uid: 0,
            target_effective_uid: target_uid,
            flags: PRIVILEGE_EVENT_FLAG_TARGET_EFFECTIVE_UID_VALID,
            mechanism: PRIVILEGE_MECHANISM_SETUID,
            reserved: [0; 19],
        }
    }

    /// Constructs one successful selected `setresuid` transition.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fixed wire record deliberately exposes each primitive field"
    )]
    pub const fn new_setresuid(
        timestamp_ns: u64,
        process_start_time_ns: u64,
        pid: u32,
        tid: u32,
        requesting_uid: u32,
        requesting_gid: u32,
        target_uid: u32,
        target_gid: u32,
        requesting_effective_uid: Option<u32>,
        target_effective_uid: u32,
    ) -> Self {
        let (requesting_effective_uid, requesting_flag) = match requesting_effective_uid {
            Some(value) => (value, PRIVILEGE_EVENT_FLAG_REQUESTING_EFFECTIVE_UID_VALID),
            None => (0, 0),
        };
        Self {
            schema_version: PRIVILEGE_EVENT_SCHEMA_VERSION,
            event_kind: PRIVILEGE_EVENT_KIND,
            record_size: PRIVILEGE_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            process_start_time_ns,
            pid,
            tid,
            requesting_uid,
            requesting_gid,
            target_uid,
            target_gid,
            requesting_effective_uid,
            target_effective_uid,
            flags: requesting_flag | PRIVILEGE_EVENT_FLAG_TARGET_EFFECTIVE_UID_VALID,
            mechanism: PRIVILEGE_MECHANISM_SETRESUID,
            reserved: [0; 19],
        }
    }

    /// Adds a confirmed requesting effective UID to an existing record.
    pub const fn with_requesting_effective_uid(mut self, effective_uid: u32) -> Self {
        self.requesting_effective_uid = effective_uid;
        self.flags |= PRIVILEGE_EVENT_FLAG_REQUESTING_EFFECTIVE_UID_VALID;
        self
    }

    /// Returns the confirmed requesting effective UID when present.
    pub const fn requesting_effective_uid(&self) -> Option<u32> {
        if self.flags & PRIVILEGE_EVENT_FLAG_REQUESTING_EFFECTIVE_UID_VALID != 0 {
            Some(self.requesting_effective_uid)
        } else {
            None
        }
    }

    /// Returns the confirmed resulting effective UID when present.
    pub const fn target_effective_uid(&self) -> Option<u32> {
        if self.flags & PRIVILEGE_EVENT_FLAG_TARGET_EFFECTIVE_UID_VALID != 0 {
            Some(self.target_effective_uid)
        } else {
            None
        }
    }

    /// Decodes and validates one native-endian ring-buffer record safely.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PRIVILEGE_EVENT_WIRE_SIZE {
            return None;
        }
        let mut reserved = [0; 19];
        reserved.copy_from_slice(bytes.get(61..80)?);
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            process_start_time_ns: read_u64(bytes, 16)?,
            pid: read_u32(bytes, 24)?,
            tid: read_u32(bytes, 28)?,
            requesting_uid: read_u32(bytes, 32)?,
            requesting_gid: read_u32(bytes, 36)?,
            target_uid: read_u32(bytes, 40)?,
            target_gid: read_u32(bytes, 44)?,
            requesting_effective_uid: read_u32(bytes, 48)?,
            target_effective_uid: read_u32(bytes, 52)?,
            flags: read_u32(bytes, 56)?,
            mechanism: *bytes.get(60)?,
            reserved,
        };
        event.is_valid().then_some(event)
    }

    fn is_valid(&self) -> bool {
        self.schema_version == PRIVILEGE_EVENT_SCHEMA_VERSION
            && self.event_kind == PRIVILEGE_EVENT_KIND
            && self.record_size as usize == PRIVILEGE_EVENT_WIRE_SIZE
            && self.timestamp_ns != 0
            && self.process_start_time_ns != 0
            && self.pid != 0
            && self.tid != 0
            && self.flags
                & !(PRIVILEGE_EVENT_FLAG_REQUESTING_EFFECTIVE_UID_VALID
                    | PRIVILEGE_EVENT_FLAG_TARGET_EFFECTIVE_UID_VALID)
                == 0
            && self.target_effective_uid().is_some()
            && match self.mechanism {
                PRIVILEGE_MECHANISM_SETUID => self.requesting_uid != self.target_uid,
                PRIVILEGE_MECHANISM_SETRESUID => {
                    self.requesting_uid != self.target_uid
                        || self
                            .requesting_effective_uid()
                            .is_some_and(|requesting| requesting != self.target_effective_uid)
                }
                _ => false,
            }
            && self.reserved == [0; 19]
    }
}

const _: [(); PRIVILEGE_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<PrivilegeEventWire>()];

/// A task created by the Linux fork tracepoint. The tracepoint does not say
/// whether the child is a new thread group or a thread in an existing group.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkEventWire {
    pub schema_version: u16,
    pub event_kind: u16,
    pub record_size: u32,
    pub timestamp_ns: u64,
    pub child_start_time_ns: u64,
    pub parent_start_time_ns: u64,
    /// Parent thread-group identifier, suitable for process lineage.
    pub parent_tgid: u32,
    /// Task identifier reported as the parent by the tracepoint.
    pub parent_tid: u32,
    /// Task identifier reported as the child by the tracepoint.
    pub child_tid: u32,
    pub reserved: u32,
}

impl ForkEventWire {
    pub const fn new(
        timestamp_ns: u64,
        child_start_time_ns: u64,
        parent_start_time_ns: u64,
        parent_tgid: u32,
        parent_tid: u32,
        child_tid: u32,
    ) -> Self {
        Self {
            schema_version: FORK_EVENT_SCHEMA_VERSION,
            event_kind: FORK_EVENT_KIND,
            record_size: FORK_EVENT_WIRE_SIZE as u32,
            timestamp_ns,
            child_start_time_ns,
            parent_start_time_ns,
            parent_tgid,
            parent_tid,
            child_tid,
            reserved: 0,
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FORK_EVENT_WIRE_SIZE {
            return None;
        }
        let event = Self {
            schema_version: read_u16(bytes, 0)?,
            event_kind: read_u16(bytes, 2)?,
            record_size: read_u32(bytes, 4)?,
            timestamp_ns: read_u64(bytes, 8)?,
            child_start_time_ns: read_u64(bytes, 16)?,
            parent_start_time_ns: read_u64(bytes, 24)?,
            parent_tgid: read_u32(bytes, 32)?,
            parent_tid: read_u32(bytes, 36)?,
            child_tid: read_u32(bytes, 40)?,
            reserved: read_u32(bytes, 44)?,
        };
        (event.schema_version == FORK_EVENT_SCHEMA_VERSION
            && event.event_kind == FORK_EVENT_KIND
            && event.record_size as usize == FORK_EVENT_WIRE_SIZE
            && event.timestamp_ns != 0
            && event.child_start_time_ns != 0
            && event.parent_tgid != 0
            && event.parent_tid != 0
            && event.child_tid != 0
            && event.parent_tgid != event.child_tid
            && event.reserved == 0)
            .then_some(event)
    }
}

const _: [(); FORK_EVENT_WIRE_SIZE] = [(); core::mem::size_of::<ForkEventWire>()];

/// Validated process-event record decoded from the shared kernel queue.
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub enum ProcessEventWire {
    /// Linux task creation; child process versus thread is not known here.
    Fork(ForkEventWire),
    /// Successful process execution.
    Exec(ExecEventWire),
    /// Exact group birth with successful-exec and executable-file proof.
    BirthExec(BirthExecEventWire),
    /// Process exit.
    Exit(ExitEventWire),
    /// Optional syscall-entry attempt; never a successful execution.
    PreExec(PreExecEventWire),
}

impl ProcessEventWire {
    /// Decodes a supported record using its explicit event-kind discriminator.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match read_u16(bytes, 2)? {
            FORK_EVENT_KIND => ForkEventWire::decode(bytes).map(Self::Fork),
            EXEC_EVENT_KIND => ExecEventWire::decode(bytes).map(Self::Exec),
            BIRTH_EXEC_EVENT_KIND => BirthExecEventWire::decode(bytes).map(Self::BirthExec),
            EXIT_EVENT_KIND => ExitEventWire::decode(bytes).map(Self::Exit),
            PRE_EXEC_EVENT_KIND => PreExecEventWire::decode(bytes).map(Self::PreExec),
            _ => None,
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_network_endpoint(bytes: &[u8], offset: usize) -> Option<NetworkEndpointWire> {
    let mut address = [0; 16];
    address.copy_from_slice(bytes.get(offset..offset + 16)?);
    Some(NetworkEndpointWire {
        address,
        scope_id: read_u32(bytes, offset + 16)?,
        port: read_u16(bytes, offset + 20)?,
        reserved: read_u16(bytes, offset + 22)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_pre_exec_event(event: PreExecEventWire) -> [u8; PRE_EXEC_EVENT_WIRE_SIZE] {
        let mut bytes = [0; PRE_EXEC_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.start_time_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&event.parent_start_time_ns.to_ne_bytes());
        bytes[32..40].copy_from_slice(&event.cgroup_id.to_ne_bytes());
        bytes[40..44].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[44..48].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[48..52].copy_from_slice(&event.parent_pid.to_ne_bytes());
        bytes[52..56].copy_from_slice(&event.uid.to_ne_bytes());
        bytes[56..60].copy_from_slice(&event.gid.to_ne_bytes());
        bytes[60..64].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[64..80].copy_from_slice(&event.command);
        bytes
    }

    #[test]
    fn pre_exec_metadata_round_trips_without_becoming_a_success_event() {
        let attempt = PreExecEventWire::new(
            50,
            40,
            30,
            7,
            100,
            101,
            99,
            1000,
            1001,
            true,
            Some(command("old-image")),
        );
        let bytes = encode_pre_exec_event(attempt);
        assert_eq!(PreExecEventWire::decode(&bytes), Some(attempt));
        assert_eq!(attempt.mechanism(), EXECUTION_MECHANISM_EXECVEAT);
        assert_eq!(attempt.command_bytes(), Some("old-image".as_bytes()));
        assert_eq!(
            ProcessEventWire::decode(&bytes),
            Some(ProcessEventWire::PreExec(attempt))
        );

        let no_parent = PreExecEventWire::new(
            50,
            40,
            30,
            7,
            100,
            100,
            0,
            1000,
            1001,
            false,
            Some(command("old-image")),
        );
        assert_eq!(no_parent.parent_start_time_ns, 0);
        assert_eq!(no_parent.mechanism(), EXECUTION_MECHANISM_EXECVE);
        assert_eq!(
            PreExecEventWire::decode(&encode_pre_exec_event(no_parent)),
            Some(no_parent)
        );

        let no_command =
            PreExecEventWire::new(51, 40, 30, 7, 100, 101, 99, 1000, 1001, false, None);
        assert_eq!(no_command.command_bytes(), None);
        assert_eq!(
            PreExecEventWire::decode(&encode_pre_exec_event(no_command)),
            Some(no_command)
        );
        let empty_command = PreExecEventWire::new(
            52,
            40,
            30,
            7,
            100,
            101,
            99,
            1000,
            1001,
            false,
            Some([0; TASK_COMMAND_LENGTH]),
        );
        assert_eq!(empty_command.command_bytes(), None);
        assert_eq!(
            PreExecEventWire::decode(&encode_pre_exec_event(empty_command)),
            Some(empty_command)
        );
    }

    #[test]
    fn pre_exec_decoder_refuses_invalid_identity_flags_and_size() {
        let attempt = PreExecEventWire::new(
            50,
            40,
            30,
            7,
            100,
            101,
            99,
            1000,
            1001,
            false,
            Some(command("old-image")),
        );
        let bytes = encode_pre_exec_event(attempt);
        assert!(PreExecEventWire::decode(&bytes[..79]).is_none());
        let mut invalid = bytes;
        invalid[60..64].copy_from_slice(&0_u32.to_ne_bytes());
        assert!(PreExecEventWire::decode(&invalid).is_none());
        let mut invalid = bytes;
        invalid[16..24].copy_from_slice(&0_u64.to_ne_bytes());
        assert!(PreExecEventWire::decode(&invalid).is_none());
        let mut invalid = bytes;
        invalid[60..64].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(PreExecEventWire::decode(&invalid).is_none());
        let mut invalid = bytes;
        invalid[60..64]
            .copy_from_slice(&(attempt.flags & !PRE_EXEC_FLAG_COMMAND_VALID).to_ne_bytes());
        assert!(PreExecEventWire::decode(&invalid).is_none());
    }

    fn encode_exec_event(event: ExecEventWire) -> [u8; EXEC_EVENT_WIRE_SIZE] {
        let mut bytes = [0; EXEC_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..20].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[20..24].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[24..28].copy_from_slice(&event.parent_pid.to_ne_bytes());
        bytes[28..32].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.uid.to_ne_bytes());
        bytes[36..40].copy_from_slice(&event.gid.to_ne_bytes());
        bytes[40..48].copy_from_slice(&event.cgroup_id.to_ne_bytes());
        bytes[48..56].copy_from_slice(&event.start_time_ns.to_ne_bytes());
        bytes[56..64].copy_from_slice(&event.parent_start_time_ns.to_ne_bytes());
        bytes[64..80].copy_from_slice(&event.command);
        bytes[80..88].copy_from_slice(&event.kernel_task_start_ns.to_ne_bytes());
        bytes[88..96].copy_from_slice(&event.self_exec_id.to_ne_bytes());
        bytes
    }

    #[test]
    fn same_hook_kernel_exec_proof_is_all_or_nothing() {
        let bare = ExecEventWire::new(42, 100, 100, None, Some(40), None, 1, 1, 7, command("a"));
        assert_eq!(bare.kernel_exec_proof(), None);
        assert_eq!(bare.with_kernel_exec_proof(0, 8).kernel_exec_proof(), None);
        assert_eq!(bare.with_kernel_exec_proof(99, 0).kernel_exec_proof(), None);
        let complete = bare.with_kernel_exec_proof(99, 8);
        assert_eq!(complete.kernel_exec_proof(), Some((99, 8)));
        assert_eq!(
            ExecEventWire::decode(&encode_exec_event(complete)),
            Some(complete)
        );
        let mut incomplete = encode_exec_event(complete);
        incomplete[88..96].copy_from_slice(&0_u64.to_ne_bytes());
        assert!(ExecEventWire::decode(&incomplete).is_none());
    }

    #[test]
    fn exact_birth_exec_has_a_distinct_abi_and_requires_complete_same_hook_proof() {
        let base = ExecEventWire::new(
            100,
            42,
            42,
            Some(1),
            Some(90),
            Some(10),
            1000,
            1000,
            7,
            command("fixture"),
        )
        .with_kernel_exec_proof(90, 7)
        .with_memfd_execveat();
        let event = BirthExecEventWire::new(base, 123, 8, 1);
        let mut bytes = [0u8; BIRTH_EXEC_EVENT_WIRE_SIZE];
        bytes[..96].copy_from_slice(&encode_exec_event(event.exec));
        bytes[96..104].copy_from_slice(&event.inode.to_ne_bytes());
        bytes[104..108].copy_from_slice(&event.device_major.to_ne_bytes());
        bytes[108..112].copy_from_slice(&event.device_minor.to_ne_bytes());
        assert_eq!(BirthExecEventWire::decode(&bytes), Some(event));
        assert_eq!(
            ProcessEventWire::decode(&bytes),
            Some(ProcessEventWire::BirthExec(event))
        );
        assert!(ExecEventWire::decode(&bytes[..96]).is_none());
        for offset in [0, 2, 4, 16, 20, 48, 80, 88, 96] {
            let mut bad = bytes;
            bad[offset..offset + 4].fill(0);
            assert!(
                BirthExecEventWire::decode(&bad).is_none(),
                "accepted missing field at {offset}"
            );
        }
        let mut wrong = bytes;
        wrong[48..56].copy_from_slice(&91u64.to_ne_bytes());
        assert!(BirthExecEventWire::decode(&wrong).is_none());
        assert!(BirthExecEventWire::decode(&bytes[..111]).is_none());
    }

    #[test]
    fn execution_event_round_trips_through_native_bytes() {
        let event = ExecEventWire::new(
            42,
            100,
            101,
            Some(99),
            Some(40),
            Some(30),
            1000,
            1001,
            7,
            command("sudo"),
        );
        let bytes = encode_exec_event(event);

        assert_eq!(ExecEventWire::decode(&bytes), Some(event));
        assert_eq!(event.parent_pid(), Some(99));
        assert_eq!(event.start_time_ns(), Some(40));
        assert_eq!(event.parent_start_time_ns(), Some(30));
        assert_eq!(event.command_bytes(), b"sudo");
    }

    #[test]
    fn absent_parent_is_not_invented() {
        let event = ExecEventWire::new(
            42,
            100,
            101,
            None,
            Some(40),
            Some(30),
            1000,
            1001,
            7,
            command("curl"),
        );

        assert_eq!(event.parent_pid(), None);
        assert_eq!(event.parent_pid, 0);
        assert_eq!(event.parent_start_time_ns(), None);
    }

    #[test]
    fn decoder_rejects_wrong_size_and_schema() {
        assert!(ExecEventWire::decode(&[0; EXEC_EVENT_WIRE_SIZE - 1]).is_none());

        let mut bytes = [0; EXEC_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&(EXEC_EVENT_SCHEMA_VERSION + 1).to_ne_bytes());
        bytes[2..4].copy_from_slice(&EXEC_EVENT_KIND.to_ne_bytes());
        bytes[4..8].copy_from_slice(&(EXEC_EVENT_WIRE_SIZE as u32).to_ne_bytes());
        assert!(ExecEventWire::decode(&bytes).is_none());
    }

    #[test]
    fn decoder_rejects_invalid_optional_field_flags() {
        let event = ExecEventWire::new(
            42,
            100,
            101,
            None,
            None,
            None,
            1000,
            1001,
            7,
            command("curl"),
        );
        let mut bytes = [0; EXEC_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[24..28].copy_from_slice(&99_u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&0_u32.to_ne_bytes());

        assert!(ExecEventWire::decode(&bytes).is_none());

        bytes[24..28].copy_from_slice(&0_u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&2_u32.to_ne_bytes());
        assert!(ExecEventWire::decode(&bytes).is_none());
    }

    #[test]
    fn memfd_execveat_execution_round_trips_with_explicit_mechanism() {
        let event = ExecEventWire::new(
            43,
            102,
            102,
            Some(1),
            Some(41),
            Some(10),
            1000,
            1001,
            7,
            command("memfd-target"),
        )
        .with_memfd_execveat();
        let bytes = encode_exec_event(event);

        let decoded = ExecEventWire::decode(&bytes).expect("memfd exec should decode");
        assert!(decoded.is_memfd_backed());
        assert_eq!(decoded.execution_mechanism(), EXECUTION_MECHANISM_EXECVEAT);
    }

    #[test]
    fn memfd_execve_execution_round_trips_with_explicit_mechanism() {
        let event = ExecEventWire::new(
            42,
            7,
            7,
            Some(3),
            Some(40),
            Some(2),
            1000,
            1000,
            9,
            command("memfd:fixture"),
        )
        .with_memfd_execve();
        let bytes = encode_exec_event(event);
        let decoded = ExecEventWire::decode(&bytes).expect("valid execve record");

        assert!(decoded.is_memfd_backed());
        assert_eq!(decoded.execution_mechanism(), EXECUTION_MECHANISM_EXECVE);
    }

    #[test]
    fn process_exit_round_trips_and_dispatches() {
        let event = ExitEventWire::new(50, 100, 100, Some(40))
            .with_exit_code(139)
            .with_signal_code(10);
        let mut bytes = [0; EXIT_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..20].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[20..24].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[24..32].copy_from_slice(&event.start_time_ns.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[36..40].copy_from_slice(&event.exit_code.to_ne_bytes());
        bytes[40..44].copy_from_slice(&event.signal_code.to_ne_bytes());
        bytes[44..48].copy_from_slice(&event.reserved.to_ne_bytes());

        assert_eq!(ExitEventWire::decode(&bytes), Some(event));
        assert_eq!(
            ProcessEventWire::decode(&bytes),
            Some(ProcessEventWire::Exit(event))
        );
        assert_eq!(event.start_time_ns(), Some(40));
        assert_eq!(event.exit_code(), Some(139));
        assert_eq!(event.signal_code(), Some(10));
    }

    #[test]
    fn network_event_round_trips_with_ipv4_endpoints() {
        let event = NetworkEventWire::new(
            60,
            100,
            101,
            Some(40),
            NETWORK_PROTOCOL_TCP,
            NETWORK_ADDRESS_FAMILY_IPV4,
            NETWORK_DIRECTION_OUTBOUND,
            NETWORK_OUTCOME_SUCCEEDED,
            Some(NetworkEndpointWire::ipv4([192, 0, 2, 20], 49_152)),
            NetworkEndpointWire::ipv4([198, 51, 100, 10], 443),
        );
        let bytes = encode_network_event(event);

        assert_eq!(NetworkEventWire::decode(&bytes), Some(event));
        assert_eq!(event.source(), Some(event.source));
        assert_eq!(event.process_start_time_ns(), Some(40));
    }

    #[test]
    fn network_flow_round_trips_and_rejects_invalid_lifetime() {
        let event = NetworkFlowWire::new(
            90,
            60,
            Some(40),
            1400,
            800,
            100,
            101,
            NETWORK_ADDRESS_FAMILY_IPV4,
            NETWORK_DIRECTION_OUTBOUND,
            NetworkEndpointWire::ipv4([192, 0, 2, 20], 49_152),
            NetworkEndpointWire::ipv4([198, 51, 100, 10], 443),
        );
        assert_eq!(
            NetworkFlowWire::decode(&encode_network_flow(event)),
            Some(event)
        );
        assert_eq!(event.process_start_time_ns(), Some(40));
        let mut invalid = event;
        invalid.started_ns = 91;
        assert!(NetworkFlowWire::decode(&encode_network_flow(invalid)).is_none());
        invalid = event;
        invalid.source = NetworkEndpointWire::absent();
        assert!(NetworkFlowWire::decode(&encode_network_flow(invalid)).is_none());
    }

    #[test]
    fn network_decoder_accepts_an_unknown_outbound_attempt_without_source() {
        let event = NetworkEventWire::new(
            60,
            100,
            100,
            None,
            NETWORK_PROTOCOL_UDP,
            NETWORK_ADDRESS_FAMILY_IPV6,
            NETWORK_DIRECTION_OUTBOUND,
            NETWORK_OUTCOME_UNKNOWN,
            None,
            NetworkEndpointWire::ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 53, 0),
        );

        assert_eq!(
            NetworkEventWire::decode(&encode_network_event(event)),
            Some(event)
        );
        assert_eq!(event.source(), None);
    }

    #[test]
    fn network_decoder_rejects_noncanonical_or_incomplete_records() {
        let successful_without_source = NetworkEventWire::new(
            60,
            100,
            100,
            None,
            NETWORK_PROTOCOL_TCP,
            NETWORK_ADDRESS_FAMILY_IPV4,
            NETWORK_DIRECTION_OUTBOUND,
            NETWORK_OUTCOME_SUCCEEDED,
            None,
            NetworkEndpointWire::ipv4([198, 51, 100, 10], 443),
        );
        assert!(
            NetworkEventWire::decode(&encode_network_event(successful_without_source)).is_none()
        );

        let mut invalid_ipv4 = NetworkEventWire::new(
            60,
            100,
            100,
            None,
            NETWORK_PROTOCOL_TCP,
            NETWORK_ADDRESS_FAMILY_IPV4,
            NETWORK_DIRECTION_OUTBOUND,
            NETWORK_OUTCOME_UNKNOWN,
            None,
            NetworkEndpointWire::ipv4([198, 51, 100, 10], 443),
        );
        invalid_ipv4.destination.address[15] = 1;
        assert!(NetworkEventWire::decode(&encode_network_event(invalid_ipv4)).is_none());

        let mut unknown_flags = invalid_ipv4;
        unknown_flags.destination.address[15] = 0;
        unknown_flags.flags |= 1 << 31;
        assert!(NetworkEventWire::decode(&encode_network_event(unknown_flags)).is_none());
    }

    #[test]
    fn memory_event_round_trips_with_bounded_direct_metadata() {
        let event = MemoryEventWire::new(
            70,
            100,
            101,
            Some(40),
            MEMORY_OPERATION_MAPPING_CREATED,
            0x7f00_0000_0000,
            4_096,
            7,
            0x22,
            None,
            None,
            MEMORY_BACKING_ANONYMOUS,
        );
        let bytes = encode_memory_event(event);

        assert_eq!(MemoryEventWire::decode(&bytes), Some(event));
        assert_eq!(event.process_start_time_ns(), Some(40));
        assert_eq!(event.mapping_file_descriptor(), None);
    }

    #[test]
    fn memfd_backing_round_trips_as_an_explicit_correlation() {
        let event = MemoryEventWire::new(
            71,
            102,
            102,
            Some(41),
            MEMORY_OPERATION_MAPPING_CREATED,
            0x7f10_0000_0000,
            4_096,
            5,
            0x2,
            Some(7),
            None,
            MEMORY_BACKING_MEMFD,
        );

        assert_eq!(
            MemoryEventWire::decode(&encode_memory_event(event)),
            Some(event)
        );
        assert_eq!(event.mapping_file_descriptor(), Some(7));
    }

    #[test]
    fn memory_decoder_rejects_ambiguous_or_non_executable_records() {
        let mut event = MemoryEventWire::new(
            70,
            100,
            101,
            None,
            MEMORY_OPERATION_PROTECTION_CHANGED,
            0x7f00_0000_0000,
            4_096,
            MEMORY_PROTECTION_EXECUTE,
            0,
            None,
            Some(3),
            MEMORY_BACKING_UNKNOWN,
        );
        assert_eq!(
            MemoryEventWire::decode(&encode_memory_event(event)),
            Some(event)
        );
        assert_eq!(event.previous_protection_flags(), Some(3));

        event.protection_flags = 1;
        assert!(MemoryEventWire::decode(&encode_memory_event(event)).is_none());

        event.protection_flags = MEMORY_PROTECTION_EXECUTE;
        event.mapping_flags = MEMORY_MAPPING_ANONYMOUS;
        assert!(MemoryEventWire::decode(&encode_memory_event(event)).is_none());

        event.mapping_flags = 0;
        event.operation = 99;
        assert!(MemoryEventWire::decode(&encode_memory_event(event)).is_none());

        event.operation = MEMORY_OPERATION_MAPPING_CREATED;
        event.mapping_flags = MEMORY_MAPPING_ANONYMOUS;
        event.backing = MEMORY_BACKING_ANONYMOUS;
        assert!(MemoryEventWire::decode(&encode_memory_event(event)).is_none());
    }

    #[test]
    fn process_access_round_trips_without_target_content() {
        let event = ProcessAccessEventWire::new_ptrace(80, 100, 101, 40, 200, 50, 16);
        let bytes = encode_process_access_event(event);

        assert_eq!(ProcessAccessEventWire::decode(&bytes), Some(event));

        let mut same_process = event;
        same_process.target_pid = same_process.actor_pid;
        assert!(
            ProcessAccessEventWire::decode(&encode_process_access_event(same_process)).is_none()
        );

        let process_vm_writev =
            ProcessAccessEventWire::new_process_vm_writev(81, 100, 101, 40, 201, 51);
        assert_eq!(
            ProcessAccessEventWire::decode(&encode_process_access_event(process_vm_writev)),
            Some(process_vm_writev)
        );

        let mut invalid_detail = process_vm_writev;
        invalid_detail.request = 1;
        assert!(
            ProcessAccessEventWire::decode(&encode_process_access_event(invalid_detail)).is_none()
        );
    }

    #[test]
    fn proc_mem_candidate_round_trips_without_write_content() {
        let event = ProcMemWriteCandidateWire::new(82, 100, 101, 40, 7);
        let bytes = encode_proc_mem_candidate(event);
        assert_eq!(ProcMemWriteCandidateWire::decode(&bytes), Some(event));

        let mut invalid_descriptor = event;
        invalid_descriptor.file_descriptor = -1;
        assert!(
            ProcMemWriteCandidateWire::decode(&encode_proc_mem_candidate(invalid_descriptor))
                .is_none()
        );
    }

    #[test]
    fn privilege_transition_round_trips_with_exact_credentials() {
        let event = PrivilegeEventWire::new_setuid(83, 40, 100, 100, 0, 0, 65_534, 0);
        let bytes = encode_privilege_event(event);
        assert_eq!(PrivilegeEventWire::decode(&bytes), Some(event));
        assert_eq!(event.requesting_effective_uid(), None);
        assert_eq!(event.target_effective_uid(), Some(65_534));

        let mut unchanged = event;
        unchanged.target_uid = unchanged.requesting_uid;
        assert!(PrivilegeEventWire::decode(&encode_privilege_event(unchanged)).is_none());

        let mut unknown_mechanism = event;
        unknown_mechanism.mechanism = 99;
        assert!(PrivilegeEventWire::decode(&encode_privilege_event(unknown_mechanism)).is_none());

        let effective = PrivilegeEventWire::new_setresuid(
            84,
            40,
            100,
            100,
            65_534,
            0,
            65_534,
            0,
            Some(65_534),
            0,
        );
        assert_eq!(
            PrivilegeEventWire::decode(&encode_privilege_event(effective)),
            Some(effective)
        );
        assert_eq!(effective.requesting_effective_uid(), Some(65_534));
        assert_eq!(effective.target_effective_uid(), Some(0));
    }

    fn encode_network_event(event: NetworkEventWire) -> [u8; NETWORK_EVENT_WIRE_SIZE] {
        let mut bytes = [0; NETWORK_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.process_start_time_ns.to_ne_bytes());
        bytes[24..28].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[28..32].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[36] = event.protocol;
        bytes[37] = event.address_family;
        bytes[38] = event.direction;
        bytes[39] = event.outcome;
        encode_network_endpoint(&mut bytes, 40, event.source);
        encode_network_endpoint(&mut bytes, 64, event.destination);
        bytes
    }

    fn encode_network_flow(event: NetworkFlowWire) -> [u8; NETWORK_FLOW_WIRE_SIZE] {
        let mut bytes = [0; NETWORK_FLOW_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.ended_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.started_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&event.process_start_time_ns.to_ne_bytes());
        bytes[32..40].copy_from_slice(&event.tcp_bytes_acked.to_ne_bytes());
        bytes[40..48].copy_from_slice(&event.tcp_bytes_received.to_ne_bytes());
        bytes[48..52].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[52..56].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[56..60].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[60] = event.address_family;
        bytes[61] = event.direction;
        bytes[62..64].copy_from_slice(&event.reserved);
        encode_network_endpoint(&mut bytes, 64, event.source);
        encode_network_endpoint(&mut bytes, 88, event.destination);
        bytes
    }

    fn encode_memory_event(event: MemoryEventWire) -> [u8; MEMORY_EVENT_WIRE_SIZE] {
        let mut bytes = [0; MEMORY_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.process_start_time_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&event.address.to_ne_bytes());
        bytes[32..40].copy_from_slice(&event.length.to_ne_bytes());
        bytes[40..44].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[44..48].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[48..52].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[52..56].copy_from_slice(&event.protection_flags.to_ne_bytes());
        bytes[56..64].copy_from_slice(&event.mapping_flags.to_ne_bytes());
        bytes[64..68].copy_from_slice(&event.previous_protection_flags.to_ne_bytes());
        bytes[68..72].copy_from_slice(&event.mapping_file_descriptor.to_ne_bytes());
        bytes[72] = event.operation;
        bytes[73] = event.backing;
        bytes[74..80].copy_from_slice(&event.reserved);
        bytes
    }

    fn encode_process_access_event(
        event: ProcessAccessEventWire,
    ) -> [u8; PROCESS_ACCESS_EVENT_WIRE_SIZE] {
        let mut bytes = [0; PROCESS_ACCESS_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.actor_start_time_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&event.target_start_time_ns.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.actor_pid.to_ne_bytes());
        bytes[36..40].copy_from_slice(&event.actor_tid.to_ne_bytes());
        bytes[40..44].copy_from_slice(&event.target_pid.to_ne_bytes());
        bytes[44..48].copy_from_slice(&event.request.to_ne_bytes());
        bytes[48] = event.mechanism;
        bytes[49..64].copy_from_slice(&event.reserved);
        bytes
    }

    fn encode_proc_mem_candidate(
        event: ProcMemWriteCandidateWire,
    ) -> [u8; PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE] {
        let mut bytes = [0; PROC_MEM_WRITE_CANDIDATE_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.actor_start_time_ns.to_ne_bytes());
        bytes[24..28].copy_from_slice(&event.actor_pid.to_ne_bytes());
        bytes[28..32].copy_from_slice(&event.actor_tid.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.file_descriptor.to_ne_bytes());
        bytes[36..40].copy_from_slice(&event.reserved);
        bytes
    }

    fn encode_privilege_event(event: PrivilegeEventWire) -> [u8; PRIVILEGE_EVENT_WIRE_SIZE] {
        let mut bytes = [0; PRIVILEGE_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&event.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&event.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&event.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&event.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&event.process_start_time_ns.to_ne_bytes());
        bytes[24..28].copy_from_slice(&event.pid.to_ne_bytes());
        bytes[28..32].copy_from_slice(&event.tid.to_ne_bytes());
        bytes[32..36].copy_from_slice(&event.requesting_uid.to_ne_bytes());
        bytes[36..40].copy_from_slice(&event.requesting_gid.to_ne_bytes());
        bytes[40..44].copy_from_slice(&event.target_uid.to_ne_bytes());
        bytes[44..48].copy_from_slice(&event.target_gid.to_ne_bytes());
        bytes[48..52].copy_from_slice(&event.requesting_effective_uid.to_ne_bytes());
        bytes[52..56].copy_from_slice(&event.target_effective_uid.to_ne_bytes());
        bytes[56..60].copy_from_slice(&event.flags.to_ne_bytes());
        bytes[60] = event.mechanism;
        bytes[61..80].copy_from_slice(&event.reserved);
        bytes
    }

    fn encode_network_endpoint(bytes: &mut [u8], offset: usize, endpoint: NetworkEndpointWire) {
        bytes[offset..offset + 16].copy_from_slice(&endpoint.address);
        bytes[offset + 16..offset + 20].copy_from_slice(&endpoint.scope_id.to_ne_bytes());
        bytes[offset + 20..offset + 22].copy_from_slice(&endpoint.port.to_ne_bytes());
        bytes[offset + 22..offset + 24].copy_from_slice(&endpoint.reserved.to_ne_bytes());
    }

    fn command(value: &str) -> [u8; TASK_COMMAND_LENGTH] {
        let mut output = [0; TASK_COMMAND_LENGTH];
        output[..value.len()].copy_from_slice(value.as_bytes());
        output
    }

    #[test]
    fn fork_wire_requires_exact_child_identity_and_known_layout() {
        let fork = ForkEventWire::new(100, 100, 50, 10, 11, 20);
        let mut bytes = [0u8; FORK_EVENT_WIRE_SIZE];
        bytes[0..2].copy_from_slice(&fork.schema_version.to_ne_bytes());
        bytes[2..4].copy_from_slice(&fork.event_kind.to_ne_bytes());
        bytes[4..8].copy_from_slice(&fork.record_size.to_ne_bytes());
        bytes[8..16].copy_from_slice(&fork.timestamp_ns.to_ne_bytes());
        bytes[16..24].copy_from_slice(&fork.child_start_time_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&fork.parent_start_time_ns.to_ne_bytes());
        bytes[32..36].copy_from_slice(&fork.parent_tgid.to_ne_bytes());
        bytes[36..40].copy_from_slice(&fork.parent_tid.to_ne_bytes());
        bytes[40..44].copy_from_slice(&fork.child_tid.to_ne_bytes());
        assert_eq!(
            ProcessEventWire::decode(&bytes),
            Some(ProcessEventWire::Fork(fork))
        );
        bytes[16..24].fill(0);
        assert_eq!(ProcessEventWire::decode(&bytes), None);
    }
}
