#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]
//! Kernel-side process lifecycle and process-attributed network telemetry.

use core::ffi::c_void;

use aya_ebpf::bindings::{
    BPF_F_NO_PREALLOC, BPF_LOCAL_STORAGE_GET_F_CREATE, BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,
    BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB, BPF_SOCK_OPS_STATE_CB, BPF_SOCK_OPS_STATE_CB_FLAG,
    BPF_SOCK_OPS_TCP_CONNECT_CB, BPF_TCP_CLOSE, bpf_map_type, bpf_sock,
};
use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
    bpf_get_current_uid_gid, bpf_get_socket_cookie, bpf_ktime_get_ns, bpf_sk_storage_delete,
    bpf_sk_storage_get,
};
use aya_ebpf::macros::{
    btf_map, cgroup_sock_addr, fentry, fexit, map, raw_tracepoint, sock_ops, tracepoint,
};
use aya_ebpf::maps::{CgroupArray, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{
    FEntryContext, FExitContext, RawTracePointContext, SockAddrContext, SockOpsContext,
    TracePointContext,
};
use aya_ebpf::{EbpfContext, Global};
use darkaegis_ebpf_types::{
    EXECUTION_MECHANISM_EXECVE, EXECUTION_MECHANISM_EXECVEAT, ExecEventWire, ExitEventWire,
    BirthExecEventWire, KernelLifecycleContext, KernelBirthSyscallContext, BIRTH_STATE_MARKER,BIRTH_X86_64_NR_MEMFD_CREATE,
    FORK_TRACEPOINT_LAYOUT_DYNAMIC_COMMANDS, FORK_TRACEPOINT_LAYOUT_INLINE_COMMANDS, ForkEventWire,
    MEMORY_BACKING_ANONYMOUS, MEMORY_BACKING_FILE, MEMORY_BACKING_MEMFD, MEMORY_BACKING_UNKNOWN,
    MEMORY_MAPPING_ANONYMOUS, MEMORY_OPERATION_MAPPING_CREATED,
    MEMORY_OPERATION_PROTECTION_CHANGED, MEMORY_PROTECTION_EXECUTE, MemoryEventWire,
    NETWORK_ADDRESS_FAMILY_IPV4, NETWORK_ADDRESS_FAMILY_IPV6, NETWORK_DIRECTION_INBOUND,
    NETWORK_DIRECTION_OUTBOUND, NETWORK_OUTCOME_FAILED, NETWORK_OUTCOME_SUCCEEDED,
    NETWORK_OUTCOME_UNKNOWN, NETWORK_PROTOCOL_TCP, NETWORK_PROTOCOL_UDP, NetworkEndpointWire,
    NetworkEventWire, NetworkFlowWire, PRIVILEGE_MECHANISM_SETRESUID, PRIVILEGE_MECHANISM_SETUID,
    PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV, PROCESS_ACCESS_MECHANISM_PTRACE, PreExecEventWire,
    PrivilegeEventWire, ProcMemWriteCandidateWire, ProcessAccessEventWire,
    SIGNAL_DELIVER_TRACEPOINT_LAYOUT_NATIVE64,
};

const SOCKET_TYPE_STREAM: u32 = 1;
const SOCKET_TYPE_DATAGRAM: u32 = 2;
const ADDRESS_FAMILY_IPV4: u32 = 2;
const ADDRESS_FAMILY_IPV6: u32 = 10;
const PROC_MEM_SYSCALL_WRITE: u8 = 1;
const PROC_MEM_SYSCALL_PWRITE64: u8 = 2;
/// Linux `execveat` flag selecting the descriptor itself for an empty path.
const AT_EMPTY_PATH: u64 = 0x1000;
/// Running kernel's supported `sched_process_fork` record layout.
///
/// User space must replace the zero default before loading the programs.
#[unsafe(no_mangle)]
static FORK_TRACEPOINT_LAYOUT: Global<u32> = Global::new(0);

/// Running kernel layout for fields consumed from `signal_deliver`.
///
/// User space validates the exported tracepoint format and replaces this
/// fail-closed zero default before loading the fault programs. Branches use
/// compile-time offsets so the verifier can prove every context access.
#[unsafe(no_mangle)]
static SIGNAL_DELIVER_TRACEPOINT_LAYOUT: Global<u32> = Global::new(0);

/// Integrated opt-in capture annotates the single lifecycle exec record.
/// Standalone memory collectors retain their dedicated proof-stream behavior.
#[unsafe(no_mangle)]
static MEMFD_EXECUTION_IN_PROCESS_STREAM: Global<u8> = Global::new(0);

/// Isolated pre-exec source experiment. The daemon never enables this path.
/// User space must validate the exec tracepoint's old_pid field before setting it.
#[unsafe(no_mangle)]
static PRE_EXEC_THREAD_RECOVERY_ENABLED: Global<u8> = Global::new(0);

/// Only the canonical lifecycle reader consumes fork records. Other users of
/// the shared fork identity map must not fill an unread process ring.
#[unsafe(no_mangle)]
static FORK_EVENTS_ENABLED: Global<u8> = Global::new(0);

/// Network controls replaced by user space before programs are loaded.
///
/// Defaults preserve the standalone collector's complete observation policy.
/// The daemon overrides every value from its validated configuration so a
/// disabled direction, protocol, or failed-attempt class is rejected before a
/// record reaches the network ring.
#[unsafe(no_mangle)]
static NETWORK_CAPTURE_INBOUND: Global<u8> = Global::new(1);

#[unsafe(no_mangle)]
static NETWORK_CAPTURE_OUTBOUND: Global<u8> = Global::new(1);

#[unsafe(no_mangle)]
static NETWORK_CAPTURE_TCP: Global<u8> = Global::new(1);

#[unsafe(no_mangle)]
static NETWORK_CAPTURE_UDP: Global<u8> = Global::new(1);

#[unsafe(no_mangle)]
static NETWORK_CAPTURE_FAILED_ATTEMPTS: Global<u8> = Global::new(1);

/// Repeated sends to one process/socket/destination are sampled at this cadence.
#[unsafe(no_mangle)]
static UDP_SEND_DEDUP_WINDOW_NS: Global<u64> = Global::new(30_000_000_000);

/// A bounded shared queue for process execution and exit records.
///
/// A full queue drops the new record instead of blocking kernel execution.
#[map]
static PROCESS_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU count of process records rejected by a full ring buffer.
///
/// Per-CPU storage avoids contended atomic updates in tracepoint context. User
/// space sums index zero across all possible CPUs when reporting health.
#[map]
static PROCESS_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Pre-exec attempts that could not retain exact fork-time identity.
/// This map is relevant only when the opt-in pre-exec hooks are attached.
#[map]
static PRE_EXEC_ATTRIBUTION_LOSSES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// A bounded queue dedicated to process-associated network observations.
///
/// Keeping this separate from process lifecycle telemetry makes pressure and
/// loss attributable to the collector that caused it. A full queue never
/// blocks or rejects the application network operation.
#[map]
static NETWORK_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU count of network records rejected by a full ring buffer.
#[map]
static NETWORK_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU count of socket observations whose completion context was degraded.
///
/// This is distinct from ring-buffer loss: it covers failures to retain the
/// kernel correlation state needed to publish a completed TCP observation.
#[map]
static NETWORK_CORRELATION_FAILURES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Bounded executable-memory and process-access observations.
///
/// Process-access bursts can require several userspace enrichment reads per
/// record. The larger ring absorbs that drain-time difference without ever
/// blocking the observed application operation.
#[map]
static MEMORY_EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Per-CPU count of memory records rejected by a full ring buffer.
#[map]
static MEMORY_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU count of memory state that could not be retained or correlated.
#[map]
static MEMORY_CORRELATION_FAILURES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Confirmed selected real- or effective-UID credential transitions.
#[map]
static PRIVILEGE_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU count of privilege records rejected by a full ring buffer.
#[map]
static PRIVILEGE_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU count of privilege syscall entries that could not be correlated.
#[map]
static PRIVILEGE_CORRELATION_FAILURES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU count of successful transitions lacking fork-time identity.
#[map]
static PRIVILEGE_ATTRIBUTION_LOSSES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Cgroup subtree selected by user space for network collection.
///
/// The accepted-socket fexit hook is global, unlike the cgroup sockops hook.
/// Keeping the selected subtree here lets the fexit program count a missing
/// socket-local correlation record only for accepts that are actually in
/// scope, without charging unrelated host activity to this collector.
#[map]
static NETWORK_CGROUPS: CgroupArray = CgroupArray::with_max_entries(1, 0);

/// TCP attempts awaiting a completion callback, keyed by kernel socket cookie.
///
/// The cookie is available in both cgroup socket-address and socket-operations
/// contexts. It lets the completion hook recover the initiating identity
/// without attributing the event to whichever task happens to run the kernel
/// callback. The LRU limit bounds memory if a callback is missed.
#[map]
static PENDING_TCP_CONNECTS: LruHashMap<u64, PendingTcpConnect> =
    LruHashMap::with_max_entries(16_384, 0);

/// Most recent emitted unconnected UDP send per process/socket/destination.
///
/// The LRU limit bounds kernel memory under destination churn. Failure to
/// retain a key only disables suppression for that flow; it never blocks or
/// hides the first observation.
#[map]
static RECENT_UDP_SENDS: LruHashMap<UdpSendDedupKey, u64> = LruHashMap::with_max_entries(16_384, 0);

/// Inbound tuple retained on a fully created passive TCP child socket.
///
/// Storage is created only after the kernel has established the child. It is
/// deliberately not cloned from the listener: allocation failure therefore
/// loses telemetry rather than causing the application connection to fail.
#[btf_map]
static PENDING_INBOUND_CONNECTIONS: SocketStorage<PendingInboundConnection> = SocketStorage::new();

/// Per-socket state from successful TCP establishment/accept to close.
/// Kernel socket storage is freed with the socket, including missed closes.
#[btf_map]
static NETWORK_FLOW_STATES: SocketStorage<NetworkFlowState> = SocketStorage::new();

/// Recently observed process identities and lineage.
///
/// The bounded LRU map prevents unbounded kernel memory use. Missing entries
/// are represented as unavailable rather than guessed in user space.
#[map]
static PROCESS_STATES: LruHashMap<u32, ProcessState> = LruHashMap::with_max_entries(65_536, 0);

/// Synchronous scalar boundary shared with the explicit GPL metadata source.
#[map]
static BIRTH_CTX: PerCpuArray<KernelLifecycleContext> = PerCpuArray::with_max_entries(1, 0);
#[map]
static BIRTH_SYS_CTX: PerCpuArray<KernelBirthSyscallContext> = PerCpuArray::with_max_entries(1,0);

/// Immutable attachment selection. Exact mode never accepts legacy map values.
#[unsafe(no_mangle)]
static BIRTH_MODE_ENABLED: Global<u8> = Global::new(0);

/// One non-leader exec attempt's fork-time state, retained across de_thread.
/// Numeric-PID reuse clears the slot at fork; failed exec clears it at return.
#[map]
static PENDING_THREAD_EXECS: LruHashMap<u32, PendingThreadExec> =
    LruHashMap::with_max_entries(4096, 0);

/// Latest selected default-disposition signal delivered to each process.
///
/// `do_exit` consumes this bounded record only when the signal, leader, and
/// fork-time generation all agree with the final kernel exit status.
#[map]
static PENDING_PROCESS_FAULTS: LruHashMap<u32, PendingProcessFault> =
    LruHashMap::with_max_entries(65_536, 0);

/// `mmap` and `mprotect` entries awaiting their syscall result.
///
/// The key is the full PID/TID pair, so concurrent threads cannot overwrite
/// one another. LRU eviction loses telemetry only and never affects the call.
#[map]
static PENDING_MEMORY_OPERATIONS: LruHashMap<u64, PendingMemoryOperation> =
    LruHashMap::with_max_entries(16_384, 0);

/// Selected credential-syscall entries awaiting a successful result.
#[map]
static PENDING_PRIVILEGE_OPERATIONS: LruHashMap<u64, PendingPrivilegeOperation> =
    LruHashMap::with_max_entries(16_384, 0);

/// Effective identities confirmed by successful credential syscalls.
///
/// The generation in each value prevents PID reuse from carrying state into a
/// different process. Entries are also removed at exec and leader exit because
/// either boundary can invalidate the modeled credential state.
#[map]
static CONFIRMED_EFFECTIVE_UIDS: LruHashMap<u64, ConfirmedEffectiveUid> =
    LruHashMap::with_max_entries(65_536, 0);

/// Cross-process access calls awaiting their syscall result.
///
/// Only primitive identities, mechanism, and optional numeric request are
/// retained. Pointer arguments, iovecs, register values, and target memory
/// never enter this map.
#[map]
static PENDING_PROCESS_ACCESS_OPERATIONS: LruHashMap<u64, PendingProcessAccessOperation> =
    LruHashMap::with_max_entries(16_384, 0);

/// Ordinary writes awaiting confirmation by the proc-memory file operation.
///
/// This host-global map is deliberately bounded. It contains only an actor
/// generation, descriptor, syscall discriminator, and confirmation bit; no
/// user pointer, file offset, byte count, or data enters kernel telemetry.
#[map]
static PENDING_PROC_MEM_WRITES: LruHashMap<u64, PendingProcMemWrite> =
    LruHashMap::with_max_entries(16_384, 0);

/// Threads currently inside `memfd_create`, keyed by the complete PID/TID.
///
/// The marker prevents a failed syscall or an unrelated syscall exit from
/// creating descriptor state. The LRU bound turns pressure into missing
/// telemetry and never changes the application's syscall result.
#[map]
static PENDING_MEMFD_CREATES: LruHashMap<u64, u8> = LruHashMap::with_max_entries(16_384, 0);

/// Latest successful memory-file descriptor for each process generation.
///
/// Keeping one descriptor deliberately favors bounded, high-confidence
/// correlation. Concurrent or older descriptors may be missed; they are never
/// guessed. A matching close, exec, or leader exit invalidates the state.
#[map]
static TRACKED_MEMFD_DESCRIPTORS: LruHashMap<u32, TrackedMemfdDescriptor> =
    LruHashMap::with_max_entries(65_536, 0);

/// Memfd-backed executable replacements awaiting post-success confirmation.
///
/// `sched_process_exec` is the success boundary. A syscall-exit hook removes
/// failed attempts, while exec and leader exit bound any retained state.
#[map]
static PENDING_MEMFD_EXECUTIONS: LruHashMap<u32, PendingMemfdExecution> =
    LruHashMap::with_max_entries(65_536, 0);

/// Most recently observed exact memory range for each process generation.
///
/// Retaining only one range per process is deliberately conservative: any
/// later successful mapping or protection operation replaces it. This allows
/// an exact immediate W-to-X correlation without constructing an incomplete
/// VMA graph or risking unbounded kernel state.
#[map]
static TRACKED_MEMORY_RANGES: LruHashMap<u32, TrackedMemoryRange> =
    LruHashMap::with_max_entries(65_536, 0);

/// Fork-time identity and parent reference retained for one live process.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcessState {
    start_time_ns: u64,
    parent_start_time_ns: u64,
    parent_pid: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PendingThreadExec {
    state: ProcessState,
    attempt_time_ns: u64,
    tid: u32,
    ambiguous: u32,
}

/// Signal-delivery metadata awaiting a matching terminal `do_exit` call.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingProcessFault {
    start_time_ns: u64,
    signal: u32,
    signal_code: i32,
}

/// Primitive syscall arguments retained until a successful return is known.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingMemoryOperation {
    address: u64,
    length: u64,
    mapping_flags: u64,
    mapping_file_descriptor: i64,
    protection_flags: u32,
    operation: u8,
    backing: u8,
    reserved: [u8; 2],
}

/// Credential request and prior confirmed state retained across one syscall.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingPrivilegeOperation {
    process_start_time_ns: u64,
    requesting_uid: u32,
    requesting_gid: u32,
    requested_real_uid: u32,
    requested_effective_uid: u32,
    _requested_saved_uid: u32,
    requesting_effective_uid: u32,
    requesting_effective_uid_valid: u8,
    mechanism: u8,
    reserved: [u8; 2],
}

/// One effective identity proven by a successful credential syscall.
#[repr(C)]
#[derive(Clone, Copy)]
struct ConfirmedEffectiveUid {
    process_start_time_ns: u64,
    effective_uid: u32,
    reserved: u32,
}

/// One fully identified cross-process access call awaiting completion.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingProcessAccessOperation {
    actor_start_time_ns: u64,
    target_start_time_ns: u64,
    target_pid: u32,
    request: u32,
    mechanism: u8,
    reserved: [u8; 3],
}

/// One write-family syscall awaiting exact file-operation confirmation.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingProcMemWrite {
    actor_start_time_ns: u64,
    file_descriptor: i32,
    syscall: u8,
    confirmed: u8,
    reserved: [u8; 2],
}

/// One exact successful range state associated with a process generation.
#[repr(C)]
#[derive(Clone, Copy)]
struct TrackedMemoryRange {
    process_start_time_ns: u64,
    address: u64,
    length: u64,
    protection_flags: u32,
    reserved: u32,
}

/// One successful `memfd_create` result bound to a process generation.
#[repr(C)]
#[derive(Clone, Copy)]
struct TrackedMemfdDescriptor {
    process_start_time_ns: u64,
    file_descriptor: i32,
    reserved: u32,
}

/// One same-generation memfd execution candidate awaiting successful exec.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingMemfdExecution {
    process_start_time_ns: u64,
    file_descriptor: i32,
    mechanism: u8,
    reserved: [u8; 3],
}

/// Initiating process identity retained until one TCP result is observed.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingTcpConnect {
    process_start_time_ns: u64,
    destination: NetworkEndpointWire,
    pid: u32,
    tid: u32,
    address_family: u8,
    reserved: [u8; 7],
}

/// Fully initialized key for bounded unconnected-UDP duplicate suppression.
#[repr(C)]
#[derive(Clone, Copy)]
struct UdpSendDedupKey {
    socket_cookie: u64,
    process_start_time_ns: u64,
    destination: NetworkEndpointWire,
    pid: u32,
    address_family: u8,
    reserved: [u8; 3],
}

/// Packet-flow tuple retained between passive establishment and `accept()`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingInboundConnection {
    source: NetworkEndpointWire,
    destination: NetworkEndpointWire,
    address_family: u8,
    reserved: [u8; 7],
}

/// The original process identity must survive a close callback in another task.
#[repr(C)]
#[derive(Clone, Copy)]
struct NetworkFlowState {
    started_ns: u64,
    process_start_time_ns: u64,
    source: NetworkEndpointWire,
    destination: NetworkEndpointWire,
    pid: u32,
    tid: u32,
    address_family: u8,
    direction: u8,
    reserved: [u8; 6],
}

/// BTF map declaration for ordinary socket-local storage.
///
/// Aya's current `SkStorage` wrapper accepts only socket-address contexts. This
/// definition allows the sockops and fexit programs to share the same map.
#[repr(C)]
struct SocketStorage<T> {
    r#type: *const [i32; bpf_map_type::BPF_MAP_TYPE_SK_STORAGE as usize],
    key: *const i32,
    value: *const T,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: These pointers are BTF map-definition metadata patched by the loader
// and never dereferenced as Rust memory. Kernel helpers access the loaded map.
unsafe impl<T> Sync for SocketStorage<T> {}

impl<T> SocketStorage<T> {
    const fn new() -> Self {
        Self {
            r#type: core::ptr::null(),
            key: core::ptr::null(),
            value: core::ptr::null(),
            max_entries: core::ptr::null(),
            map_flags: core::ptr::null(),
        }
    }

    #[inline(always)]
    const fn as_ptr(&self) -> *mut c_void {
        core::ptr::from_ref(self).cast_mut().cast()
    }
}

/// IPv4 fields copied from the verifier-owned socket-address context.
///
/// IPv4 and IPv6 snapshots must remain separate: the kernel rejects access to
/// an IPv6 address field from a `connect4` program and vice versa.
#[derive(Clone, Copy)]
struct SocketAddressV4Snapshot {
    user_ip4: u32,
    user_port: u32,
    socket_type: u32,
    protocol: u32,
}

/// IPv6 fields copied from the verifier-owned socket-address context.
#[derive(Clone, Copy)]
struct SocketAddressV6Snapshot {
    user_ip6: [u32; 4],
    user_port: u32,
    socket_type: u32,
    protocol: u32,
}

/// IPv4 tuple copied through direct loads from a sockops context.
///
/// Keeping this snapshot family-specific prevents LLVM from retaining an
/// incremented context pointer across endpoint construction, which strict
/// kernels reject even when the eventual field offset is valid.
#[derive(Clone, Copy)]
struct SockOpsV4Snapshot {
    remote_ip4: u32,
    local_ip4: u32,
    remote_port: u32,
    local_port: u32,
}

/// IPv6 counterpart to `SockOpsV4Snapshot`.
#[derive(Clone, Copy)]
struct SockOpsV6Snapshot {
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
}

/// Records lineage at the kernel's process-fork tracepoint.
#[tracepoint]
pub fn darkaegis_sched_process_fork(ctx: TracePointContext) -> u32 {
    let _result = capture_fork(&ctx);
    0
}

/// Handles the kernel's post-exec scheduling tracepoint.
#[tracepoint]
pub fn darkaegis_sched_process_exec(ctx: TracePointContext) -> u32 {
    let _result = capture_exec(&ctx);
    0
}

/// Records a thread-group leader exit; this can precede the group's final exit.
#[tracepoint]
pub fn darkaegis_sched_process_exit(_ctx: TracePointContext) -> u32 {
    let _result = capture_exit(None, false);
    0
}

/// Source-only final thread-group exit; the attaching loader validates the
/// `group_dead` byte before this program is enabled.
#[tracepoint]
pub fn darkaegis_pre_exec_group_exit(ctx: TracePointContext) -> u32 {
    if read_tracepoint_u8(&ctx, 32) == 1 {
        let _result = capture_exit(None, true);
    }
    0
}

/// Retains selected default-disposition signal metadata until termination.
#[tracepoint]
pub fn darkaegis_signal_deliver(ctx: TracePointContext) -> u32 {
    let _result = capture_signal_delivery(&ctx);
    0
}

/// Records a leader's raw exit code from the typed kernel function boundary;
/// a non-leader may still keep the group alive.
#[fentry(function = "do_exit")]
pub fn darkaegis_do_exit(ctx: FEntryContext) -> u32 {
    // The loader resolves this program against kernel BTF for
    // `do_exit(long code)` before attachment, so argument zero is a signed
    // machine-word exit status.
    let exit_code: i64 = ctx.arg(0);
    let _result = capture_exit(Some(exit_code as u32), false);
    0
}

/// Retains pre-call identity for one direct `setuid` request.
#[tracepoint]
pub fn darkaegis_sys_enter_setuid(ctx: TracePointContext) -> u32 {
    let _result = capture_setuid_enter(&ctx);
    0
}

/// Emits only a successful `setuid` that changed the real UID.
#[tracepoint]
pub fn darkaegis_sys_exit_setuid(ctx: TracePointContext) -> u32 {
    let _result = capture_privilege_exit(&ctx, PRIVILEGE_MECHANISM_SETUID);
    0
}

/// Retains selected identity fields for one direct `setresuid` request.
#[tracepoint]
pub fn darkaegis_sys_enter_setresuid(ctx: TracePointContext) -> u32 {
    let _result = capture_setresuid_enter(&ctx);
    0
}

/// Emits a successful selected `setresuid` identity transition.
#[tracepoint]
pub fn darkaegis_sys_exit_setresuid(ctx: TracePointContext) -> u32 {
    let _result = capture_privilege_exit(&ctx, PRIVILEGE_MECHANISM_SETRESUID);
    0
}

/// Invalidates pre-exec memory state without emitting a process event.
#[tracepoint]
pub fn darkaegis_memory_sched_process_exec(_ctx: TracePointContext) -> u32 {
    if MEMFD_EXECUTION_IN_PROCESS_STREAM.load() == 0 {
        let _result = capture_memfd_execution_success();
    }
    clear_memory_state_for_current_process(false);
    0
}

/// Bounds memory state and process identity after a leader exits.
#[tracepoint]
pub fn darkaegis_memory_sched_process_exit(_ctx: TracePointContext) -> u32 {
    clear_memory_state_for_current_process(true);
    0
}

/// Retains `mmap` arguments until the syscall result is known.
#[tracepoint]
pub fn darkaegis_sys_enter_mmap(ctx: TracePointContext) -> u32 {
    let _result = capture_memory_enter(&ctx, MEMORY_OPERATION_MAPPING_CREATED);
    0
}

/// Emits only a successfully created executable mapping.
#[tracepoint]
pub fn darkaegis_sys_exit_mmap(ctx: TracePointContext) -> u32 {
    let _result = capture_memory_exit(&ctx, MEMORY_OPERATION_MAPPING_CREATED);
    0
}

/// Retains `mprotect` arguments until the syscall result is known.
#[tracepoint]
pub fn darkaegis_sys_enter_mprotect(ctx: TracePointContext) -> u32 {
    let _result = capture_memory_enter(&ctx, MEMORY_OPERATION_PROTECTION_CHANGED);
    0
}

/// Emits only a successful executable protection change.
#[tracepoint]
pub fn darkaegis_sys_exit_mprotect(ctx: TracePointContext) -> u32 {
    let _result = capture_memory_exit(&ctx, MEMORY_OPERATION_PROTECTION_CHANGED);
    0
}

/// Retains only identified cross-process `ptrace` requests until completion.
#[tracepoint]
pub fn darkaegis_sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let _result = capture_ptrace_enter(&ctx);
    0
}

/// Emits an identified cross-process `ptrace` operation only after success.
#[tracepoint]
pub fn darkaegis_sys_exit_ptrace(ctx: TracePointContext) -> u32 {
    let _result = capture_ptrace_exit(&ctx);
    0
}

/// Retains only identified cross-process `process_vm_writev` calls.
#[tracepoint]
pub fn darkaegis_sys_enter_process_vm_writev(ctx: TracePointContext) -> u32 {
    let _result = capture_process_vm_writev_enter(&ctx);
    0
}

/// Emits `process_vm_writev` only after at least one byte was written.
#[tracepoint]
pub fn darkaegis_sys_exit_process_vm_writev(ctx: TracePointContext) -> u32 {
    let _result = capture_process_vm_writev_exit(&ctx);
    0
}

/// Retains the descriptor of an ordinary write until its result is known.
#[tracepoint]
pub fn darkaegis_sys_enter_write(ctx: TracePointContext) -> u32 {
    let _result = capture_proc_mem_write_enter(&ctx, PROC_MEM_SYSCALL_WRITE);
    0
}

/// Emits only a positive-byte write confirmed by the proc-memory operation.
#[tracepoint]
pub fn darkaegis_sys_exit_write(ctx: TracePointContext) -> u32 {
    let _result = capture_proc_mem_write_exit(&ctx, PROC_MEM_SYSCALL_WRITE);
    0
}

/// Retains the descriptor of a positioned write until its result is known.
#[tracepoint]
pub fn darkaegis_sys_enter_pwrite64(ctx: TracePointContext) -> u32 {
    let _result = capture_proc_mem_write_enter(&ctx, PROC_MEM_SYSCALL_PWRITE64);
    0
}

/// Emits only a positive-byte positioned write confirmed as proc-memory.
#[tracepoint]
pub fn darkaegis_sys_exit_pwrite64(ctx: TracePointContext) -> u32 {
    let _result = capture_proc_mem_write_exit(&ctx, PROC_MEM_SYSCALL_PWRITE64);
    0
}

/// Confirms that the current write-family syscall reached `/proc/*/mem`.
///
/// `mem_write` is the proc-memory file operation. This hook deliberately does
/// not read any of its file, buffer, count, or position arguments. It changes
/// only the bounded pending record for the current thread.
#[fentry(function = "mem_write")]
pub fn darkaegis_proc_mem_write(_ctx: FEntryContext) -> u32 {
    let _result = confirm_proc_mem_write();
    0
}

/// Marks a thread as entering `memfd_create` until its signed result is known.
#[tracepoint]
pub fn darkaegis_sys_enter_memfd_create(_ctx: TracePointContext) -> u32 {
    let _result = capture_memfd_create_enter();
    0
}

/// Retains the latest successfully created memory-file descriptor.
#[tracepoint]
pub fn darkaegis_sys_exit_memfd_create(ctx: TracePointContext) -> u32 {
    let _result = capture_memfd_create_exit(&ctx);
    0
}

/// Conservatively invalidates a tracked descriptor when `close` is attempted.
#[tracepoint]
pub fn darkaegis_sys_enter_close(ctx: TracePointContext) -> u32 {
    let _result = capture_close(&ctx);
    0
}

/// Retains a direct-fd memfd execution candidate until success is confirmed.
#[tracepoint]
pub fn darkaegis_sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let _result = capture_execveat_enter(&ctx);
    0
}

/// Removes an `execveat` candidate when the syscall returns without exec.
#[tracepoint]
pub fn darkaegis_sys_exit_execveat(_ctx: TracePointContext) -> u32 {
    clear_pending_memfd_execution();
    0
}

/// Retains a bounded path-based execution candidate for a process with a memfd.
#[tracepoint]
pub fn darkaegis_sys_enter_execve(_ctx: TracePointContext) -> u32 {
    let _result = capture_execve_enter();
    0
}

/// Optional metadata-only pre-exec observation; never a success signal.
#[tracepoint]
pub fn darkaegis_pre_execve(_ctx: TracePointContext) -> u32 {
    let _result = capture_pre_exec(false);
    0
}

/// Optional `execveat` counterpart; no pathname or descriptor is copied.
#[tracepoint]
pub fn darkaegis_pre_execveat(_ctx: TracePointContext) -> u32 {
    let _result = capture_pre_exec(true);
    0
}

/// x86_64-only, isolated alternate entry source for the pre-exec study.
/// The source loader refuses other architectures and never attaches this
/// program alongside the typed exec-entry programs.
#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn darkaegis_pre_exec_raw_sys_enter(ctx: RawTracePointContext) -> u32 {
    let syscall_id: i64 = ctx.arg(1);
    let result = match syscall_id {
        59 => capture_pre_exec(false),
        322 => capture_pre_exec(true),
        _ => Ok(()),
    };
    let _ = result;
    0
}

/// A failed exec returns to its original thread; a successful exec does not.
#[tracepoint]
pub fn darkaegis_pre_execve_exit(_ctx: TracePointContext) -> u32 {
    clear_pending_thread_exec_on_return();
    0
}

/// `execveat` has the same failure-return boundary as `execve`.
#[tracepoint]
pub fn darkaegis_pre_execveat_exit(_ctx: TracePointContext) -> u32 {
    clear_pending_thread_exec_on_return();
    0
}

/// Removes an `execve` candidate when the syscall returns without exec.
#[tracepoint]
pub fn darkaegis_sys_exit_execve(_ctx: TracePointContext) -> u32 {
    clear_pending_memfd_execution();
    0
}

/// Observes an outbound IPv4 TCP or connected-UDP attempt without enforcing it.
#[cgroup_sock_addr(connect4)]
pub fn darkaegis_connect4(ctx: SockAddrContext) -> i32 {
    let _capture_result = capture_outbound_connect4(&ctx);
    // Cgroup socket-address programs use one to allow the operation. Telemetry
    // failure must never turn DarkAegis into an accidental network blocker.
    1
}

/// Observes an outbound IPv6 TCP or connected-UDP attempt without enforcing it.
#[cgroup_sock_addr(connect6)]
pub fn darkaegis_connect6(ctx: SockAddrContext) -> i32 {
    let _capture_result = capture_outbound_connect6(&ctx);
    1
}

/// Observes an IPv4 send on an unconnected UDP socket.
#[cgroup_sock_addr(sendmsg4)]
pub fn darkaegis_udp_sendmsg4(ctx: SockAddrContext) -> i32 {
    let _capture_result = capture_udp_sendmsg4(&ctx);
    // The sendmsg hook is observation-only. Telemetry and deduplication
    // failures must not reject the application's datagram.
    1
}

/// Observes an IPv6 send on an unconnected UDP socket.
#[cgroup_sock_addr(sendmsg6)]
pub fn darkaegis_udp_sendmsg6(ctx: SockAddrContext) -> i32 {
    let _capture_result = capture_udp_sendmsg6(&ctx);
    1
}

/// Correlates an outbound TCP socket with its success or failure callback.
#[sock_ops]
pub fn darkaegis_tcp_sockops(ctx: SockOpsContext) -> u32 {
    let _capture_result = capture_sockops(&ctx);
    // This program observes state only; zero is the neutral sockops reply.
    0
}

/// Emits an inbound TCP event in the context of the task returning from accept.
///
/// The current `inet_csk_accept(struct sock *, struct proto_accept_arg *)`
/// prototype has two arguments, so its return value is the third BTF tracing
/// slot. If a future kernel changes that signature, BTF/verifier validation
/// must reject this program rather than permit guessed process attribution.
#[fexit(function = "inet_csk_accept")]
pub fn darkaegis_inet_csk_accept(ctx: FExitContext) -> i32 {
    let _capture_result = capture_accepted_tcp(&ctx);
    0
}

fn capture_pre_exec(execveat: bool) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    let Some(state) = process_state(pid) else {
        record_pre_exec_attribution_loss();
        return Ok(());
    };
    let command = match bpf_get_current_comm() {
        Ok(command) if command[0] != 0 => Some(command),
        Ok(_) | Err(_) => {
            record_pre_exec_attribution_loss();
            None
        }
    };
    let uid_gid = bpf_get_current_uid_gid();
    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    if tid != pid && PRE_EXEC_THREAD_RECOVERY_ENABLED.load() != 0 {
        let next = match pending_thread_exec(pid) {
            Some(previous) if previous.state.start_time_ns == state.start_time_ns => {
                PendingThreadExec {
                    ambiguous: 1,
                    ..previous
                }
            }
            _ => PendingThreadExec {
                state,
                attempt_time_ns: timestamp_ns,
                tid,
                ambiguous: 0,
            },
        };
        if PENDING_THREAD_EXECS.insert(pid, next, 0).is_err() {
            record_pre_exec_attribution_loss();
        }
    }
    // SAFETY: This argument-free helper returns the task's scalar cgroup ID.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let event = PreExecEventWire::new(
        timestamp_ns,
        state.start_time_ns,
        state.parent_start_time_ns,
        cgroup_id,
        pid,
        tid,
        state.parent_pid,
        uid_gid as u32,
        (uid_gid >> 32) as u32,
        execveat,
        command,
    );
    let result = PROCESS_EVENTS.output::<PreExecEventWire>(&event, 0);
    if result.is_err() {
        record_process_event_drop();
    }
    result
}

fn capture_exec(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let command = bpf_get_current_comm()?;

    // SAFETY: This argument-free helper reads the kernel's monotonic clock and
    // returns a scalar value; no caller-owned memory is dereferenced.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    // SAFETY: The helper has no pointer arguments and returns the current task's
    // cgroup identifier as a scalar value.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let pid = (pid_tgid >> 32) as u32;
    // Executable set-ID metadata can change effective credentials without a
    // credential syscall, so a pre-exec modeled value must not survive.
    let _remove_effective_uid_result = CONFIRMED_EFFECTIVE_UIDS.remove(pid_tgid);
    let state = match process_state(pid) {
        Some(state) => Some(state),
        None if PRE_EXEC_THREAD_RECOVERY_ENABLED.load() != 0 => {
            recover_thread_exec_state(ctx, pid, timestamp_ns)
        }
        None => None,
    };
    if PRE_EXEC_THREAD_RECOVERY_ENABLED.load() != 0 {
        let _remove_pending_result = PENDING_THREAD_EXECS.remove(pid);
    }
    let parent_pid = state.and_then(|value| (value.parent_pid != 0).then_some(value.parent_pid));

    let event = ExecEventWire::new(
        timestamp_ns,
        pid,
        pid_tgid as u32,
        parent_pid,
        state.map(|value| value.start_time_ns),
        state.and_then(|value| {
            (value.parent_start_time_ns != 0).then_some(value.parent_start_time_ns)
        }),
        uid_gid as u32,
        (uid_gid >> 32) as u32,
        cgroup_id,
        command,
    );

    emit_exec(event, pid, state, None)
}

#[inline(always)]
fn emit_exec(event: ExecEventWire, pid: u32, state: Option<ProcessState>, birth: Option<KernelLifecycleContext>) -> Result<(), i32> {
    let command = event.command;
    let event = if MEMFD_EXECUTION_IN_PROCESS_STREAM.load() != 0 {
        match take_memfd_execution_mechanism(pid, state, &command) {
            Some(EXECUTION_MECHANISM_EXECVE) => event.with_memfd_execve(),
            Some(EXECUTION_MECHANISM_EXECVEAT) => event.with_memfd_execveat(),
            _ => event,
        }
    } else {
        event
    };
    let output_result = match birth {
        Some(birth) => {
            let event = BirthExecEventWire::new(event.with_kernel_exec_proof(birth.start_time_ns,birth.self_exec_id),
                birth.inode,birth.device_major,birth.device_minor);
            PROCESS_EVENTS.output::<BirthExecEventWire>(&event, 0)
        },
        None => PROCESS_EVENTS.output::<ExecEventWire>(&event, 0),
    };
    if output_result.is_err() {
        record_process_event_drop();
    }
    output_result
}

/// Tail-call targets are loaded, never attached independently. The source
/// writes BIRTH_CTX and calls them synchronously on the same CPU.
#[raw_tracepoint]
pub fn darkaegis_birth_fork(_ctx: RawTracePointContext) -> u32 {
    if capture_birth_fork().is_err() { record_process_event_drop(); }
    0
}

#[raw_tracepoint]
pub fn darkaegis_birth_exec(_ctx: RawTracePointContext) -> u32 {
    if capture_birth_exec().is_err() { record_process_event_drop(); }
    0
}

#[raw_tracepoint]
pub fn darkaegis_birth_exit(_ctx: RawTracePointContext) -> u32 {
    if capture_birth_exit().is_err() { record_process_event_drop(); }
    0
}

#[raw_tracepoint]
pub fn darkaegis_birth_sys_enter(_ctx:RawTracePointContext)->u32 {
    if capture_birth_syscall(1).is_err(){record_memory_correlation_failure();}
    0
}
#[raw_tracepoint]
pub fn darkaegis_birth_sys_exit(_ctx:RawTracePointContext)->u32 {
    if capture_birth_syscall(2).is_err(){record_memory_correlation_failure();}
    0
}
#[inline(always)]
fn capture_birth_syscall(kind:u32)->Result<(),i32> {
    if BIRTH_MODE_ENABLED.load()==0 {return Err(-22);}
    if MEMFD_EXECUTION_IN_PROCESS_STREAM.load()==0 {return Ok(());}
    let pointer=BIRTH_SYS_CTX.get_ptr(0).ok_or(-22)?;
    // SAFETY: the synchronous GPL hook initialized every scalar in this
    // current-CPU value immediately before entering the Rust tail target.
    let value=unsafe {core::ptr::read_volatile(pointer)};
    if value.kind!=kind || value.pid_tgid!=bpf_get_current_pid_tgid(){return Err(-22);}
    match (kind,value.syscall) {
        (1,BIRTH_X86_64_NR_MEMFD_CREATE)=>capture_memfd_create_enter(),
        (1,3)=>capture_close_descriptor(value.arg0 as i64),
        (1,59)=>capture_execve_enter(),
        (1,322)=>capture_execveat_values(value.arg0 as i64,value.arg4),
        (2,BIRTH_X86_64_NR_MEMFD_CREATE)=>capture_memfd_create_result(value.result as i64),
        (2,59)|(2,322)=>{clear_pending_memfd_execution();Ok(())},
        _=>Err(-22),
    }
}

#[inline(always)]
fn birth_context(kind: u32) -> Result<KernelLifecycleContext,i32> {
    if BIRTH_MODE_ENABLED.load()==0 { return Err(-22); }
    let pointer = BIRTH_CTX.get_ptr(0).ok_or(-22)?;
    // SAFETY: This current-CPU value is written by the synchronous source hook
    // immediately before its tail call. Only initialized scalars are copied.
    let value=unsafe {core::ptr::read_volatile(pointer)};
    let current=bpf_get_current_pid_tgid();
    let expected=if kind==1 {(u64::from(value.parent_pid)<<32)|u64::from(value.parent_tid)} else {(u64::from(value.pid)<<32)|u64::from(value.tid)};
    if current!=expected || value.kind!=kind || value.reserved!=0 || value.pid==0 || value.tid==0 || value.start_time_ns==0 || value.timestamp_ns<value.start_time_ns ||
        process_state(value.pid).is_none_or(|state| state.start_time_ns!=value.start_time_ns) {return Err(-22);}
    Ok(value)
}

#[inline(always)]
fn capture_birth_fork() -> Result<(),i32> {
    let birth=birth_context(1)?;
    let child=(u64::from(birth.pid)<<32)|u64::from(birth.tid);
    if let Some(uid)=confirmed_effective_uid(bpf_get_current_pid_tgid(),birth.parent_start_time_ns) {
        let _result=CONFIRMED_EFFECTIVE_UIDS.insert(child,ConfirmedEffectiveUid {
            process_start_time_ns:birth.start_time_ns,effective_uid:uid,reserved:0},0);
    }
    // Thread births retain the group identity and do not invent another
    // process node in the canonical lifecycle.
    if birth.pid==birth.tid {
        let _result=PENDING_THREAD_EXECS.remove(birth.pid);
        if FORK_EVENTS_ENABLED.load()!=0 {
            let event=ForkEventWire::new(birth.timestamp_ns,birth.start_time_ns,
                birth.parent_start_time_ns,birth.parent_pid,birth.parent_tid,birth.pid);
            return PROCESS_EVENTS.output::<ForkEventWire>(&event,0);
        }
    }
    Ok(())
}

#[inline(always)]
fn capture_birth_exec() -> Result<(),i32> {
    let birth=birth_context(2)?;
    if birth.pid!=birth.tid || birth.self_exec_id==0 || birth.inode==0 { return Err(-22); }
    let uid_gid=bpf_get_current_uid_gid();
    let command=bpf_get_current_comm()?;
    let current=bpf_get_current_pid_tgid();
    let _result=CONFIRMED_EFFECTIVE_UIDS.remove(current);
    let _result=PENDING_THREAD_EXECS.remove(birth.pid);
    // SAFETY: The helper returns the current task's scalar cgroup ID.
    let cgroup=unsafe {bpf_get_current_cgroup_id()};
    let event=ExecEventWire::new(birth.timestamp_ns,birth.pid,birth.tid,
        (birth.parent_pid!=0).then_some(birth.parent_pid),Some(birth.start_time_ns),
        (birth.parent_start_time_ns!=0).then_some(birth.parent_start_time_ns),
        uid_gid as u32,(uid_gid>>32) as u32,cgroup,command);
    let result=emit_exec(event,birth.pid,process_state(birth.pid),Some(birth));
    // Consume memfd evidence before cleanup; no separate exec cleanup hook is
    // attached in this mode, so attachment ordering cannot erase the evidence.
    clear_memory_state_for_pid(birth.pid,false);
    result
}

#[inline(always)]
fn capture_birth_exit() -> Result<(),i32> {
    let birth=birth_context(3)?;
    let current=bpf_get_current_pid_tgid();
    let _result=CONFIRMED_EFFECTIVE_UIDS.remove(current);
    let _result=PENDING_MEMORY_OPERATIONS.remove(current);
    let _result=PENDING_PRIVILEGE_OPERATIONS.remove(current);
    let _result=PENDING_PROCESS_ACCESS_OPERATIONS.remove(current);
    let _result=PENDING_PROC_MEM_WRITES.remove(current);
    let _result=PENDING_MEMFD_CREATES.remove(current);
    if birth.flags&1==0 { return Ok(()); }
    let result=capture_exit(Some(birth.exit_code),true);
    clear_memory_state_for_pid(birth.pid,true);
    result
}

fn capture_fork(ctx: &TracePointContext) -> Result<(), i32> {
    let (parent_pid, child_pid) = match FORK_TRACEPOINT_LAYOUT.load() {
        FORK_TRACEPOINT_LAYOUT_DYNAMIC_COMMANDS => {
            // Dynamic parent/child command strings place the two pid_t fields
            // at offsets 12 and 20 in the exported tracepoint format.
            read_dynamic_fork_pids(ctx)
        }
        FORK_TRACEPOINT_LAYOUT_INLINE_COMMANDS => {
            // Inline 16-byte command strings place the pid_t fields at offsets
            // 24 and 44 in the exported tracepoint format.
            read_inline_fork_pids(ctx)
        }
        _ => return Err(-22),
    };

    if parent_pid == 0 || child_pid == 0 {
        return Ok(());
    }

    if PRE_EXEC_THREAD_RECOVERY_ENABLED.load() != 0 {
        // A new process must never inherit a prior numeric PID's attempt.
        let _remove_pending_result = PENDING_THREAD_EXECS.remove(child_pid);
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let start_time_ns = unsafe { bpf_ktime_get_ns() };
    let parent_start_time_ns = process_state(parent_pid).map_or(0, |state| state.start_time_ns);
    PROCESS_STATES.insert(
        child_pid,
        ProcessState {
            start_time_ns,
            parent_start_time_ns,
            parent_pid,
            reserved: 0,
        },
        0,
    )?;
    let parent_pid_tgid = bpf_get_current_pid_tgid();
    let child_pid_tgid = (u64::from(child_pid) << 32) | u64::from(child_pid);
    if let Some(parent_effective) = confirmed_effective_uid(parent_pid_tgid, parent_start_time_ns) {
        let _insert_result = CONFIRMED_EFFECTIVE_UIDS.insert(
            child_pid_tgid,
            ConfirmedEffectiveUid {
                process_start_time_ns: start_time_ns,
                effective_uid: parent_effective,
                reserved: 0,
            },
            0,
        );
    }
    if FORK_EVENTS_ENABLED.load() != 0 {
        let parent_tgid = (parent_pid_tgid >> 32) as u32;
        let parent_process_start =
            process_state(parent_tgid).map_or(0, |state| state.start_time_ns);
        let fork = ForkEventWire::new(
            start_time_ns,
            start_time_ns,
            parent_process_start,
            parent_tgid,
            parent_pid,
            child_pid,
        );
        if PROCESS_EVENTS.output::<ForkEventWire>(&fork, 0).is_err() {
            record_process_event_drop();
        }
    }
    Ok(())
}

#[inline(always)]
fn capture_signal_delivery(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || (pid != tid && BIRTH_MODE_ENABLED.load()==0) {
        return Ok(());
    }

    let (signal, signal_code, handler) = match SIGNAL_DELIVER_TRACEPOINT_LAYOUT.load() {
        SIGNAL_DELIVER_TRACEPOINT_LAYOUT_NATIVE64 => (
            read_tracepoint_u32(ctx, 8),
            read_tracepoint_u32(ctx, 16) as i32,
            read_tracepoint_u64(ctx, 24),
        ),
        _ => return Err(-22),
    };
    if !is_selected_fault_signal(signal) {
        return Ok(());
    }

    // A zero handler is Linux SIG_DFL. Caught or ignored signals cannot be
    // treated as terminal evidence even if their signal number is selected.
    if handler != 0 {
        return Ok(());
    }
    let Some(state) = process_state(pid) else {
        return Ok(());
    };
    PENDING_PROCESS_FAULTS.insert(
        pid,
        PendingProcessFault {
            start_time_ns: state.start_time_ns,
            signal,
            signal_code,
        },
        0,
    )
}

#[inline(always)]
fn capture_exit(exit_code: Option<u32>, final_group_only: bool) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;

    if pid == 0 || tid == 0 {
        return Ok(());
    }
    // Credential state is task-scoped, so clear it for every exiting thread.
    // The active process graph tracks thread groups and still emits only the
    // leader exit below.
    let _remove_effective_uid_result = CONFIRMED_EFFECTIVE_UIDS.remove(pid_tgid);
    if !final_group_only && pid != tid {
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let start_time_ns = process_state(pid).map(|state| state.start_time_ns);
    let mut event = match exit_code {
        Some(exit_code) => {
            ExitEventWire::new(timestamp_ns, pid, tid, start_time_ns).with_exit_code(exit_code)
        }
        None => ExitEventWire::new(timestamp_ns, pid, tid, start_time_ns),
    };
    if let (Some(exit_code), Some(start_time_ns), Some(pending)) =
        (exit_code, start_time_ns, pending_process_fault(pid))
        && pending.start_time_ns == start_time_ns
        && pending.signal == exit_code & 0x7f
    {
        event = event.with_signal_code(pending.signal_code);
    }
    let output_result = PROCESS_EVENTS.output::<ExitEventWire>(&event, 0);
    if output_result.is_err() {
        record_process_event_drop();
    }

    // Removal bounds live state and ensures a reused PID receives a new
    // fork-time identity. Ignore ENOENT for processes that predate attachment
    // or whose state was evicted by the bounded LRU map.
    let _remove_fault_result = PENDING_PROCESS_FAULTS.remove(pid);
    let _remove_result = PROCESS_STATES.remove(pid);
    output_result
}

#[inline(always)]
fn read_tracepoint_u8(ctx: &TracePointContext, offset: usize) -> u8 {
    // SAFETY: The isolated attaching loader confirms the group_dead byte at
    // this fixed offset in the exported sched_process_exit format.
    unsafe { core::ptr::read(ctx.as_ptr().cast::<u8>().add(offset)) }
}

#[inline(always)]
const fn is_selected_fault_signal(signal: u32) -> bool {
    matches!(signal, 4 | 5 | 6 | 7 | 8 | 11 | 31)
}

#[inline(always)]
fn capture_setuid_enter(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    let Some(state) = process_state(pid) else {
        record_privilege_attribution_loss();
        return Ok(());
    };
    let uid_gid = bpf_get_current_uid_gid();
    let requesting_effective_uid = confirmed_effective_uid(pid_tgid, state.start_time_ns);
    let requested_uid = read_tracepoint_u64(ctx, 16) as u32;
    let pending = PendingPrivilegeOperation {
        process_start_time_ns: state.start_time_ns,
        requesting_uid: uid_gid as u32,
        requesting_gid: (uid_gid >> 32) as u32,
        // The loader validates the native 64-bit syscall tracepoint layout.
        requested_real_uid: requested_uid,
        requested_effective_uid: requested_uid,
        _requested_saved_uid: requested_uid,
        requesting_effective_uid: requesting_effective_uid.unwrap_or(0),
        requesting_effective_uid_valid: requesting_effective_uid.is_some() as u8,
        mechanism: PRIVILEGE_MECHANISM_SETUID,
        reserved: [0; 2],
    };
    if PENDING_PRIVILEGE_OPERATIONS
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_privilege_correlation_failure();
    }
    Ok(())
}

#[inline(always)]
fn capture_setresuid_enter(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    let Some(state) = process_state(pid) else {
        record_privilege_attribution_loss();
        return Ok(());
    };
    let uid_gid = bpf_get_current_uid_gid();
    let requesting_effective_uid = confirmed_effective_uid(pid_tgid, state.start_time_ns);
    let pending = PendingPrivilegeOperation {
        process_start_time_ns: state.start_time_ns,
        requesting_uid: uid_gid as u32,
        requesting_gid: (uid_gid >> 32) as u32,
        // The loader validates the native 64-bit syscall tracepoint layout.
        requested_real_uid: read_tracepoint_u64(ctx, 16) as u32,
        requested_effective_uid: read_tracepoint_u64(ctx, 24) as u32,
        _requested_saved_uid: read_tracepoint_u64(ctx, 32) as u32,
        requesting_effective_uid: requesting_effective_uid.unwrap_or(0),
        requesting_effective_uid_valid: requesting_effective_uid.is_some() as u8,
        mechanism: PRIVILEGE_MECHANISM_SETRESUID,
        reserved: [0; 2],
    };
    if PENDING_PRIVILEGE_OPERATIONS
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_privilege_correlation_failure();
    }
    Ok(())
}

#[inline(always)]
fn capture_privilege_exit(ctx: &TracePointContext, expected_mechanism: u8) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(pending) = pending_privilege_operation(pid_tgid) else {
        return Ok(());
    };
    let _remove_result = PENDING_PRIVILEGE_OPERATIONS.remove(pid_tgid);
    if pending.mechanism != expected_mechanism {
        record_privilege_correlation_failure();
        return Ok(());
    }
    let result = read_tracepoint_u64(ctx, 16) as i64;
    if result != 0 {
        return Ok(());
    }

    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let Some(state) = process_state(pid) else {
        record_privilege_attribution_loss();
        return Ok(());
    };
    if state.start_time_ns != pending.process_start_time_ns {
        record_privilege_attribution_loss();
        return Ok(());
    }

    let uid_gid = bpf_get_current_uid_gid();
    let target_uid = uid_gid as u32;
    let target_gid = (uid_gid >> 32) as u32;
    let requesting_effective_uid =
        (pending.requesting_effective_uid_valid != 0).then_some(pending.requesting_effective_uid);
    let target_effective_uid = match pending.mechanism {
        PRIVILEGE_MECHANISM_SETUID => pending.requested_effective_uid,
        PRIVILEGE_MECHANISM_SETRESUID if pending.requested_effective_uid != u32::MAX => {
            pending.requested_effective_uid
        }
        _ => return Ok(()),
    };
    let _state_result = CONFIRMED_EFFECTIVE_UIDS.insert(
        pid_tgid,
        ConfirmedEffectiveUid {
            process_start_time_ns: state.start_time_ns,
            effective_uid: target_effective_uid,
            reserved: 0,
        },
        0,
    );

    let real_changed = target_uid != pending.requesting_uid;
    let effective_changed =
        requesting_effective_uid.is_some_and(|requesting| requesting != target_effective_uid);
    if !real_changed && !effective_changed {
        return Ok(());
    }
    if pending.mechanism == PRIVILEGE_MECHANISM_SETUID && !real_changed {
        return Ok(());
    }
    if pending.requested_real_uid != u32::MAX && target_uid != pending.requested_real_uid {
        record_privilege_correlation_failure();
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let event = match pending.mechanism {
        PRIVILEGE_MECHANISM_SETUID => {
            let event = PrivilegeEventWire::new_setuid(
                timestamp_ns,
                state.start_time_ns,
                pid,
                tid,
                pending.requesting_uid,
                pending.requesting_gid,
                target_uid,
                target_gid,
            );
            match requesting_effective_uid {
                Some(value) => event.with_requesting_effective_uid(value),
                None => event,
            }
        }
        PRIVILEGE_MECHANISM_SETRESUID => PrivilegeEventWire::new_setresuid(
            timestamp_ns,
            state.start_time_ns,
            pid,
            tid,
            pending.requesting_uid,
            pending.requesting_gid,
            target_uid,
            target_gid,
            requesting_effective_uid,
            target_effective_uid,
        ),
        _ => return Ok(()),
    };
    let output_result = PRIVILEGE_EVENTS.output::<PrivilegeEventWire>(&event, 0);
    if output_result.is_err() {
        record_privilege_event_drop();
    }
    output_result
}

#[inline(always)]
fn capture_memory_enter(ctx: &TracePointContext, operation: u8) -> Result<(), i32> {
    // The loader validates these offsets against the kernel-exported syscall
    // tracepoint formats before attaching. Both calls expose length at 24 and
    // protection at 32; mmap additionally exposes flags at 40 and fd at 48.
    let address = read_tracepoint_u64(ctx, 16);
    let length = read_tracepoint_u64(ctx, 24);
    let protection_flags = read_tracepoint_u64(ctx, 32) as u32;
    if length == 0 {
        return Ok(());
    }

    let (mapping_flags, mapping_file_descriptor, backing) =
        if operation == MEMORY_OPERATION_MAPPING_CREATED {
            let mapping_flags = read_tracepoint_u64(ctx, 40);
            let mapping_file_descriptor = read_tracepoint_u64(ctx, 48) as i64;
            let backing = if mapping_flags & MEMORY_MAPPING_ANONYMOUS != 0 {
                MEMORY_BACKING_ANONYMOUS
            } else {
                MEMORY_BACKING_FILE
            };
            (mapping_flags, mapping_file_descriptor, backing)
        } else if operation == MEMORY_OPERATION_PROTECTION_CHANGED {
            (0, -1, MEMORY_BACKING_UNKNOWN)
        } else {
            return Err(-22);
        };

    let pid_tgid = bpf_get_current_pid_tgid();
    if pid_tgid == 0 {
        return Ok(());
    }
    let pending = PendingMemoryOperation {
        address,
        length,
        mapping_flags,
        mapping_file_descriptor,
        protection_flags,
        operation,
        backing,
        reserved: [0; 2],
    };
    if PENDING_MEMORY_OPERATIONS
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn capture_memory_exit(ctx: &TracePointContext, expected_operation: u8) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(pending) = pending_memory_operation(pid_tgid) else {
        // A missing entry means capture began mid-call or bounded state was
        // evicted. Do not guess at the syscall arguments.
        return Ok(());
    };
    let _remove_result = PENDING_MEMORY_OPERATIONS.remove(pid_tgid);
    if pending.operation != expected_operation {
        record_memory_correlation_failure();
        return Err(-22);
    }

    // sys_exit tracepoints expose the signed long result at byte offset 16.
    let result = read_tracepoint_u64(ctx, 16) as i64;
    let address = if expected_operation == MEMORY_OPERATION_MAPPING_CREATED {
        if result < 0 {
            return Ok(());
        }
        result as u64
    } else {
        if result != 0 {
            return Ok(());
        }
        pending.address
    };

    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    let process_start_time_ns = process_state(pid).map(|state| state.start_time_ns);
    let backing = if pending.operation == MEMORY_OPERATION_MAPPING_CREATED
        && pending.backing == MEMORY_BACKING_FILE
        && pending.mapping_file_descriptor >= 0
        && pending.mapping_file_descriptor <= i32::MAX as i64
    {
        if let Some(start_time_ns) = process_start_time_ns {
            if tracked_memfd_descriptor_matches(
                pid,
                start_time_ns,
                pending.mapping_file_descriptor as i32,
            ) {
                MEMORY_BACKING_MEMFD
            } else {
                pending.backing
            }
        } else {
            pending.backing
        }
    } else {
        pending.backing
    };
    let previous_protection_flags = if pending.operation == MEMORY_OPERATION_PROTECTION_CHANGED {
        process_start_time_ns.and_then(|start_time_ns| {
            tracked_memory_range(pid).and_then(|tracked| {
                (tracked.process_start_time_ns == start_time_ns
                    && tracked.address == address
                    && tracked.length == pending.length)
                    .then_some(tracked.protection_flags)
            })
        })
    } else {
        None
    };

    // Track successful executable and non-executable states, but only with a
    // fork-time identity that prevents correlation across PID reuse.
    if let Some(start_time_ns) = process_start_time_ns {
        let tracked = TrackedMemoryRange {
            process_start_time_ns: start_time_ns,
            address,
            length: pending.length,
            protection_flags: pending.protection_flags,
            reserved: 0,
        };
        if TRACKED_MEMORY_RANGES.insert(pid, tracked, 0).is_err() {
            record_memory_correlation_failure();
        }
    }

    // Non-executable success is retained only as bounded prior state.
    if pending.protection_flags & MEMORY_PROTECTION_EXECUTE == 0 {
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let mapping_file_descriptor = if pending.operation == MEMORY_OPERATION_MAPPING_CREATED
        && pending.backing == MEMORY_BACKING_FILE
        && pending.mapping_file_descriptor >= 0
        && pending.mapping_file_descriptor <= i32::MAX as i64
    {
        Some(pending.mapping_file_descriptor as i32)
    } else {
        None
    };
    let event = MemoryEventWire::new(
        timestamp_ns,
        pid,
        tid,
        process_start_time_ns,
        pending.operation,
        address,
        pending.length,
        pending.protection_flags,
        pending.mapping_flags,
        mapping_file_descriptor,
        previous_protection_flags,
        backing,
    );
    let output_result = MEMORY_EVENTS.output::<MemoryEventWire>(&event, 0);
    if output_result.is_err() {
        record_memory_event_drop();
    }
    output_result
}

#[inline(always)]
fn capture_ptrace_enter(ctx: &TracePointContext) -> Result<(), i32> {
    // Native syscall tracepoints expose request and target pid as 64-bit
    // fields at offsets 16 and 24. User space validates that layout before
    // attaching these programs.
    let request = read_tracepoint_u64(ctx, 16);
    let target_pid = read_tracepoint_u64(ctx, 24) as i64;
    if request > u32::MAX as u64 || target_pid <= 0 || target_pid > u32::MAX as i64 {
        return Ok(());
    }

    retain_process_access(
        target_pid as u32,
        request as u32,
        PROCESS_ACCESS_MECHANISM_PTRACE,
    )
}

#[inline(always)]
fn capture_ptrace_exit(ctx: &TracePointContext) -> Result<(), i32> {
    // Negative raw returns represent failed requests for the bounded request
    // families validated here. A successful PEEK returning all-one data can be
    // missed deliberately; emitting a failed access would be worse evidence.
    emit_process_access(ctx, PROCESS_ACCESS_MECHANISM_PTRACE, false)
}

#[inline(always)]
fn capture_process_vm_writev_enter(ctx: &TracePointContext) -> Result<(), i32> {
    // Only the target PID crosses the collection boundary. The local and
    // remote iovec pointers, counts, flags, and transferred bytes are never
    // copied into eBPF state or an event.
    let target_pid = read_tracepoint_u64(ctx, 16) as i64;
    if target_pid <= 0 || target_pid > u32::MAX as i64 {
        return Ok(());
    }
    retain_process_access(
        target_pid as u32,
        0,
        PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV,
    )
}

#[inline(always)]
fn capture_process_vm_writev_exit(ctx: &TracePointContext) -> Result<(), i32> {
    // A zero return is successful but proves that no bytes crossed into the
    // target, so only a strictly positive result becomes write evidence.
    emit_process_access(ctx, PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV, true)
}

#[inline(always)]
fn capture_proc_mem_write_enter(ctx: &TracePointContext, syscall: u8) -> Result<(), i32> {
    // Native write-family tracepoints place the descriptor at offset 16.
    // Buffer, count, and file-position fields are intentionally never read.
    let file_descriptor = read_tracepoint_u64(ctx, 16) as i64;
    if file_descriptor < 0 || file_descriptor > i32::MAX as i64 {
        return Ok(());
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let actor_pid = (pid_tgid >> 32) as u32;
    let actor_tid = pid_tgid as u32;
    if actor_pid == 0 || actor_tid == 0 {
        return Ok(());
    }
    let Some(actor_state) = process_state(actor_pid) else {
        return Ok(());
    };
    if actor_state.start_time_ns == 0 {
        return Ok(());
    }

    let pending = PendingProcMemWrite {
        actor_start_time_ns: actor_state.start_time_ns,
        file_descriptor: file_descriptor as i32,
        syscall,
        confirmed: 0,
        reserved: [0; 2],
    };
    if PENDING_PROC_MEM_WRITES
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn confirm_proc_mem_write() -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(mut pending) = pending_proc_mem_write(pid_tgid) else {
        return Ok(());
    };
    pending.confirmed = 1;
    if PENDING_PROC_MEM_WRITES
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn capture_proc_mem_write_exit(ctx: &TracePointContext, syscall: u8) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(pending) = pending_proc_mem_write(pid_tgid) else {
        return Ok(());
    };
    let _remove_result = PENDING_PROC_MEM_WRITES.remove(pid_tgid);

    if pending.syscall != syscall {
        record_memory_correlation_failure();
        return Ok(());
    }
    let result = read_tracepoint_u64(ctx, 16) as i64;
    if result <= 0 || pending.confirmed == 0 {
        return Ok(());
    }

    let actor_pid = (pid_tgid >> 32) as u32;
    let actor_tid = pid_tgid as u32;
    let actor_matches = actor_pid != 0
        && actor_tid != 0
        && process_state(actor_pid)
            .is_some_and(|state| state.start_time_ns == pending.actor_start_time_ns);
    if !actor_matches {
        record_memory_correlation_failure();
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let event = ProcMemWriteCandidateWire::new(
        timestamp_ns,
        actor_pid,
        actor_tid,
        pending.actor_start_time_ns,
        pending.file_descriptor,
    );
    let output_result = MEMORY_EVENTS.output::<ProcMemWriteCandidateWire>(&event, 0);
    if output_result.is_err() {
        record_memory_event_drop();
    }
    output_result
}

#[inline(always)]
fn retain_process_access(target_pid: u32, request: u32, mechanism: u8) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let actor_pid = (pid_tgid >> 32) as u32;
    let actor_tid = pid_tgid as u32;
    if actor_pid == 0 || actor_tid == 0 || target_pid == 0 || actor_pid == target_pid {
        return Ok(());
    }

    let Some(actor_state) = process_state(actor_pid) else {
        return Ok(());
    };
    let Some(target_state) = process_state(target_pid) else {
        return Ok(());
    };
    if actor_state.start_time_ns == 0 || target_state.start_time_ns == 0 {
        return Ok(());
    }

    let pending = PendingProcessAccessOperation {
        actor_start_time_ns: actor_state.start_time_ns,
        target_start_time_ns: target_state.start_time_ns,
        target_pid,
        request,
        mechanism,
        reserved: [0; 3],
    };
    if PENDING_PROCESS_ACCESS_OPERATIONS
        .insert(pid_tgid, pending, 0)
        .is_err()
    {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn emit_process_access(
    ctx: &TracePointContext,
    expected_mechanism: u8,
    require_positive_result: bool,
) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(pending) = pending_process_access_operation(pid_tgid) else {
        return Ok(());
    };
    let _remove_result = PENDING_PROCESS_ACCESS_OPERATIONS.remove(pid_tgid);

    if pending.mechanism != expected_mechanism {
        record_memory_correlation_failure();
        return Ok(());
    }
    let result = read_tracepoint_u64(ctx, 16) as i64;
    if result < 0 || (require_positive_result && result == 0) {
        return Ok(());
    }

    let actor_pid = (pid_tgid >> 32) as u32;
    let actor_tid = pid_tgid as u32;
    if actor_pid == 0 || actor_tid == 0 || actor_pid == pending.target_pid {
        return Ok(());
    }
    let actor_matches = process_state(actor_pid)
        .is_some_and(|state| state.start_time_ns == pending.actor_start_time_ns);
    if !actor_matches {
        record_memory_correlation_failure();
        return Ok(());
    }

    // The target generation was established before the syscall and retained
    // in the pending record. Do not require it to remain in PROCESS_STATES at
    // syscall exit: successful ptrace operations can make the target exit (or
    // race with its independent exit) before the tracer reaches this hook.
    // Reusing the retained generation remains exact and cannot be confused
    // with a later process that happens to receive the same PID.

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let event = match pending.mechanism {
        PROCESS_ACCESS_MECHANISM_PTRACE => ProcessAccessEventWire::new_ptrace(
            timestamp_ns,
            actor_pid,
            actor_tid,
            pending.actor_start_time_ns,
            pending.target_pid,
            pending.target_start_time_ns,
            pending.request,
        ),
        PROCESS_ACCESS_MECHANISM_PROCESS_VM_WRITEV => {
            ProcessAccessEventWire::new_process_vm_writev(
                timestamp_ns,
                actor_pid,
                actor_tid,
                pending.actor_start_time_ns,
                pending.target_pid,
                pending.target_start_time_ns,
            )
        }
        _ => {
            record_memory_correlation_failure();
            return Ok(());
        }
    };
    let output_result = MEMORY_EVENTS.output::<ProcessAccessEventWire>(&event, 0);
    if output_result.is_err() {
        record_memory_event_drop();
    }
    output_result
}

#[inline(always)]
fn capture_memfd_create_enter() -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    if pid_tgid == 0 {
        return Ok(());
    }
    if PENDING_MEMFD_CREATES.insert(pid_tgid, 1, 0).is_err() {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn capture_memfd_create_exit(ctx: &TracePointContext) -> Result<(), i32> {
    capture_memfd_create_result(read_tracepoint_u64(ctx,16) as i64)
}
#[inline(always)]
fn capture_memfd_create_result(result:i64)->Result<(),i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    if pending_memfd_create(pid_tgid).is_none() {
        if result>=0 {record_memory_correlation_failure();}
        return Ok(());
    }
    let _remove_result = PENDING_MEMFD_CREATES.remove(pid_tgid);

    // sys_exit tracepoints expose the signed long result at byte offset 16.
    if result < 0 || result > i32::MAX as i64 {
        return Ok(());
    }

    let pid = (pid_tgid >> 32) as u32;
    let Some(process_start_time_ns) = process_state(pid).map(|state| state.start_time_ns) else {
        // Without a process generation, later PID or descriptor reuse cannot
        // be excluded. Preserve a file-backed classification instead.
        return Ok(());
    };
    let tracked = TrackedMemfdDescriptor {
        process_start_time_ns,
        file_descriptor: result as i32,
        reserved: 0,
    };
    if TRACKED_MEMFD_DESCRIPTORS.insert(pid, tracked, 0).is_err() {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn capture_close(ctx: &TracePointContext) -> Result<(), i32> {
    capture_close_descriptor(read_tracepoint_u64(ctx,16) as i64)
}
#[inline(always)]
fn capture_close_descriptor(file_descriptor:i64)->Result<(),i32> {
    if file_descriptor < 0 || file_descriptor > i32::MAX as i64 {
        return Ok(());
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let Some(start_time_ns) = process_state(pid).map(|state| state.start_time_ns) else {
        return Ok(());
    };
    if tracked_memfd_descriptor_matches(pid, start_time_ns, file_descriptor as i32) {
        // Invalidate on entry even if close later fails. This may lose a
        // correlation, but cannot falsely carry a descriptor across reuse.
        let _remove_result = TRACKED_MEMFD_DESCRIPTORS.remove(pid);
    }
    Ok(())
}

#[inline(always)]
fn capture_execveat_enter(ctx: &TracePointContext) -> Result<(), i32> {
    capture_execveat_values(read_tracepoint_u64(ctx,16) as i64,read_tracepoint_u64(ctx,48))
}
#[inline(always)]
fn capture_execveat_values(file_descriptor:i64,flags:u64)->Result<(),i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    if pid == 0 {
        return Ok(());
    }
    // Clear a stale candidate before evaluating this attempt. Missing exit
    // telemetry therefore causes a false negative, never cross-call reuse.
    let _remove_pending_result = PENDING_MEMFD_EXECUTIONS.remove(pid);

    // Native 64-bit execveat exposes fd at 16 and flags at 48. The loader
    // validates both fields before attaching this program.
    if file_descriptor < 0 || file_descriptor > i32::MAX as i64 || flags & AT_EMPTY_PATH == 0 {
        return Ok(());
    }
    let Some(process_start_time_ns) = process_state(pid).map(|state| state.start_time_ns) else {
        return Ok(());
    };
    if !tracked_memfd_descriptor_matches(pid, process_start_time_ns, file_descriptor as i32) {
        return Ok(());
    }

    let pending = PendingMemfdExecution {
        process_start_time_ns,
        file_descriptor: file_descriptor as i32,
        mechanism: EXECUTION_MECHANISM_EXECVEAT,
        reserved: [0; 3],
    };
    if PENDING_MEMFD_EXECUTIONS.insert(pid, pending, 0).is_err() {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn capture_execve_enter() -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    if pid == 0 {
        return Ok(());
    }
    // The proprietary BPF object deliberately does not use GPL-restricted
    // user-memory helpers to copy the execve pathname. Retain only a bounded
    // same-generation candidate here; the post-success kernel command must
    // independently match the tracked descriptor before this becomes an event.
    let _remove_pending_result = PENDING_MEMFD_EXECUTIONS.remove(pid);
    let Some(process_start_time_ns) = process_state(pid).map(|state| state.start_time_ns) else {
        return Ok(());
    };
    let file_descriptor = tracked_memfd_file_descriptor(pid, process_start_time_ns);
    if file_descriptor < 0 {
        return Ok(());
    }

    let pending = PendingMemfdExecution {
        process_start_time_ns,
        file_descriptor: file_descriptor as i32,
        mechanism: EXECUTION_MECHANISM_EXECVE,
        reserved: [0; 3],
    };
    if PENDING_MEMFD_EXECUTIONS.insert(pid, pending, 0).is_err() {
        record_memory_correlation_failure();
        return Err(-12);
    }
    Ok(())
}

#[inline(always)]
fn take_memfd_execution_mechanism(
    pid: u32,
    state: Option<ProcessState>,
    command: &[u8; 16],
) -> Option<u8> {
    let Some(pointer) = PENDING_MEMFD_EXECUTIONS.get_ptr(pid) else {
        return None;
    };
    // SAFETY: The map lookup succeeded. Copy the bounded value only on this
    // guarded branch and never retain its pointer.
    let pending = unsafe { core::ptr::read_volatile(pointer) };
    let _remove_result = PENDING_MEMFD_EXECUTIONS.remove(pid);
    let Some(state) = state else {
        return None;
    };
    if state.start_time_ns != pending.process_start_time_ns
        || pending.file_descriptor < 0
        || (pending.mechanism != EXECUTION_MECHANISM_EXECVE
            && pending.mechanism != EXECUTION_MECHANISM_EXECVEAT)
    {
        record_memory_correlation_failure();
        return None;
    }

    if pending.mechanism == EXECUTION_MECHANISM_EXECVE
        && !command_matches_file_descriptor(command, pending.file_descriptor as u32)
    {
        // An execve from a process that merely had a tracked memfd is not
        // enough evidence. Reject ordinary executable replacement without
        // charging it as collection loss.
        return None;
    }
    Some(pending.mechanism)
}

#[inline(always)]
fn capture_memfd_execution_success() -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    let state = process_state(pid);
    let command = bpf_get_current_comm()?;
    let Some(mechanism) = take_memfd_execution_mechanism(pid, state, &command) else {
        return Ok(());
    };
    let Some(state) = state else {
        return Ok(());
    };
    let uid_gid = bpf_get_current_uid_gid();
    // SAFETY: These argument-free helpers return scalar kernel metadata.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    // SAFETY: The helper has no pointer arguments and returns a scalar cgroup ID.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let parent_pid = (state.parent_pid != 0).then_some(state.parent_pid);
    let parent_start_time_ns =
        (state.parent_start_time_ns != 0).then_some(state.parent_start_time_ns);
    let event = ExecEventWire::new(
        timestamp_ns,
        pid,
        tid,
        parent_pid,
        Some(state.start_time_ns),
        parent_start_time_ns,
        uid_gid as u32,
        (uid_gid >> 32) as u32,
        cgroup_id,
        command,
    );
    let event = if mechanism == EXECUTION_MECHANISM_EXECVE {
        event.with_memfd_execve()
    } else {
        event.with_memfd_execveat()
    };
    let output_result = MEMORY_EVENTS.output::<ExecEventWire>(&event, 0);
    if output_result.is_err() {
        record_memory_event_drop();
    }
    output_result
}

#[inline(always)]
fn command_matches_file_descriptor(command: &[u8; 16], file_descriptor: u32) -> bool {
    // A successful execve through `/proc/.../fd/N` or `/dev/fd/N` uses the
    // final numeric path component as the immediate kernel command. Parse at
    // most ten decimal bytes, require termination, and compare that value to
    // the exact tracked descriptor without copying the userspace pathname.
    let first = command[0];
    if first < b'0' || first > b'9' {
        return false;
    }
    let mut value = u32::from(first - b'0');

    // Expand fixed offsets rather than asking the verifier to reason about a
    // variable stack access into the 16-byte command array.
    macro_rules! parse_next_digit {
        ($index:literal) => {{
            let byte = command[$index];
            if byte == 0 {
                return value == file_descriptor;
            }
            if byte < b'0' || byte > b'9' {
                return false;
            }
            let digit = u32::from(byte - b'0');
            if value > (i32::MAX as u32 - digit) / 10 {
                return false;
            }
            value = value * 10 + digit;
        }};
    }

    parse_next_digit!(1);
    parse_next_digit!(2);
    parse_next_digit!(3);
    parse_next_digit!(4);
    parse_next_digit!(5);
    parse_next_digit!(6);
    parse_next_digit!(7);
    parse_next_digit!(8);
    parse_next_digit!(9);
    command[10] == 0 && value == file_descriptor
}

#[inline(always)]
fn clear_pending_memfd_execution() {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    if pid != 0 {
        let _remove_result = PENDING_MEMFD_EXECUTIONS.remove(pid);
    }
}

#[inline(always)]
fn capture_outbound_connect4(ctx: &SockAddrContext) -> Result<(), i32> {
    if NETWORK_CAPTURE_OUTBOUND.load() == 0 {
        return Ok(());
    }
    let socket = read_socket_address_v4_context(ctx);
    let protocol = match (socket.socket_type, socket.protocol) {
        (SOCKET_TYPE_STREAM, 6) if NETWORK_CAPTURE_TCP.load() != 0 => NETWORK_PROTOCOL_TCP,
        (SOCKET_TYPE_DATAGRAM, 17) if NETWORK_CAPTURE_UDP.load() != 0 => NETWORK_PROTOCOL_UDP,
        _ => return Ok(()),
    };

    let destination_port = u16::from_be(socket.user_port as u16);
    // user_ip4 is stored in network byte order, so native bytes preserve the
    // four address octets on either target endianness.
    let destination = NetworkEndpointWire::ipv4(socket.user_ip4.to_ne_bytes(), destination_port);

    observe_outbound_connect(ctx, protocol, NETWORK_ADDRESS_FAMILY_IPV4, destination)
}

#[inline(always)]
fn capture_outbound_connect6(ctx: &SockAddrContext) -> Result<(), i32> {
    if NETWORK_CAPTURE_OUTBOUND.load() == 0 {
        return Ok(());
    }
    let socket = read_socket_address_v6_context(ctx);
    let protocol = match (socket.socket_type, socket.protocol) {
        (SOCKET_TYPE_STREAM, 6) if NETWORK_CAPTURE_TCP.load() != 0 => NETWORK_PROTOCOL_TCP,
        (SOCKET_TYPE_DATAGRAM, 17) if NETWORK_CAPTURE_UDP.load() != 0 => NETWORK_PROTOCOL_UDP,
        _ => return Ok(()),
    };

    let destination_port = u16::from_be(socket.user_port as u16);
    // Each user_ip6 word is stored in network order.
    let words = socket.user_ip6;
    let first = words[0].to_ne_bytes();
    let second = words[1].to_ne_bytes();
    let third = words[2].to_ne_bytes();
    let fourth = words[3].to_ne_bytes();
    let destination = NetworkEndpointWire::ipv6(
        [
            first[0], first[1], first[2], first[3], second[0], second[1], second[2], second[3],
            third[0], third[1], third[2], third[3], fourth[0], fourth[1], fourth[2], fourth[3],
        ],
        destination_port,
        0,
    );

    observe_outbound_connect(ctx, protocol, NETWORK_ADDRESS_FAMILY_IPV6, destination)
}

#[inline(always)]
fn capture_udp_sendmsg4(ctx: &SockAddrContext) -> Result<(), i32> {
    if NETWORK_CAPTURE_OUTBOUND.load() == 0 || NETWORK_CAPTURE_UDP.load() == 0 {
        return Ok(());
    }
    let socket = read_socket_address_v4_context(ctx);
    if socket.socket_type != SOCKET_TYPE_DATAGRAM || socket.protocol != 17 {
        return Ok(());
    }

    let destination = NetworkEndpointWire::ipv4(
        socket.user_ip4.to_ne_bytes(),
        u16::from_be(socket.user_port as u16),
    );
    observe_unconnected_udp_send(ctx, NETWORK_ADDRESS_FAMILY_IPV4, destination)
}

#[inline(always)]
fn capture_udp_sendmsg6(ctx: &SockAddrContext) -> Result<(), i32> {
    if NETWORK_CAPTURE_OUTBOUND.load() == 0 || NETWORK_CAPTURE_UDP.load() == 0 {
        return Ok(());
    }
    let socket = read_socket_address_v6_context(ctx);
    if socket.socket_type != SOCKET_TYPE_DATAGRAM || socket.protocol != 17 {
        return Ok(());
    }

    let words = socket.user_ip6;
    let first = words[0].to_ne_bytes();
    let second = words[1].to_ne_bytes();
    let third = words[2].to_ne_bytes();
    let fourth = words[3].to_ne_bytes();
    let destination = NetworkEndpointWire::ipv6(
        [
            first[0], first[1], first[2], first[3], second[0], second[1], second[2], second[3],
            third[0], third[1], third[2], third[3], fourth[0], fourth[1], fourth[2], fourth[3],
        ],
        u16::from_be(socket.user_port as u16),
        0,
    );
    observe_unconnected_udp_send(ctx, NETWORK_ADDRESS_FAMILY_IPV6, destination)
}

#[inline(always)]
fn observe_unconnected_udp_send(
    ctx: &SockAddrContext,
    address_family: u8,
    destination: NetworkEndpointWire,
) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let process_start_time_ns = process_state(pid).map_or(0, |state| state.start_time_ns);
    // SAFETY: A cgroup socket-address program may pass its verifier-owned
    // context to bpf_get_socket_cookie. The helper retains no pointer.
    let socket_cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let dedup_key = UdpSendDedupKey {
        socket_cookie,
        process_start_time_ns,
        destination,
        pid,
        address_family,
        reserved: [0; 3],
    };

    if socket_cookie != 0
        && recent_udp_send_timestamp(&dedup_key).is_some_and(|last_emitted_ns| {
            timestamp_ns >= last_emitted_ns
                && timestamp_ns - last_emitted_ns < UDP_SEND_DEDUP_WINDOW_NS.load()
        })
    {
        return Ok(());
    }

    // This hook runs before the datagram result and route-selected source are
    // known. Preserve that uncertainty instead of claiming successful I/O.
    let output_result = emit_network_event(
        timestamp_ns,
        pid,
        tid,
        (process_start_time_ns != 0).then_some(process_start_time_ns),
        NETWORK_PROTOCOL_UDP,
        address_family,
        NETWORK_DIRECTION_OUTBOUND,
        NETWORK_OUTCOME_UNKNOWN,
        None,
        destination,
    );

    if output_result.is_ok() && socket_cookie != 0 {
        // Updating only after successful ring submission means ring pressure
        // does not suppress a later opportunity to record the association.
        // Map failure is fail-open for evidence and cannot affect the send.
        let _insert_result = RECENT_UDP_SENDS.insert(dedup_key, timestamp_ns, 0);
    }
    output_result
}

#[inline(always)]
fn observe_outbound_connect(
    ctx: &SockAddrContext,
    protocol: u8,
    address_family: u8,
    destination: NetworkEndpointWire,
) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }
    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };

    if protocol == NETWORK_PROTOCOL_TCP {
        // SAFETY: A cgroup socket-address program may pass its verifier-owned
        // context to bpf_get_socket_cookie. The helper returns a scalar cookie
        // and does not retain the context pointer.
        let socket_cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
        if socket_cookie != 0 {
            let process_start_time_ns = process_state(pid).map_or(0, |state| state.start_time_ns);
            let pending = PendingTcpConnect {
                process_start_time_ns,
                destination,
                pid,
                tid,
                address_family,
                reserved: [0; 7],
            };
            if PENDING_TCP_CONNECTS
                .insert(socket_cookie, pending, 0)
                .is_ok()
            {
                // The sockops callback emits the single completed TCP event.
                return Ok(());
            }
        }
        // Preserve an attempt-only event below, but report that its later TCP
        // completion can no longer be correlated with this initiating task.
        record_network_correlation_failure();
    }

    // Connected UDP has no sockops completion callback. TCP reaches this path
    // only if cookie correlation could not be established; retaining an
    // explicit unknown attempt is more truthful than losing it silently.
    emit_network_event(
        timestamp_ns,
        pid,
        tid,
        process_state(pid).map(|state| state.start_time_ns),
        protocol,
        address_family,
        NETWORK_DIRECTION_OUTBOUND,
        NETWORK_OUTCOME_UNKNOWN,
        None,
        destination,
    )
}

#[inline(always)]
fn capture_sockops(ctx: &SockOpsContext) -> Result<(), i32> {
    if ctx.op() == BPF_SOCK_OPS_STATE_CB && ctx.arg(1) == BPF_TCP_CLOSE {
        // A close callback can execute in an unrelated kernel task. Socket
        // storage, rather than current_pid_tgid, supplies original identity.
        let flow_result = complete_network_flow(ctx);
        if NETWORK_CAPTURE_OUTBOUND.load() != 0 && NETWORK_CAPTURE_TCP.load() != 0 {
            let connect_result = capture_outbound_tcp_sockops(ctx);
            return flow_result.and(connect_result);
        }
        return flow_result;
    }
    match ctx.op() {
        BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB
            if NETWORK_CAPTURE_INBOUND.load() != 0 && NETWORK_CAPTURE_TCP.load() != 0 =>
        {
            remember_inbound_tcp(ctx)
        }
        BPF_SOCK_OPS_TCP_CONNECT_CB
        | BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB
        | BPF_SOCK_OPS_STATE_CB
            if NETWORK_CAPTURE_OUTBOUND.load() != 0 && NETWORK_CAPTURE_TCP.load() != 0 =>
        {
            capture_outbound_tcp_sockops(ctx)
        }
        _ => Ok(()),
    }
}

#[inline(always)]
fn capture_outbound_tcp_sockops(ctx: &SockOpsContext) -> Result<(), i32> {
    // SAFETY: A sockops program may pass its verifier-owned context to this
    // helper. The same cookie identifies the socket seen by connect4/connect6.
    let socket_cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if socket_cookie == 0 || pending_tcp_connect(socket_cookie).is_none() {
        return Ok(());
    }

    match ctx.op() {
        BPF_SOCK_OPS_TCP_CONNECT_CB => {
            // State callbacks are opt-in. Enable only for sockets DarkAegis
            // already correlated, avoiding unrelated cgroup socket traffic.
            let flags = ctx.cb_flags() | BPF_SOCK_OPS_STATE_CB_FLAG;
            if ctx.set_cb_flags(flags as i32).is_err() {
                // Preserve the attempt instead of silently waiting for a
                // failure callback that the kernel will not deliver.
                complete_tcp_connect(ctx, socket_cookie, NETWORK_OUTCOME_UNKNOWN, unsafe {
                    bpf_ktime_get_ns()
                })
            } else {
                Ok(())
            }
        }
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB => {
            // Use the same timestamp for the connection record and socket
            // state so the close record links to this exact connection.
            let timestamp_ns = unsafe { bpf_ktime_get_ns() };
            if start_outbound_flow(ctx, socket_cookie, timestamp_ns).is_err() {
                record_network_correlation_failure();
            }
            complete_tcp_connect(ctx, socket_cookie, NETWORK_OUTCOME_SUCCEEDED, timestamp_ns)
        }
        BPF_SOCK_OPS_STATE_CB if ctx.arg(1) == BPF_TCP_CLOSE => {
            complete_tcp_connect(ctx, socket_cookie, NETWORK_OUTCOME_FAILED, unsafe {
                bpf_ktime_get_ns()
            })
        }
        _ => Ok(()),
    }
}

#[inline(never)]
fn remember_inbound_tcp(ctx: &SockOpsContext) -> Result<(), i32> {
    let (address_family, source, destination) = match ctx.family() {
        ADDRESS_FAMILY_IPV4 => {
            let socket = read_sockops_v4_context(ctx);
            (
                NETWORK_ADDRESS_FAMILY_IPV4,
                NetworkEndpointWire::ipv4(
                    socket.remote_ip4.to_ne_bytes(),
                    remote_port_from_sockops(socket.remote_port),
                ),
                NetworkEndpointWire::ipv4(socket.local_ip4.to_ne_bytes(), socket.local_port as u16),
            )
        }
        ADDRESS_FAMILY_IPV6 => {
            let socket = read_sockops_v6_context(ctx);
            (
                NETWORK_ADDRESS_FAMILY_IPV6,
                ipv6_endpoint_from_sockops_words(
                    socket.remote_ip6,
                    remote_port_from_sockops(socket.remote_port),
                ),
                ipv6_endpoint_from_sockops_words(socket.local_ip6, socket.local_port as u16),
            )
        }
        _ => return Ok(()),
    };
    let mut pending = PendingInboundConnection {
        source,
        destination,
        address_family,
        reserved: [0; 7],
    };
    let socket = sockops_socket(ctx);
    if socket.is_null() {
        record_network_correlation_failure();
        return Err(-22);
    }

    // SAFETY: Passive establishment runs only after the accepted child socket
    // exists. The helper copies `pending` into storage owned by that child and
    // retains neither caller pointer. Allocation failure merely drops evidence.
    let stored = unsafe {
        bpf_sk_storage_get(
            PENDING_INBOUND_CONNECTIONS.as_ptr(),
            socket.cast(),
            core::ptr::from_mut(&mut pending).cast(),
            BPF_LOCAL_STORAGE_GET_F_CREATE as u64,
        )
        .cast::<PendingInboundConnection>()
    };
    if stored.is_null() {
        record_network_correlation_failure();
        return Err(-12);
    }
    // Refresh an existing value defensively if the callback is repeated.
    // SAFETY: The helper returned this mutable map-value pointer for `socket`.
    unsafe { core::ptr::write_volatile(stored, pending) };
    // Only a successfully established child opts in to close callbacks.
    // Failure affects a future flow summary, never the accepted connection.
    if ctx
        .set_cb_flags((ctx.cb_flags() | BPF_SOCK_OPS_STATE_CB_FLAG) as i32)
        .is_err()
    {
        record_network_correlation_failure();
    }
    Ok(())
}

#[inline(always)]
fn capture_accepted_tcp(ctx: &FExitContext) -> Result<(), i32> {
    if NETWORK_CAPTURE_INBOUND.load() == 0 || NETWORK_CAPTURE_TCP.load() == 0 {
        return Ok(());
    }
    // BTF tracing arguments are followed by the return value for fexit. The
    // attached function currently has two arguments; slot two is its child
    // `struct sock *`, or null when accept failed.
    let socket: *mut bpf_sock = ctx.arg(2);
    if socket.is_null() {
        return Ok(());
    }
    let Some(pending) = pending_inbound_connection(socket) else {
        // The fexit hook observes every accept on the host, whereas sockops is
        // attached only to the configured subtree. Count a lookup miss only
        // when the accepting task belongs to that subtree. This makes a race
        // between passive establishment and accept visible without producing
        // false correlation failures for out-of-scope services.
        if matches!(NETWORK_CGROUPS.current_task_under_cgroup(0), Ok(true)) {
            record_network_correlation_failure();
        }
        return Ok(());
    };
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || tid == 0 {
        return Ok(());
    }

    // SAFETY: This argument-free helper returns a scalar monotonic timestamp.
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let process_start_time_ns = process_state(pid).map(|state| state.start_time_ns);
    let output_result = emit_network_event(
        timestamp_ns,
        pid,
        tid,
        process_start_time_ns,
        NETWORK_PROTOCOL_TCP,
        pending.address_family,
        NETWORK_DIRECTION_INBOUND,
        NETWORK_OUTCOME_SUCCEEDED,
        Some(pending.source),
        pending.destination,
    );

    let flow = NetworkFlowState {
        started_ns: timestamp_ns,
        process_start_time_ns: process_start_time_ns.unwrap_or(0),
        source: pending.source,
        destination: pending.destination,
        pid,
        tid,
        address_family: pending.address_family,
        direction: NETWORK_DIRECTION_INBOUND,
        reserved: [0; 6],
    };
    if store_network_flow(socket, flow).is_err() {
        record_network_correlation_failure();
    }

    // SAFETY: `socket` is the verifier-tracked return pointer for the attached
    // function. Deletion is best effort and cannot alter socket behavior.
    let _delete_result =
        unsafe { bpf_sk_storage_delete(PENDING_INBOUND_CONNECTIONS.as_ptr(), socket.cast()) };
    output_result
}

#[inline(never)]
fn complete_tcp_connect(
    ctx: &SockOpsContext,
    socket_cookie: u64,
    outcome: u8,
    timestamp_ns: u64,
) -> Result<(), i32> {
    let Some(pending) = pending_tcp_connect(socket_cookie) else {
        return Ok(());
    };

    let (outcome, source) = if outcome == NETWORK_OUTCOME_SUCCEEDED {
        // The established callback exposes the kernel-assigned local address
        // and ephemeral port. Failure may occur before a usable source exists.
        match local_endpoint_from_sockops(ctx, pending.address_family) {
            Some(endpoint) => (outcome, Some(endpoint)),
            // A family mismatch must not produce a malformed success record.
            // Retain the correlated attempt with an explicitly unknown result.
            None => (NETWORK_OUTCOME_UNKNOWN, None),
        }
    } else {
        (outcome, None)
    };

    let output_result =
        if outcome == NETWORK_OUTCOME_FAILED && NETWORK_CAPTURE_FAILED_ATTEMPTS.load() == 0 {
            Ok(())
        } else {
            emit_network_event(
                timestamp_ns,
                pending.pid,
                pending.tid,
                (pending.process_start_time_ns != 0).then_some(pending.process_start_time_ns),
                NETWORK_PROTOCOL_TCP,
                pending.address_family,
                NETWORK_DIRECTION_OUTBOUND,
                outcome,
                source,
                pending.destination,
            )
        };

    // A socket yields at most one completion. Remove it even if the output
    // ring was full; the loss counter already makes that failure observable.
    let _remove_result = PENDING_TCP_CONNECTS.remove(socket_cookie);
    output_result
}

#[inline(never)]
fn start_outbound_flow(
    ctx: &SockOpsContext,
    socket_cookie: u64,
    started_ns: u64,
) -> Result<(), i32> {
    let Some(pending) = pending_tcp_connect(socket_cookie) else {
        return Err(-2);
    };
    let Some(source) = local_endpoint_from_sockops(ctx, pending.address_family) else {
        return Err(-22);
    };
    store_network_flow(
        sockops_socket(ctx),
        NetworkFlowState {
            started_ns,
            process_start_time_ns: pending.process_start_time_ns,
            source,
            destination: pending.destination,
            pid: pending.pid,
            tid: pending.tid,
            address_family: pending.address_family,
            direction: NETWORK_DIRECTION_OUTBOUND,
            reserved: [0; 6],
        },
    )
}

#[inline(never)]
fn store_network_flow(socket: *mut bpf_sock, mut flow: NetworkFlowState) -> Result<(), i32> {
    if socket.is_null() {
        return Err(-22);
    }
    // SAFETY: Socket-local helper copies the fully initialized stack value.
    // The returned pointer belongs to the socket and is not retained.
    let stored = unsafe {
        bpf_sk_storage_get(
            NETWORK_FLOW_STATES.as_ptr(),
            socket.cast(),
            core::ptr::from_mut(&mut flow).cast(),
            BPF_LOCAL_STORAGE_GET_F_CREATE as u64,
        )
        .cast::<NetworkFlowState>()
    };
    if stored.is_null() {
        return Err(-12);
    }
    // SAFETY: The helper returned a writable map value for this socket.
    unsafe { core::ptr::write_volatile(stored, flow) };
    Ok(())
}

#[inline(never)]
fn complete_network_flow(ctx: &SockOpsContext) -> Result<(), i32> {
    let socket = sockops_socket(ctx);
    if socket.is_null() {
        return Ok(());
    }
    // SAFETY: Lookup only on this verifier-owned full socket; copy the value
    // within the callback, never keeping a kernel map pointer across calls.
    let stored = unsafe {
        bpf_sk_storage_get(
            NETWORK_FLOW_STATES.as_ptr(),
            socket.cast(),
            core::ptr::null_mut(),
            0,
        )
        .cast::<NetworkFlowState>()
    };
    if stored.is_null() {
        return Ok(());
    }
    let flow = unsafe { core::ptr::read_volatile(stored) };
    let ended_ns = unsafe { bpf_ktime_get_ns() };
    if ended_ns < flow.started_ns {
        record_network_correlation_failure();
        return Ok(());
    }
    // `bpf_sock_ops` exposes kernel TCP counters at this state transition.
    // These are local socket counters, not packet payloads or application I/O.
    let tcp_bytes_acked =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ctx.ops).bytes_acked)) };
    let tcp_bytes_received =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ctx.ops).bytes_received)) };
    let event = NetworkFlowWire::new(
        ended_ns,
        flow.started_ns,
        (flow.process_start_time_ns != 0).then_some(flow.process_start_time_ns),
        tcp_bytes_acked,
        tcp_bytes_received,
        flow.pid,
        flow.tid,
        flow.address_family,
        flow.direction,
        flow.source,
        flow.destination,
    );
    let output_result = NETWORK_EVENTS.output::<NetworkFlowWire>(&event, 0);
    if output_result.is_err() {
        record_network_event_drop();
    }
    // At most one close summary per socket, including after ring loss.
    let _deleted = unsafe { bpf_sk_storage_delete(NETWORK_FLOW_STATES.as_ptr(), socket.cast()) };
    output_result
}

#[inline(always)]
fn local_endpoint_from_sockops(
    ctx: &SockOpsContext,
    expected_family: u8,
) -> Option<NetworkEndpointWire> {
    let local_port = ctx.local_port() as u16;
    match (ctx.family(), expected_family) {
        (ADDRESS_FAMILY_IPV4, NETWORK_ADDRESS_FAMILY_IPV4) => Some(NetworkEndpointWire::ipv4(
            read_sockops_v4_context(ctx).local_ip4.to_ne_bytes(),
            local_port,
        )),
        (ADDRESS_FAMILY_IPV6, NETWORK_ADDRESS_FAMILY_IPV6) => Some(
            ipv6_endpoint_from_sockops_words(read_sockops_v6_context(ctx).local_ip6, local_port),
        ),
        _ => None,
    }
}

#[inline(always)]
fn ipv6_endpoint_from_sockops_words(words: [u32; 4], port: u16) -> NetworkEndpointWire {
    let first = words[0].to_ne_bytes();
    let second = words[1].to_ne_bytes();
    let third = words[2].to_ne_bytes();
    let fourth = words[3].to_ne_bytes();
    NetworkEndpointWire::ipv6(
        [
            first[0], first[1], first[2], first[3], second[0], second[1], second[2], second[3],
            third[0], third[1], third[2], third[3], fourth[0], fourth[1], fourth[2], fourth[3],
        ],
        port,
        0,
    )
}

#[inline(always)]
fn remote_port_from_sockops(network_order_port: u32) -> u16 {
    // `bpf_sock_ops.remote_port` is a network-ordered u32, even though TCP
    // ports are 16 bits. Convert the full field before narrowing; narrowing
    // first discards the populated half on little-endian hosts.
    u32::from_be(network_order_port) as u16
}

#[allow(
    clippy::too_many_arguments,
    reason = "the kernel wire record deliberately exposes each primitive field"
)]
#[inline(always)]
fn emit_network_event(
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
) -> Result<(), i32> {
    let event = NetworkEventWire::new(
        timestamp_ns,
        pid,
        tid,
        process_start_time_ns,
        protocol,
        address_family,
        direction,
        outcome,
        source,
        destination,
    );
    let output_result = NETWORK_EVENTS.output::<NetworkEventWire>(&event, 0);
    if output_result.is_err() {
        record_network_event_drop();
    }
    output_result
}

#[inline(always)]
fn read_socket_address_v4_context(ctx: &SockAddrContext) -> SocketAddressV4Snapshot {
    let context = ctx.sock_addr;
    // SAFETY: A cgroup socket-address program receives a verifier-owned
    // IPv4 bpf_sock_addr for this invocation. Every access is a volatile read
    // at a compile-time IPv4-valid field offset, and no reference escapes.
    unsafe {
        SocketAddressV4Snapshot {
            user_ip4: core::ptr::read_volatile(core::ptr::addr_of!((*context).user_ip4)),
            user_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).user_port)),
            socket_type: core::ptr::read_volatile(core::ptr::addr_of!((*context).type_)),
            protocol: core::ptr::read_volatile(core::ptr::addr_of!((*context).protocol)),
        }
    }
}

#[inline(always)]
fn read_socket_address_v6_context(ctx: &SockAddrContext) -> SocketAddressV6Snapshot {
    let context = ctx.sock_addr;
    // SAFETY: This is the IPv6 counterpart above. Only fields permitted for a
    // connect6 context are read, each through its constant field offset.
    unsafe {
        SocketAddressV6Snapshot {
            user_ip6: [
                core::ptr::read_volatile(core::ptr::addr_of!((*context).user_ip6[0])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).user_ip6[1])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).user_ip6[2])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).user_ip6[3])),
            ],
            user_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).user_port)),
            socket_type: core::ptr::read_volatile(core::ptr::addr_of!((*context).type_)),
            protocol: core::ptr::read_volatile(core::ptr::addr_of!((*context).protocol)),
        }
    }
}

#[inline(always)]
fn read_sockops_v4_context(ctx: &SockOpsContext) -> SockOpsV4Snapshot {
    let context = ctx.ops;
    // SAFETY: A passive-established IPv4 sockops callback exposes these four
    // fields. Each volatile read uses a constant offset from the original
    // verifier-owned context pointer; no derived pointer is retained.
    unsafe {
        SockOpsV4Snapshot {
            remote_ip4: core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_ip4)),
            local_ip4: core::ptr::read_volatile(core::ptr::addr_of!((*context).local_ip4)),
            remote_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_port)),
            local_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).local_port)),
        }
    }
}

#[inline(always)]
fn read_sockops_v6_context(ctx: &SockOpsContext) -> SockOpsV6Snapshot {
    let context = ctx.ops;
    // SAFETY: This is the IPv6 counterpart above. Reading each array element
    // separately preserves direct constant-offset context loads in eBPF.
    unsafe {
        SockOpsV6Snapshot {
            remote_ip6: [
                core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_ip6[0])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_ip6[1])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_ip6[2])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_ip6[3])),
            ],
            local_ip6: [
                core::ptr::read_volatile(core::ptr::addr_of!((*context).local_ip6[0])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).local_ip6[1])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).local_ip6[2])),
                core::ptr::read_volatile(core::ptr::addr_of!((*context).local_ip6[3])),
            ],
            remote_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).remote_port)),
            local_port: core::ptr::read_volatile(core::ptr::addr_of!((*context).local_port)),
        }
    }
}

#[inline(always)]
fn record_process_event_drop() {
    let Some(counter) = PROCESS_DROPS.get_ptr_mut(0) else {
        return;
    };

    // SAFETY: PerCpuArray lookup returned the u64 slot owned by the current
    // CPU. The pointer is used only for this invocation. Volatile operations
    // ensure LLVM emits the map-value load and store expected by the verifier.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot validated above and never
    // retains or shares the pointer outside the tracepoint invocation.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_pre_exec_attribution_loss() {
    let Some(counter) = PRE_EXEC_ATTRIBUTION_LOSSES.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: The map lookup returned the u64 slot owned by this CPU for the
    // current invocation; no pointer is retained across calls.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: The write uses the same per-CPU slot validated above.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_network_event_drop() {
    let Some(counter) = NETWORK_DROPS.get_ptr_mut(0) else {
        return;
    };

    // SAFETY: PerCpuArray lookup returned the u64 slot owned by the current
    // CPU. The pointer is copied and updated only during this invocation.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and does not retain it.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_network_correlation_failure() {
    let Some(counter) = NETWORK_CORRELATION_FAILURES.get_ptr_mut(0) else {
        return;
    };

    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. The
    // pointer is used only during this program invocation and is not shared.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_memory_event_drop() {
    let Some(counter) = MEMORY_DROPS.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. Copy and
    // update it only for this invocation without retaining the pointer.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_memory_correlation_failure() {
    let Some(counter) = MEMORY_CORRELATION_FAILURES.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. Copy and
    // update it only for this invocation without retaining the pointer.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_privilege_event_drop() {
    let Some(counter) = PRIVILEGE_DROPS.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. Copy and
    // update it only for this invocation without retaining the pointer.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_privilege_correlation_failure() {
    let Some(counter) = PRIVILEGE_CORRELATION_FAILURES.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. Copy and
    // update it only for this invocation without retaining the pointer.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn record_privilege_attribution_loss() {
    let Some(counter) = PRIVILEGE_ATTRIBUTION_LOSSES.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: PerCpuArray lookup returned the current CPU's u64 slot. Copy and
    // update it only for this invocation without retaining the pointer.
    let current = unsafe { core::ptr::read_volatile(counter) };
    // SAFETY: This writes the same current-CPU slot and retains no pointer.
    unsafe { core::ptr::write_volatile(counter, current.saturating_add(1)) };
}

#[inline(always)]
fn clear_memory_state_for_current_process(remove_process_state: bool) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if pid == 0 || (remove_process_state && pid != tid) {
        return;
    }
    clear_memory_state_for_pid(pid,remove_process_state);
}

#[inline(always)]
fn clear_memory_state_for_pid(pid:u32,remove_process_state:bool) {
    let _remove_range_result = TRACKED_MEMORY_RANGES.remove(pid);
    let _remove_memfd_result = TRACKED_MEMFD_DESCRIPTORS.remove(pid);
    let _remove_pending_exec_result = PENDING_MEMFD_EXECUTIONS.remove(pid);
    if remove_process_state {
        let _remove_process_result = PROCESS_STATES.remove(pid);
    }
}

#[inline(always)]
fn process_state(pid: u32) -> Option<ProcessState> {
    PROCESS_STATES.get_ptr(pid).map(|pointer| {
        // SAFETY: BPF_MAP_LOOKUP_ELEM returned this pointer for a ProcessState
        // map value. Copy it during this invocation and never retain it.
        unsafe { core::ptr::read_volatile(pointer) }
    }).filter(|state| BIRTH_MODE_ENABLED.load()==0 || state.reserved==BIRTH_STATE_MARKER)
}

#[inline(always)]
fn pending_thread_exec(pid: u32) -> Option<PendingThreadExec> {
    PENDING_THREAD_EXECS.get_ptr(pid).map(|pointer| {
        // SAFETY: The map lookup returned a value valid for this invocation.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn clear_pending_thread_exec_on_return() {
    if PRE_EXEC_THREAD_RECOVERY_ENABLED.load() == 0 {
        return;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    if let Some(pending) = pending_thread_exec(pid)
        && pending.tid == tid
    {
        let _remove_result = PENDING_THREAD_EXECS.remove(pid);
    }
}

#[inline(always)]
fn recover_thread_exec_state(
    ctx: &TracePointContext,
    pid: u32,
    success_time_ns: u64,
) -> Option<ProcessState> {
    // Only the isolated loader enables this branch after validating both
    // four-byte pid fields at these exact tracefs offsets.
    if read_tracepoint_u32(ctx, 12) != pid {
        record_pre_exec_attribution_loss();
        return None;
    }
    let old_tid = read_tracepoint_u32(ctx, 16);
    let pending = pending_thread_exec(pid)?;
    if pending.ambiguous != 0
        || old_tid == 0
        || pending.tid != old_tid
        || pending.tid == pid
        || pending.state.start_time_ns == 0
        || pending.state.start_time_ns >= pending.attempt_time_ns
        || pending.attempt_time_ns >= success_time_ns
    {
        record_pre_exec_attribution_loss();
        return None;
    }
    if PENDING_THREAD_EXECS.remove(pid).is_err() {
        record_pre_exec_attribution_loss();
        return None;
    }
    if PROCESS_STATES.insert(pid, pending.state, 0).is_err() {
        record_pre_exec_attribution_loss();
        return None;
    }
    Some(pending.state)
}

#[inline(always)]
fn pending_process_fault(pid: u32) -> Option<PendingProcessFault> {
    PENDING_PROCESS_FAULTS.get_ptr(pid).map(|pointer| {
        // SAFETY: The lookup returned a PendingProcessFault map value. Copy it
        // during this invocation and do not retain the verifier-owned pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn pending_memory_operation(pid_tgid: u64) -> Option<PendingMemoryOperation> {
    PENDING_MEMORY_OPERATIONS.get_ptr(pid_tgid).map(|pointer| {
        // SAFETY: The lookup returned a PendingMemoryOperation map value.
        // Copy it during this invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn pending_privilege_operation(pid_tgid: u64) -> Option<PendingPrivilegeOperation> {
    PENDING_PRIVILEGE_OPERATIONS
        .get_ptr(pid_tgid)
        .map(|pointer| {
            // SAFETY: The lookup returned a PendingPrivilegeOperation value.
            // Copy it during this invocation and never retain the pointer.
            unsafe { core::ptr::read_volatile(pointer) }
        })
}

#[inline(always)]
fn confirmed_effective_uid(pid_tgid: u64, process_start_time_ns: u64) -> Option<u32> {
    CONFIRMED_EFFECTIVE_UIDS
        .get_ptr(pid_tgid)
        .and_then(|pointer| {
            // SAFETY: The lookup returned a ConfirmedEffectiveUid map value. Copy
            // it during this invocation and never retain the verifier-owned pointer.
            let state = unsafe { core::ptr::read_volatile(pointer) };
            (state.process_start_time_ns == process_start_time_ns).then_some(state.effective_uid)
        })
}

#[inline(always)]
fn pending_process_access_operation(pid_tgid: u64) -> Option<PendingProcessAccessOperation> {
    PENDING_PROCESS_ACCESS_OPERATIONS
        .get_ptr(pid_tgid)
        .map(|pointer| {
            // SAFETY: The lookup returned a PendingProcessAccessOperation value.
            // Copy it during this invocation and never retain the pointer.
            unsafe { core::ptr::read_volatile(pointer) }
        })
}

#[inline(always)]
fn pending_proc_mem_write(pid_tgid: u64) -> Option<PendingProcMemWrite> {
    PENDING_PROC_MEM_WRITES.get_ptr(pid_tgid).map(|pointer| {
        // SAFETY: The lookup returned a PendingProcMemWrite map value. Copy it
        // during this invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn pending_memfd_create(pid_tgid: u64) -> Option<u8> {
    PENDING_MEMFD_CREATES.get_ptr(pid_tgid).map(|pointer| {
        // SAFETY: The lookup returned a u8 map value. Copy it during this
        // invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn tracked_memory_range(pid: u32) -> Option<TrackedMemoryRange> {
    TRACKED_MEMORY_RANGES.get_ptr(pid).map(|pointer| {
        // SAFETY: The lookup returned a TrackedMemoryRange map value. Copy it
        // during this invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn tracked_memfd_descriptor_matches(
    pid: u32,
    process_start_time_ns: u64,
    file_descriptor: i32,
) -> bool {
    let Some(pointer) = TRACKED_MEMFD_DESCRIPTORS.get_ptr(pid) else {
        return false;
    };
    // SAFETY: The lookup returned a TrackedMemfdDescriptor map value. Copy it
    // only after the null branch returned and never retain the pointer.
    let tracked = unsafe { core::ptr::read_volatile(pointer) };
    tracked.process_start_time_ns == process_start_time_ns
        && tracked.file_descriptor == file_descriptor
}

#[inline(always)]
fn tracked_memfd_file_descriptor(pid: u32, process_start_time_ns: u64) -> i64 {
    let Some(pointer) = TRACKED_MEMFD_DESCRIPTORS.get_ptr(pid) else {
        return -1;
    };
    // SAFETY: The lookup returned a TrackedMemfdDescriptor map value. Copy it
    // only after the null branch returned and never retain the pointer.
    let tracked = unsafe { core::ptr::read_volatile(pointer) };
    if tracked.process_start_time_ns == process_start_time_ns {
        i64::from(tracked.file_descriptor)
    } else {
        -1
    }
}

#[inline(always)]
fn pending_tcp_connect(socket_cookie: u64) -> Option<PendingTcpConnect> {
    PENDING_TCP_CONNECTS.get_ptr(socket_cookie).map(|pointer| {
        // SAFETY: BPF_MAP_LOOKUP_ELEM returned a PendingTcpConnect pointer.
        // Copy the value during this invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn recent_udp_send_timestamp(key: &UdpSendDedupKey) -> Option<u64> {
    RECENT_UDP_SENDS.get_ptr(key).map(|pointer| {
        // SAFETY: BPF_MAP_LOOKUP_ELEM returned this u64 value pointer. Copy it
        // during this invocation and never retain the pointer.
        unsafe { core::ptr::read_volatile(pointer) }
    })
}

#[inline(always)]
fn pending_inbound_connection(socket: *mut bpf_sock) -> Option<PendingInboundConnection> {
    // SAFETY: `socket` is a verifier-tracked full socket pointer. A zero flag
    // performs lookup only; copy the value immediately and retain no pointer.
    let stored = unsafe {
        bpf_sk_storage_get(
            PENDING_INBOUND_CONNECTIONS.as_ptr(),
            socket.cast(),
            core::ptr::null_mut(),
            0,
        )
        .cast::<PendingInboundConnection>()
    };
    if stored.is_null() {
        None
    } else {
        // SAFETY: `stored` is a valid map value tied to this socket invocation.
        Some(unsafe { core::ptr::read_volatile(stored) })
    }
}

#[inline(always)]
fn sockops_socket(ctx: &SockOpsContext) -> *mut bpf_sock {
    // SAFETY: `ctx.ops` is the verifier-owned sockops context, and `sk` is the
    // public full-socket field made available for this callback.
    unsafe { (*ctx.ops).__bindgen_anon_2.sk }
}

#[inline(always)]
fn read_tracepoint_u32(ctx: &TracePointContext, offset: usize) -> u32 {
    // SAFETY: The attaching loader validates each used four-byte pid_t field
    // in the kernel-exported fork or exec tracepoint format. Supported
    // offsets are u32-aligned direct context loads, avoiding GPL-restricted
    // probe-read helpers.
    unsafe { core::ptr::read(ctx.as_ptr().cast::<u8>().add(offset).cast::<u32>()) }
}

// Keep the two supported fork layouts in separate BPF subprograms. LLVM may
// otherwise merge their field offsets into a register and emit a modified
// tracepoint-context pointer, which stricter kernels reject at load time.
#[inline(never)]
fn read_dynamic_fork_pids(ctx: &TracePointContext) -> (u32, u32) {
    (read_tracepoint_u32(ctx, 12), read_tracepoint_u32(ctx, 20))
}

#[inline(never)]
fn read_inline_fork_pids(ctx: &TracePointContext) -> (u32, u32) {
    (read_tracepoint_u32(ctx, 24), read_tracepoint_u32(ctx, 44))
}

#[inline(always)]
fn read_tracepoint_u64(ctx: &TracePointContext, offset: usize) -> u64 {
    // SAFETY: The loader validates each used offset and eight-byte field size
    // against tracefs before attaching. Supported offsets are u64-aligned and
    // compile to direct context loads without probe-read helpers.
    unsafe { core::ptr::read(ctx.as_ptr().cast::<u8>().add(offset).cast::<u64>()) }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 12] = *b"Proprietary\0";
