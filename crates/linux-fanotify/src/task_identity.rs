//! Safe, bounded access to an explicitly loaded GPL task-identity iterator.
//! The explicit exact-birth provider selects this reader; legacy identities
//! retain their own procfs contract without a live-domain fallback.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

const BPF_LINK_CREATE: u32 = 28;
const BPF_ITER_CREATE: u32 = 33;
const BPF_TRACE_ITER: u32 = 28;

/// Historical process birth bound to a kernel-issued pidfs descriptor. This
/// identifies an observation after exit; it never authorizes live response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedTaskBirth {
    /// Source observation time used to bound cache age.
    pub timestamp_ns: u64,
    /// Exact monotonic thread-group birth.
    pub start_monotonic_ns: u64,
    /// Exact boot-time birth, kept separate from the canonical domain.
    pub start_boottime_ns: u64,
    /// Global thread-group ID observed by the source.
    pub pid: u32,
}

/// Resolve a retained birth using the original event pidfd's kernel inode.
/// Requires 64-bit pidfs; anonymous-inode pidfds and ordinary files refuse.
/// Missing/expired entries never fall back to a numeric-PID lookup.
/// Owning handle whose immutable map ABI is checked once. The retained FD
/// prevents replacement/reuse of the checked kernel map between lookups.
pub struct PinnedBirthReader {
    map: OwnedFd,
}
impl PinnedBirthReader {
    /// Validate the full value/key ABI before accepting an owned map FD.
    pub fn new(map: OwnedFd) -> io::Result<Self> {
        validate_birth_map(map.as_fd())?;
        Ok(Self { map })
    }
    /// Exact observational birth, with the same pidfs/PID/age checks as the
    /// stateless reader. A hit never supplies live response authority.
    pub fn read(
        &self,
        pidfd: BorrowedFd<'_>,
        pid: u32,
        now_ns: u64,
        max_age_ns: u64,
    ) -> io::Result<PinnedTaskBirth> {
        read_validated_birth(self.map.as_fd(), pidfd, pid, max_age_ns, || Ok(now_ns))
    }
    /// Read an event's retained birth against the clock after the map lookup.
    /// The same kernel PID object may refresh its entry during the lookup.
    pub fn read_current(
        &self,
        pidfd: BorrowedFd<'_>,
        pid: u32,
        max_age_ns: u64,
    ) -> io::Result<PinnedTaskBirth> {
        read_validated_birth(
            self.map.as_fd(),
            pidfd,
            pid,
            max_age_ns,
            crate::monotonic_now_ns,
        )
    }
}

/// Stateless observational lookup; validates the supplied map ABI on each call.
pub fn read_pinned_task_birth(
    map: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    pid: u32,
    now_ns: u64,
    max_age_ns: u64,
) -> io::Result<PinnedTaskBirth> {
    validate_birth_map(map)?;
    read_validated_birth(map, pidfd, pid, max_age_ns, || Ok(now_ns))
}

fn validate_birth_map(map: BorrowedFd<'_>) -> io::Result<()> {
    #[repr(C)]
    #[derive(Default)]
    struct MapInfo {
        kind: u32,
        id: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        flags: u32,
    }
    #[repr(C)]
    struct InfoAttr {
        fd: u32,
        len: u32,
        info: u64,
    }
    let mut info = MapInfo::default();
    let info_attr = InfoAttr {
        fd: map.as_raw_fd() as u32,
        len: size_of::<MapInfo>() as u32,
        info: (&mut info as *mut MapInfo) as u64,
    };
    // SAFETY: this bounded BPF info request writes at most the supplied size
    // into an initialized C-compatible MapInfo that lives through the call.
    if unsafe { libc::syscall(libc::SYS_bpf, 15, &info_attr, size_of::<InfoAttr>()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Map lookup writes the map's value size, not the Rust buffer size. Check
    // the exact ABI first even though production callers pass our own map FD.
    if info.kind != 9 || info.key_size != 8 || info.value_size != 32 || info.max_entries != 65536 {
        return Err(super::invalid_data("invalid pinned birth map ABI"));
    }
    Ok(())
}

fn read_validated_birth(
    map: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    pid: u32,
    max_age_ns: u64,
    sample_now: impl FnOnce() -> io::Result<u64>,
) -> io::Result<PinnedTaskBirth> {
    if cfg!(target_pointer_width = "32") || pid == 0 || max_age_ns == 0 {
        return Err(super::invalid_data("unsupported pinned birth query"));
    }
    // SAFETY: statfs is zero-initialized and writable for the synchronous
    // fstatfs call. No pointer escapes and the borrowed FD remains owned.
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(pidfd.as_raw_fd(), &mut filesystem) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if filesystem.f_type as u64 != 0x50494446 {
        return Err(super::invalid_data(
            "pinned birth requires a pidfs descriptor",
        ));
    }
    let descriptor = File::from(pidfd.try_clone_to_owned()?);
    let inode = descriptor.metadata()?.ino();
    if inode == 0 {
        return Err(super::invalid_data("pidfd has no kernel inode"));
    }
    let mut value = [0u64; 4];
    #[repr(C)]
    struct Lookup {
        map_fd: u32,
        reserved: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let attr = Lookup {
        map_fd: map.as_raw_fd() as u32,
        reserved: 0,
        key: (&inode as *const u64) as u64,
        value: (value.as_mut_ptr()) as u64,
        flags: 0,
    };
    // SAFETY: the initialized C-compatible attr refers to a live 8-byte key
    // and writable 32-byte value throughout this synchronous map lookup.
    if unsafe { libc::syscall(libc::SYS_bpf, 1, &attr, size_of::<Lookup>()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let now_ns = sample_now()?;
    let bytes = value
        .into_iter()
        .flat_map(u64::to_ne_bytes)
        .collect::<Vec<_>>();
    let result = PinnedTaskBirth {
        timestamp_ns: super::read_u64(&bytes, 0)?,
        start_monotonic_ns: super::read_u64(&bytes, 8)?,
        start_boottime_ns: super::read_u64(&bytes, 16)?,
        pid: super::read_u32(&bytes, 24)?,
    };
    if result.pid != pid
        || super::read_u32(&bytes, 28)? != 0
        || result.start_monotonic_ns == 0
        || result.start_boottime_ns == 0
        || result.timestamp_ns < result.start_monotonic_ns
        || now_ns < result.timestamp_ns
        || now_ns - result.timestamp_ns > max_age_ns
    {
        return Err(super::invalid_data(
            "pinned birth is incomplete, expired or mismatched",
        ));
    }
    Ok(result)
}

/// Exact kernel task metadata, distinct from procfs clock ticks and fork time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTaskIdentity {
    /// Kernel monotonic observation time.
    pub timestamp_ns: u64,
    /// Thread-group leader's exact monotonic birth, preserved across exec.
    pub start_monotonic_ns: u64,
    /// Thread-group leader's exact boot-time birth; includes suspend time.
    pub start_boottime_ns: u64,
    /// Observed real parent's thread-group monotonic birth.
    pub parent_start_monotonic_ns: u64,
    /// Executing task's exec epoch, not a process-generation substitute.
    pub self_exec_id: u64,
    /// Global thread-group ID; namespace confinement is checked by the caller.
    pub pid: u32,
    /// Global task ID.
    pub tid: u32,
    /// Observed real parent's global thread-group ID.
    pub parent_pid: u32,
    /// Zero for live reads, one fork, two exec, three individual thread exit.
    pub kind: u32,
}

impl KernelTaskIdentity {
    /// Decodes one fixed-size record without alignment or pointer assumptions.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != 56 {
            return Err(super::invalid_data("invalid task-identity record length"));
        }
        Ok(Self {
            timestamp_ns: super::read_u64(bytes, 0)?,
            start_monotonic_ns: super::read_u64(bytes, 8)?,
            start_boottime_ns: super::read_u64(bytes, 16)?,
            parent_start_monotonic_ns: super::read_u64(bytes, 24)?,
            self_exec_id: super::read_u64(bytes, 32)?,
            pid: super::read_u32(bytes, 40)?,
            tid: super::read_u32(bytes, 44)?,
            parent_pid: super::read_u32(bytes, 48)?,
            kind: super::read_u32(bytes, 52)?,
        })
    }
}

#[repr(C)]
struct TaskIteratorInfo {
    tid: u32,
    pid: u32,
    pid_fd: u32,
}

#[repr(C)]
struct IteratorLinkAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
    iter_info: u64,
    iter_info_len: u32,
    reserved: u32,
}

fn bpf_fd<T>(command: u32, attr: &T) -> io::Result<OwnedFd> {
    // SAFETY: attr is initialized, C-compatible at every call, lives throughout the
    // synchronous syscall, and its exact size is supplied. No pointer escapes.
    let raw = unsafe { libc::syscall(libc::SYS_bpf, command, attr, size_of::<T>()) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: each successful BPF operation here returns one fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}

/// Opens a pidfd for subsequent exact identity queries. No signal is sent.
pub fn pin_task(pid: u32) -> io::Result<OwnedFd> {
    if pid == 0 {
        return Err(super::invalid_data("zero process ID"));
    }
    // SAFETY: pidfd_open takes only scalar arguments; flags must be zero.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd_open has returned a fresh descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}

fn require_live_pid(pidfd: BorrowedFd<'_>, expected: u32) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll references one initialized pollfd and never waits.
    let result = unsafe { libc::poll(&mut poll, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result != 0 || poll.revents != 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pinned process has exited",
        ));
    }
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let actual = info.lines().find_map(|line| line.strip_prefix("Pid:\t"));
    if actual.and_then(|pid| pid.parse::<u32>().ok()) != Some(expected) {
        return Err(super::invalid_data(
            "pidfd does not identify the selected process",
        ));
    }
    Ok(())
}

/// Reads exactly one selected task under a live pidfd before/after guard.
///
/// `program` must be the loaded `da_task_identity` GPL iterator. There is no
/// procfs-tick fallback. The TID restriction avoids a whole-system or whole-
/// thread-group scan. Exited, reused, mismatched and namespace-translated PIDs
/// are refused. Parent metadata is an observation, not a pinned parent claim.
pub fn read_kernel_task_identity(
    program: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    pid: u32,
) -> io::Result<KernelTaskIdentity> {
    require_live_pid(pidfd, pid)?;
    let info = TaskIteratorInfo {
        tid: pid,
        pid: 0,
        pid_fd: 0,
    };
    let attr = IteratorLinkAttr {
        prog_fd: program.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: (&info as *const TaskIteratorInfo) as u64,
        iter_info_len: size_of::<TaskIteratorInfo>() as u32,
        reserved: 0,
    };
    let link = bpf_fd(BPF_LINK_CREATE, &attr)?;
    let create = [link.as_fd().as_raw_fd() as u32, 0];
    let iterator = bpf_fd(BPF_ITER_CREATE, &create)?;
    let mut file = File::from(iterator);
    let mut bytes = [0u8; 57]; // bounded: reject absent, extra and partial records
    let mut used = 0;
    while used < bytes.len() {
        let count = match file.read(&mut bytes[used..]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        used += count;
    }
    require_live_pid(pidfd, pid)?;
    let value = KernelTaskIdentity::decode(&bytes[..used])?;
    if value.pid != pid
        || value.tid != pid
        || value.kind != 0
        || value.start_monotonic_ns == 0
        || value.start_boottime_ns == 0
        || value.timestamp_ns < value.start_monotonic_ns
    {
        return Err(super::invalid_data(
            "task identity is incomplete or outside the host namespace",
        ));
    }
    Ok(value)
}
