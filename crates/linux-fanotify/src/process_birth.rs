//! Immutable generation selection. Legacy and exact domains never mix in one
//! process; an unavailable exact reader cannot fall back to procfs clock ticks.
use crate::task_identity::{PinnedBirthReader, pin_task, read_kernel_task_identity};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

enum Provider {
    Legacy,
    Exact {
        reader: OwnedFd,
        pidfds: PinnedBirthReader,
    },
}
static PROVIDER: OnceLock<Provider> = OnceLock::new();
static LIVE_READS: AtomicU64 = AtomicU64::new(0);
static LIVE_FAILURES: AtomicU64 = AtomicU64::new(0);
static HISTORICAL_READS: AtomicU64 = AtomicU64::new(0);
static HISTORICAL_FAILURES: AtomicU64 = AtomicU64::new(0);
fn provider() -> &'static Provider {
    PROVIDER.get_or_init(|| Provider::Legacy)
}

/// Whether this process selected the immutable exact kernel-birth domain.
/// Calling this locks the legacy selection when no source has been installed.
pub fn exact_process_birth_enabled() -> bool {
    matches!(provider(), Provider::Exact { .. })
}

/// Install a qualified, explicitly opted-in source before any identity reader
/// or normalizer is initialized. The supplied descriptors are retained for the
/// process lifetime. Installation after legacy selection or a second install
/// refuses; no caller can change the domain of already-published records.
pub fn install_exact_process_birth(reader: OwnedFd, pidfds: OwnedFd) -> io::Result<()> {
    // Birth and cache age are host-monotonic. Refuse a private time namespace
    // rather than mixing its libc clock offset with the kernel source's time.
    if std::fs::read_link("/proc/self/ns/time")? != std::fs::read_link("/proc/1/ns/time")? {
        return Err(crate::invalid_data(
            "exact process generation requires the host time namespace",
        ));
    }
    let pid = std::process::id();
    let pin = pin_task(pid)?;
    let identity = read_kernel_task_identity(reader.as_fd(), pin.as_fd(), pid)?;
    let pidfds = PinnedBirthReader::new(pidfds)?;
    let retained = pidfds.read(pin.as_fd(), pid, identity.timestamp_ns, 300_000_000_000)?;
    if retained.start_monotonic_ns != identity.start_monotonic_ns {
        return Err(crate::invalid_data(
            "exact reader and pidfd source disagree",
        ));
    }
    PROVIDER
        .set(Provider::Exact { reader, pidfds })
        .map_err(|_| io::Error::other("process generation source already selected"))
}

/// Nanosecond precision shared by the selected source and live identity reader.
pub fn process_generation_precision_ns() -> io::Result<u64> {
    if exact_process_birth_enabled() {
        Ok(1)
    } else {
        crate::process_clock_tick_ns()
    }
}

/// Read the exact live task and executable epoch through the selected provider.
/// The original pidfd must remain live before and after the bounded iterator.
/// Legacy selection and unavailable exact metadata refuse without fallback.
pub fn pinned_exact_task_identity(
    pid: u32,
    pidfd: BorrowedFd<'_>,
) -> io::Result<crate::task_identity::KernelTaskIdentity> {
    let Provider::Exact { reader, .. } = provider() else {
        return Err(crate::invalid_data(
            "exact task identity source is not selected",
        ));
    };
    LIVE_READS.fetch_add(1, Ordering::Relaxed);
    let result = read_kernel_task_identity(reader.as_fd(), pidfd, pid);
    if result.is_err() {
        LIVE_FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    result
}

/// Optional observational sample. Expected process exits are counted by the
/// calling observer rather than reported as failures of control identity reads.
/// This uses the same pinned kernel proof and never falls back to procfs ticks.
pub fn observed_pinned_exact_task_identity(
    pid: u32,
    pidfd: BorrowedFd<'_>,
) -> io::Result<crate::task_identity::KernelTaskIdentity> {
    let Provider::Exact { reader, .. } = provider() else {
        return Err(crate::invalid_data(
            "exact task identity source is not selected",
        ));
    };
    read_kernel_task_identity(reader.as_fd(), pidfd, pid)
}

/// Current host-kernel monotonic time, excluding suspended time.
pub fn monotonic_now_ns() -> io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one initialized timespec during this call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let seconds =
        u64::try_from(time.tv_sec).map_err(|_| crate::invalid_data("negative monotonic time"))?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(time.tv_nsec as u64))
        .ok_or_else(|| crate::invalid_data("monotonic clock overflow"))
}

pub(crate) fn exact_live_birth(pid: u32, pidfd: BorrowedFd<'_>) -> Option<io::Result<u64>> {
    let Provider::Exact { reader, .. } = provider() else {
        return None;
    };
    LIVE_READS.fetch_add(1, Ordering::Relaxed);
    let result =
        read_kernel_task_identity(reader.as_fd(), pidfd, pid).map(|id| id.start_monotonic_ns);
    if result.is_err() {
        LIVE_FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    Some(result)
}
pub(crate) fn exact_event_birth(pid: u32, pidfd: BorrowedFd<'_>) -> Option<io::Result<u64>> {
    let Provider::Exact { pidfds, .. } = provider() else {
        return None;
    };
    // The original event pidfd binds the immutable birth after exit as well as
    // while live. Prefer this bounded lookup over a fresh task iterator. Cache
    // misses/expiry still require exact live proof; never a numeric-PID guess.
    HISTORICAL_READS.fetch_add(1, Ordering::Relaxed);
    let cached = pidfds
        .read_current(pidfd, pid, 300_000_000_000)
        .map(|id| id.start_monotonic_ns);
    if let Ok(birth) = cached {
        return Some(Ok(birth));
    }
    let result = exact_live_birth(pid, pidfd)
        .unwrap_or_else(|| Err(io::Error::other("exact identity provider unavailable")));
    if result.is_err() {
        HISTORICAL_FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    Some(result)
}
pub(crate) fn exact_unpinned_live_birth(pid: u32) -> Option<io::Result<u64>> {
    if !exact_process_birth_enabled() {
        return None;
    }
    let pin = match pin_task(pid) {
        Ok(pin) => pin,
        Err(error) => {
            LIVE_READS.fetch_add(1, Ordering::Relaxed);
            LIVE_FAILURES.fetch_add(1, Ordering::Relaxed);
            return Some(Err(error));
        }
    };
    exact_live_birth(pid, pin.as_fd())
}
/// Cumulative live reads/refusals and historical event lookups/refusals. These
/// are source-health counters; a historical hit never makes a live target ready.
pub fn process_birth_read_counters() -> [u64; 4] {
    [
        LIVE_READS.load(Ordering::Relaxed),
        LIVE_FAILURES.load(Ordering::Relaxed),
        HISTORICAL_READS.load(Ordering::Relaxed),
        HISTORICAL_FAILURES.load(Ordering::Relaxed),
    ]
}
