//! Optional exact notification-delivery bindings. Historical observation only.
use crate::{ProcessAttribution, decode_record, exact_process_birth_enabled, monotonic_now_ns};
use std::{
    fs::File,
    io::{self, Read},
    os::fd::AsRawFd,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

/// Scalar witness from the original notification's retained kernel PID object.
#[derive(Clone, Copy, Debug)]
pub struct NotificationWitness {
    /// Kernel delivery time, not filesystem operation time.
    pub observed_ns: u64,
    /// Exact immutable task birth, zero when unavailable.
    pub birth_ns: u64,
    /// Kernel PID-object inode, never a kernel pointer.
    pub pidfs_ino: u64,
    /// Exact reader TGID/TID for this successful read.
    pub reader: u64,
    /// Original notification mask.
    pub mask: u64,
    /// Original actor TGID, zero when unavailable.
    pub pid: u64,
}
/// Completed read receipt. Record ordering is checked against actual returned
/// bytes before any individual witness can augment an event.
pub struct NotificationBatch {
    /// Unique process-lifetime read request.
    pub nonce: u64,
    /// Kernel-returned read length.
    pub returned: usize,
    /// Original release order for precisely this watcher/read.
    pub witnesses: Vec<NotificationWitness>,
}
/// Trusted native source installed once after exact birth-provider selection.
/// Implementations must remove request/proof state on every finish path.
pub trait NotificationIdentitySource: Send + Sync {
    /// Register a fresh bounded read on the current owned watcher descriptor.
    fn begin(&self, fd: i32, reader: u64) -> Result<u64, String>;
    /// Drain and consume the matching completed receipt; errors still clean up.
    fn finish(
        &self,
        reader: u64,
        nonce: u64,
        returned: Option<usize>,
    ) -> Result<NotificationBatch, String>;
}
static SOURCE: OnceLock<Arc<dyn NotificationIdentitySource>> = OnceLock::new();
static READS: AtomicU64 = AtomicU64::new(0);
static VERIFIED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static RECOVERED: AtomicU64 = AtomicU64::new(0);

/// Select the source before watcher reads. A replacement or legacy-domain
/// installation refuses; the source never grants live action authority.
pub fn install_notification_identity(
    source: Arc<dyn NotificationIdentitySource>,
) -> io::Result<()> {
    if !exact_process_birth_enabled() {
        return Err(io::Error::other(
            "notification witness requires exact task birth",
        ));
    }
    SOURCE
        .set(source)
        .map_err(|_| io::Error::other("notification identity source already selected"))
}
/// Source selected, read attempts, verified batches, refused witnesses and
/// recovered missing-pidfd observations. Counts are process-lifetime only.
pub fn notification_identity_counters() -> (bool, [u64; 4]) {
    (
        SOURCE.get().is_some(),
        [
            READS.load(Ordering::Relaxed),
            VERIFIED.load(Ordering::Relaxed),
            REFUSED.load(Ordering::Relaxed),
            RECOVERED.load(Ordering::Relaxed),
        ],
    )
}
pub(crate) fn recovered() {
    let _ = RECOVERED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(1))
    });
}
fn inc(value: &AtomicU64) {
    let _ = value.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(1))
    });
}

pub(crate) fn read(
    file: &File,
    buffer: &mut [u8],
) -> io::Result<(usize, Option<NotificationBatch>)> {
    let mut file = file;
    let Some(source) = SOURCE.get() else {
        return file.read(buffer).map(|n| (n, None));
    };
    // SAFETY: gettid takes no pointers and returns this live calling thread.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let Some(reader) = reader_id(tid as i64, std::process::id()) else {
        inc(&REFUSED);
        return file.read(buffer).map(|n| (n, None));
    };
    inc(&READS);
    let nonce = match source.begin(file.as_raw_fd(), reader) {
        Ok(nonce) if nonce != 0 => nonce,
        _ => {
            inc(&REFUSED);
            return file.read(buffer).map(|n| (n, None));
        }
    };
    let result = file.read(buffer);
    let receipt = source.finish(reader, nonce, result.as_ref().ok().copied());
    let bytes = result?;
    if bytes == 0 {
        return Ok((bytes, None));
    }
    match receipt {
        Ok(batch) if batch.nonce == nonce && batch.returned == bytes => Ok((bytes, Some(batch))),
        _ => {
            inc(&REFUSED);
            Ok((bytes, None))
        }
    }
}

/// Prove total count/order and every available actor before using any binding.
/// A failed copy adds an unmatched release witness and refuses the whole batch.
pub(crate) fn bind(
    bytes: &[u8],
    batch: Option<NotificationBatch>,
) -> Vec<Option<ProcessAttribution>> {
    let Some(batch) = batch else {
        return Vec::new();
    };
    let parsed = validate_batch(bytes, &batch);
    match parsed {
        Ok(value) => {
            inc(&VERIFIED);
            value
        }
        Err(_) => {
            inc(&REFUSED);
            Vec::new()
        }
    }
}
fn validate_batch(
    bytes: &[u8],
    batch: &NotificationBatch,
) -> io::Result<Vec<Option<ProcessAttribution>>> {
    if batch.nonce == 0
        || batch.returned != bytes.len()
        || bytes.is_empty()
        || bytes.len() > 4096
        || batch.witnesses.len() > 128
    {
        return Err(io::Error::other("invalid notification batch bounds"));
    }
    // SAFETY: gettid takes no pointers and returns this live calling thread.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let reader = reader_id(tid as i64, std::process::id())
        .ok_or_else(|| io::Error::other("invalid reader TID"))?;
    let now = monotonic_now_ns()?;
    let mut remaining = bytes;
    let mut result = Vec::new();
    for witness in &batch.witnesses {
        let (record, length) = decode_record(remaining)?;
        if witness.reader != reader
            || witness.observed_ns > now
            || now - witness.observed_ns > 5_000_000_000
            || record.mask & 0x510d != witness.mask & 0x510d
        {
            return Err(io::Error::other("notification read witness mismatch"));
        }
        let process = if witness.birth_ns == 0 {
            None
        } else {
            if witness.pid == 0
                || witness.pid > u64::from(u32::MAX)
                || witness.pidfs_ino == 0
                || witness.birth_ns > witness.observed_ns
                || record.pid as i64 != witness.pid as i64
            {
                return Err(io::Error::other("notification actor witness mismatch"));
            }
            Some(ProcessAttribution {
                pid: witness.pid as u32,
                start_time_monotonic_ns: witness.birth_ns,
            })
        };
        result.push(process);
        remaining = &remaining[length..];
    }
    if !remaining.is_empty() {
        return Err(io::Error::other("notification witness count mismatch"));
    }
    Ok(result)
}

fn reader_id(tid: i64, pid: u32) -> Option<u64> {
    let tid = u32::try_from(tid).ok().filter(|v| *v != 0)?;
    (pid != 0).then_some((u64::from(pid) << 32) | u64::from(tid))
}

pub(crate) fn attribution(
    reported_pid: i32,
    pidfd: Option<&std::os::fd::OwnedFd>,
    witness: Option<ProcessAttribution>,
) -> Result<ProcessAttribution, crate::AttributionFailure> {
    let pid = u32::try_from(reported_pid)
        .ok()
        .filter(|v| *v != 0)
        .ok_or(crate::AttributionFailure::MissingReportedPid)?;
    if let Some(fd) = pidfd {
        let process = crate::stable_process_attribution(pid, fd)
            .map_err(|_| crate::AttributionFailure::GenerationUnavailable)?;
        if witness.is_some_and(|value| value != process) {
            return Err(crate::AttributionFailure::GenerationUnavailable);
        }
        Ok(process)
    } else if let Some(process) = witness.filter(|p| p.pid == pid && p.start_time_monotonic_ns != 0)
    {
        recovered();
        Ok(process)
    } else {
        Err(crate::AttributionFailure::MissingPidfd)
    }
}
