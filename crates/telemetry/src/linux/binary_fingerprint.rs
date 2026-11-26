//! Explicit local SHA-256 inventory of one exact pinned Linux main executable.
//!
//! This primitive is not wired into daemon collection, events, host history,
//! features, alerts, or transport. A caller must invoke it deliberately.

use std::fs::{self, File, Metadata};
use std::os::unix::fs::{FileExt, MetadataExt};

use darkaegis_events::ProcessIdentity;
use darkaegis_linux_fanotify::process_start_time_ns;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Largest executable the local fingerprint prototype will read in full.
pub const MAX_FINGERPRINT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Content identity and pinned-file metadata obtained without retaining bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutableFingerprint {
    /// SHA-256 of every byte in the pinned file, encoded as lowercase hex.
    pub sha256_hex: String,
    /// Exact file size covered by the digest.
    pub file_size_bytes: u64,
    /// Linux device number of the pinned file.
    pub device_id: u64,
    /// Linux inode number of the pinned file.
    pub inode: u64,
}

/// File identity supplied by a separate, trusted exec-time observation.
///
/// A process generation or a pathname cannot supply this proof. This pair
/// prevents a delayed read from silently switching to a different inode, but
/// cannot detect a same-inode re-exec or content rewrite with restored metadata.
/// It is not by itself proof of one specific canonical exec event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedExecutableFile {
    /// Linux device number observed at successful execution.
    pub device_id: u64,
    /// Linux inode number observed at successful execution.
    pub inode: u64,
}

/// Kernel exec-source identity for one process generation and exec instance.
///
/// Both the event and each current-state observation must come from a trusted
/// kernel source. Constructing this value from a pathname or procfs start time
/// alone does not establish exec-event provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedExecSource {
    /// Exact process generation associated with the exec event.
    pub process: ProcessIdentity,
    /// Kernel task exec counter observed at successful execution.
    pub self_exec_id: u64,
    /// Major number from the kernel executable inode's superblock device.
    pub device_major: u32,
    /// Minor number from the kernel executable inode's superblock device.
    pub device_minor: u32,
    /// Kernel executable inode number observed at successful execution.
    pub inode: u64,
}

/// Sticky loss counters for the kernel current-exec collector session.
///
/// These must not be reset while a digest is being attributed. A nonzero
/// counter anywhere in the session makes source completeness uncertain, so
/// automatic attribution must stop until the collector is reconciled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecSourceCollectorHealth {
    /// Successful-exec source fields could not be read.
    pub read_failures: u64,
    /// Current-exec map could not be updated, including capacity failures.
    pub update_failures: u64,
    /// An exec-source record could not be emitted.
    pub ring_drops: u64,
    /// The terminating task's generation could not be read.
    pub exit_read_failures: u64,
    /// An existing exact-generation entry could not be deleted on exit.
    pub exit_delete_failures: u64,
}

impl ExecSourceCollectorHealth {
    /// True only when every source and lifecycle loss counter is zero.
    pub const fn is_clean(self) -> bool {
        self.read_failures == 0
            && self.update_failures == 0
            && self.ring_drops == 0
            && self.exit_read_failures == 0
            && self.exit_delete_failures == 0
    }
}

impl ExpectedExecSource {
    fn expected_file(self) -> Result<ExpectedExecutableFile, String> {
        if self.process.pid == 0
            || self
                .process
                .start_time_monotonic_ns
                .is_none_or(|start| start == 0)
            || self.self_exec_id == 0
            || self.inode == 0
            || self.device_major > 0xfff
            || self.device_minor > 0xfffff
        {
            return Err("complete kernel exec-source identity is required".to_owned());
        }
        Ok(ExpectedExecutableFile {
            device_id: libc::makedev(self.device_major, self.device_minor),
            inode: self.inode,
        })
    }
}

/// Hashes the exact current `/proc/PID/exe` file only after generation checks.
///
/// The function refuses missing generations, non-regular/empty/oversized
/// images, short or changing reads, and any observed change in process
/// generation or pinned/current file identity. It cannot prove immunity to an
/// adversary that mutates bytes and restores every checked metadata field
/// during the read; such stronger guarantees require a different kernel
/// provenance source. This call publishes or stores nothing by itself; the
/// returned digest is sensitive software-inventory metadata for the caller.
pub fn fingerprint_linux_executable(
    process: ProcessIdentity,
) -> Result<ExecutableFingerprint, String> {
    fingerprint_linux_executable_inner(process, None)
}

/// Hashes the current executable only if it retains an expected file identity.
///
/// The caller must obtain `expected_file` independently at the exact
/// successful-exec boundary. The current canonical exec event does not provide
/// it, so this function is not yet an automatic collection path. Matching the
/// file does not prove which same-file exec instance was observed.
pub fn fingerprint_linux_executable_for_file(
    process: ProcessIdentity,
    expected_file: ExpectedExecutableFile,
) -> Result<ExecutableFingerprint, String> {
    if expected_file.device_id == 0 || expected_file.inode == 0 {
        return Err("nonzero exec-time device and inode are required".to_owned());
    }
    fingerprint_linux_executable_inner(process, Some(expected_file))
}

/// Hashes only while a trusted current-exec observer agrees with `source`.
///
/// The observer is called before and after the pinned-file hash; an error or
/// mismatch refuses the result, including a same-file re-exec with a newer
/// `self_exec_id`. The existing generation, file and metadata checks still
/// apply. This is a local reconciliation primitive, **not** a daemon source:
/// the only current-state observer is an isolated kernel feasibility probe.
/// A later re-exec after the final check must be handled at publication.
pub fn fingerprint_linux_executable_for_exec_source(
    source: ExpectedExecSource,
    mut current_source: impl FnMut() -> Result<ExpectedExecSource, String>,
) -> Result<ExecutableFingerprint, String> {
    let expected_file = source.expected_file()?;
    if current_source()? != source {
        return Err("current exec instance differs before fingerprinting".to_owned());
    }
    let fingerprint = fingerprint_linux_executable_for_file(source.process, expected_file)?;
    if current_source()? != source {
        return Err("current exec instance changed during fingerprinting".to_owned());
    }
    Ok(fingerprint)
}

/// Hashes only when the exact current source and collector health remain valid.
///
/// Health is checked before source reconciliation and after the digest. Any
/// missing health observation or nonzero loss counter refuses attribution;
/// this is necessary because a failed exec read can leave an older map entry.
/// A separate publication-time check is still required to rule out a re-exec
/// after this function returns. This function does not start collection or
/// admit a digest to history.
pub fn fingerprint_linux_executable_for_exec_source_with_health(
    source: ExpectedExecSource,
    current_source: impl FnMut() -> Result<ExpectedExecSource, String>,
    mut health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
) -> Result<ExecutableFingerprint, String> {
    if !health()?.is_clean() {
        return Err("exec-source collector health is degraded before fingerprinting".to_owned());
    }
    let fingerprint = fingerprint_linux_executable_for_exec_source(source, current_source)?;
    if !health()?.is_clean() {
        return Err("exec-source collector health changed during fingerprinting".to_owned());
    }
    Ok(fingerprint)
}

fn fingerprint_linux_executable_inner(
    process: ProcessIdentity,
    expected_file: Option<ExpectedExecutableFile>,
) -> Result<ExecutableFingerprint, String> {
    if process.generation_domain != super::selected_generation_domain() {
        return Err("process generation domain differs from the selected source".to_owned());
    }
    let expected_start = process
        .start_time_monotonic_ns
        .filter(|start| *start != 0)
        .ok_or_else(|| "exact process generation is required".to_owned())?;
    if process.pid == 0 || process_start_time_ns(process.pid).ok() != Some(expected_start) {
        return Err("process generation changed before fingerprinting".to_owned());
    }
    let proc_exe = format!("/proc/{}/exe", process.pid);
    let file =
        File::open(&proc_exe).map_err(|error| format!("cannot pin main executable: {error}"))?;
    let before = file
        .metadata()
        .map_err(|error| format!("cannot stat pinned main executable: {error}"))?;
    if !before.is_file() || before.len() == 0 || before.len() > MAX_FINGERPRINT_FILE_BYTES {
        return Err(
            "pinned main executable is empty, non-regular, or over the read limit".to_owned(),
        );
    }
    if expected_file.is_some_and(|expected| !matches_expected_file(&before, expected)) {
        return Err("current main executable differs from exec-time file".to_owned());
    }
    if process_start_time_ns(process.pid).ok() != Some(expected_start) {
        return Err("process generation changed after executable pinning".to_owned());
    }
    let digest = hash_exact_file(&file, before.len())?;
    let pinned_after = file
        .metadata()
        .map_err(|error| format!("cannot restat pinned main executable: {error}"))?;
    let current = fs::metadata(&proc_exe)
        .map_err(|error| format!("cannot reconfirm current main executable: {error}"))?;
    if !same_file_snapshot(&before, &pinned_after)
        || !same_file_snapshot(&before, &current)
        || expected_file.is_some_and(|expected| {
            !matches_expected_file(&pinned_after, expected)
                || !matches_expected_file(&current, expected)
        })
        || process_start_time_ns(process.pid).ok() != Some(expected_start)
    {
        return Err(
            "main executable or process generation changed during fingerprinting".to_owned(),
        );
    }
    Ok(ExecutableFingerprint {
        sha256_hex: encode_hex(&digest),
        file_size_bytes: before.len(),
        device_id: before.dev(),
        inode: before.ino(),
    })
}

fn matches_expected_file(metadata: &Metadata, expected: ExpectedExecutableFile) -> bool {
    metadata.dev() == expected.device_id && metadata.ino() == expected.inode
}

fn same_file_snapshot(before: &Metadata, after: &Metadata) -> bool {
    after.is_file()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.nlink() == after.nlink()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn hash_exact_file(file: &File, expected_size: u64) -> Result<[u8; 32], String> {
    if expected_size == 0 || expected_size > MAX_FINGERPRINT_FILE_BYTES {
        return Err("fingerprint size is empty or exceeds the read limit".to_owned());
    }
    let mut hasher = Sha256::new();
    let mut remaining = expected_size;
    let mut offset = 0;
    let mut buffer = [0_u8; READ_CHUNK_BYTES];
    while remaining != 0 {
        let requested = usize::try_from(remaining.min(READ_CHUNK_BYTES as u64))
            .map_err(|_| "fingerprint read size overflow".to_owned())?;
        let read = file
            .read_at(&mut buffer[..requested], offset)
            .map_err(|error| format!("cannot read pinned executable: {error}"))?;
        if read == 0 {
            return Err("pinned executable ended before its recorded size".to_owned());
        }
        hasher.update(&buffer[..read]);
        let read = u64::try_from(read).map_err(|_| "fingerprint offset overflow".to_owned())?;
        offset = offset.saturating_add(read);
        remaining -= read;
    }
    if file
        .read_at(&mut buffer[..1], offset)
        .map_err(|error| format!("cannot confirm pinned executable end: {error}"))?
        != 0
    {
        return Err("pinned executable grew during fingerprinting".to_owned());
    }
    Ok(hasher.finalize().into())
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}
