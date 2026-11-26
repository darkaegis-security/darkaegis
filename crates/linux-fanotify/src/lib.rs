//! Small safe wrapper around the Linux fanotify notification interface.
//!
//! This crate is the sole reviewed unsafe boundary for Phase 8 filesystem
//! collection. The exported API owns every kernel-provided file descriptor and
//! never exposes a caller-controlled raw pointer or raw descriptor.

#![cfg(target_os = "linux")]

use std::ffi::{CString, OsStr};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

mod access;
pub use access::{AccessEvent, FanotifyAccessWatcher};
mod permission;
pub use permission::{ExecPermissionEvent, ExecPermissionRecord, ExecPermissionWatcher};

pub mod notification_identity;
mod process_birth;
pub mod task_identity;
pub use process_birth::{
    exact_process_birth_enabled, install_exact_process_birth, monotonic_now_ns,
    observed_pinned_exact_task_identity, pinned_exact_task_identity, process_birth_read_counters,
    process_generation_precision_ns,
};

use object::Object;

const EVENT_METADATA_SIZE: usize = 24;
const EVENT_INFO_HEADER_SIZE: usize = 4;
const PIDFD_INFO_SIZE: usize = 8;
const FID_INFO_PREFIX_SIZE: usize = 20;
const FILE_HANDLE_HEADER_SIZE: usize = 8;
const MAX_FILE_HANDLE_BYTES: usize = 128;
// Descriptor-mode close-write records install both an event FD and a PIDFD in
// the reader during `read(2)`. Linux can return a successfully copied prefix
// without an error when descriptor allocation fails partway through a larger
// read, leaving userspace unable to account for the omitted record. A 4 KiB
// batch admits at most 128 normal 32-byte PIDFD records and therefore no more
// than 256 newly installed descriptors, safely below the common 1,024-FD soft
// limit while still amortizing the read syscall.
const READ_BUFFER_SIZE: usize = 4 * 1024;
const MAX_EXEC_IMPORT_INSPECTION_BYTES: u64 = 2 * 1024 * 1024;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// One successfully resolved close-after-write notification.
#[derive(Debug)]
pub struct CloseWriteEvent {
    process: ProcessAttribution,
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
}

impl CloseWriteEvent {
    /// Returns the stable process identity associated with the write.
    pub const fn process(&self) -> ProcessAttribution {
        self.process
    }

    /// Returns the lossless path obtained from the event file descriptor.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the device number reported by `fstat` on the event descriptor.
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Returns the inode number reported by `fstat` on the event descriptor.
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    /// Returns Linux mode and object-type bits from `fstat`.
    pub const fn mode(&self) -> u32 {
        self.mode
    }
}

/// One successfully resolved executable-open notification.
#[derive(Debug)]
pub struct OpenExecEvent {
    process: ProcessAttribution,
    pidfd: Option<OwnedFd>,
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    size_bytes: u64,
    event_file: File,
}

impl OpenExecEvent {
    /// Returns the stable process identity associated with the open.
    pub const fn process(&self) -> ProcessAttribution {
        self.process
    }

    /// Returns the lossless path obtained from the event file descriptor.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the device number reported by `fstat` on the event descriptor.
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Returns the inode number reported by `fstat` on the event descriptor.
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    /// Returns Linux mode and object-type bits from `fstat`.
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Returns the file length from the executable-open event descriptor.
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Bounded static ELF import observation from the executable-open FD.
    /// `None` means unreadable, unsupported, static, or above the size cap.
    pub fn process_launch_imports(&self) -> Option<bool> {
        inspect_process_launch_imports(&self.event_file, self.size_bytes)
    }

    /// Transfers the original process handle to a caller correlating this
    /// candidate with a later successful exec. Historical delivery proof never
    /// creates a live handle when the kernel supplied no event pidfd.
    pub fn into_identity_pin(self) -> Option<ProcessIdentityPin> {
        self.pidfd.map(|pidfd| ProcessIdentityPin { pidfd })
    }
}

/// A kernel-owned reference to the process that opened an executable image.
/// Unlike a PID plus procfs clock tick, this cannot silently refer to a later
/// process that reused the same numeric PID.
#[derive(Debug)]
pub struct ProcessIdentityPin {
    pidfd: OwnedFd,
}

impl ProcessIdentityPin {
    /// Whether the original process has not yet exited. An unreadable or
    /// otherwise invalid handle cannot be evidence of continuity.
    pub fn is_live(&self) -> io::Result<bool> {
        let mut descriptor = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: descriptor is a valid, mutable pollfd owned by this
            // stack frame; the call neither transfers nor closes the PIDFD.
            let result = unsafe { libc::poll(&raw mut descriptor, 1, 0) };
            if result == 0 {
                return Ok(true);
            }
            if result > 0 {
                return Ok(false);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// One successfully resolved file-creation notification.
#[derive(Debug)]
pub struct CreateEvent {
    process: ProcessAttribution,
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
}

impl CreateEvent {
    /// Returns the stable process identity associated with the creation.
    pub const fn process(&self) -> ProcessAttribution {
        self.process
    }

    /// Returns the lossless path reconstructed from the parent handle and name.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the device number of the exact target file handle.
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Returns the inode number of the exact target file handle.
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    /// Returns Linux mode and object-type bits from the exact target handle.
    pub const fn mode(&self) -> u32 {
        self.mode
    }
}

/// One successfully resolved metadata-change notification.
#[derive(Debug)]
pub struct AttributeEvent {
    process: ProcessAttribution,
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
}

impl AttributeEvent {
    /// Returns the stable process identity associated with the change.
    pub const fn process(&self) -> ProcessAttribution {
        self.process
    }

    /// Returns the lossless path reconstructed from file-handle records.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the device number of the exact target file handle.
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Returns the inode number of the exact target file handle.
    pub const fn inode(&self) -> u64 {
        self.inode
    }

    /// Returns Linux mode and object-type bits after the metadata change.
    pub const fn mode(&self) -> u32 {
        self.mode
    }
}

/// PID plus the boot-relative process start time proven while holding a PIDFD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessAttribution {
    /// Process identifier reported by fanotify.
    pub pid: u32,
    /// Start time converted from `/proc/<pid>/stat` clock ticks to nanoseconds.
    pub start_time_monotonic_ns: u64,
}

/// What prevented attribution; no guessed actor or sensitive event content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributionFailure {
    /// Kernel metadata did not supply a positive actor PID.
    MissingReportedPid,
    /// The event did not include its required kernel pidfd.
    MissingPidfd,
    /// Neither retained pidfd-bound nor live exact birth could be verified.
    GenerationUnavailable,
}

/// A notification or an explicitly accounted collection loss.
#[derive(Debug)]
pub enum FanotifyEvent {
    /// A close-after-write event with a stable process identity and exact path.
    CloseWrite(CloseWriteEvent),
    /// Non-permission regular-file access; never an executable selection.
    Accessed(AccessEvent),
    /// A creation event with stable actor and target identities.
    Create(CreateEvent),
    /// A metadata-change event with stable actor and target identities.
    AttributeChanged(AttributeEvent),
    /// A file opened as a candidate executable image.
    OpenExec(OpenExecEvent),
    /// The kernel fanotify queue overflowed and discarded one or more events.
    QueueOverflow,
    /// The event path or file metadata could not be resolved while its FD lived.
    PathResolutionLost {
        /// PID reported in the event metadata when it was valid.
        reported_pid: Option<u32>,
    },
    /// A valid kernel creation basename is outside an explicit watcher suffix.
    FilteredCreation,
    /// PIDFD validation or process start-time enrichment could not be completed.
    AttributionLost {
        /// PID reported in the event metadata when it was valid.
        reported_pid: Option<u32>,
        /// Exact resolved path, retained so policy can discard out-of-scope loss.
        path: PathBuf,
        /// Precise failed proof category, without claiming an exited actor.
        reason: AttributionFailure,
    },
}

/// Nonblocking close-after-write notification group.
#[derive(Debug)]
pub struct FanotifyCloseWriteWatcher {
    group: File,
}

impl FanotifyCloseWriteWatcher {
    /// Creates a PIDFD-reporting group and marks one directory.
    ///
    /// This proof-of-concept mark covers the directory and its immediate
    /// children. Recursive policy and mount/filesystem mark selection remain a
    /// later collector checkpoint.
    pub fn watch_directory(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fanotify watch path must be absolute",
            ));
        }
        if !path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fanotify watch path must name a directory",
            ));
        }

        let watcher = Self::new_group()?;
        watcher.add_mark(
            path,
            libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR,
            libc::FAN_CLOSE_WRITE | libc::FAN_EVENT_ON_CHILD,
        )?;
        Ok(watcher)
    }

    /// Creates one group and marks every mount containing the supplied paths.
    ///
    /// Mount marks cover all directories and files recursively. Callers must
    /// filter resolved paths before handing events to downstream consumers.
    pub fn watch_mounts(paths: &[PathBuf]) -> io::Result<Self> {
        if paths.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one fanotify mount path is required",
            ));
        }
        let watcher = Self::new_group()?;
        for path in paths {
            if !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fanotify mount path must be absolute",
                ));
            }
            watcher.add_mark(
                path,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                libc::FAN_CLOSE_WRITE,
            )?;
        }
        Ok(watcher)
    }

    fn new_group() -> io::Result<Self> {
        let init_flags =
            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_PIDFD;
        let event_flags = u32::try_from(libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC)
            .map_err(|_| io::Error::other("fanotify event flags exceed u32"))?;

        // SAFETY: fanotify_init has no pointer arguments. A successful call
        // returns a new descriptor owned exclusively by this process.
        let raw_group = unsafe { libc::fanotify_init(init_flags, event_flags) };
        if raw_group < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw_group is a fresh descriptor returned by fanotify_init and
        // has not been wrapped or closed anywhere else.
        let group = unsafe { File::from_raw_fd(raw_group) };
        Ok(Self { group })
    }

    fn add_mark(&self, path: &Path, flags: libc::c_uint, mask: u64) -> io::Result<()> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "fanotify mark path contains a NUL byte",
            )
        })?;
        // SAFETY: path is a live NUL-terminated string; group is an open
        // fanotify descriptor; AT_FDCWD is valid for this absolute path.
        let mark_result = unsafe {
            libc::fanotify_mark(
                self.group.as_raw_fd(),
                flags,
                mask,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if mark_result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Drains one currently available kernel batch.
    ///
    /// `WouldBlock` means readiness was consumed by another read and should be
    /// retried after the descriptor becomes readable again.
    pub fn read_events(&self) -> io::Result<Vec<FanotifyEvent>> {
        let mut buffer = [0_u8; READ_BUFFER_SIZE];
        let (bytes_read, receipt) = notification_identity::read(&self.group, &mut buffer)?;
        if bytes_read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fanotify group returned end of file",
            ));
        }

        let bindings = notification_identity::bind(&buffer[..bytes_read], receipt);
        decode_batch_bound(&buffer[..bytes_read], &bindings)
    }
}

impl AsFd for FanotifyCloseWriteWatcher {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.group.as_fd()
    }
}

impl AsRawFd for FanotifyCloseWriteWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_raw_fd()
    }
}

/// Nonblocking executable-open notification group for selected mounts.
#[derive(Debug)]
pub struct FanotifyOpenExecWatcher {
    group: File,
}

impl FanotifyOpenExecWatcher {
    /// Marks every mount containing one of the supplied path roots.
    ///
    /// Mount marks provide recursive coverage. Callers must path-filter these
    /// candidate opens and correlate them with a post-success exec source
    /// before describing an operation as executed.
    pub fn watch_mounts(paths: &[PathBuf]) -> io::Result<Self> {
        if paths.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one executable-open path is required",
            ));
        }
        let descriptor_watcher = FanotifyCloseWriteWatcher::new_group()?;
        for path in paths {
            if !path.is_absolute() || !path.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "executable-open roots must be existing absolute paths",
                ));
            }
            descriptor_watcher.add_mark(
                path,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                libc::FAN_OPEN_EXEC,
            )?;
        }
        Ok(Self {
            group: descriptor_watcher.group,
        })
    }

    /// Drains one currently available kernel batch.
    pub fn read_events(&self) -> io::Result<Vec<FanotifyEvent>> {
        let mut buffer = [0_u8; READ_BUFFER_SIZE];
        let (bytes_read, receipt) = notification_identity::read(&self.group, &mut buffer)?;
        if bytes_read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fanotify executable-open group returned end of file",
            ));
        }
        let bindings = notification_identity::bind(&buffer[..bytes_read], receipt);
        decode_open_exec_batch(&buffer[..bytes_read], &bindings)
    }
}

impl AsRawFd for FanotifyOpenExecWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_raw_fd()
    }
}

/// Nonblocking file-creation notification group for one directory.
#[derive(Debug)]
pub struct FanotifyCreateWatcher {
    group: File,
    mount: File,
    name_suffix: Option<Vec<u8>>,
}

impl FanotifyCreateWatcher {
    /// Creates a target-FID and PIDFD-reporting group for immediate child files.
    ///
    /// Directory creation is deliberately excluded. The returned target handle
    /// is opened and compared with the entry named by the parent/name record so
    /// a rename or replacement race cannot attach metadata from another inode.
    pub fn watch_directory(path: &Path) -> io::Result<Self> {
        validate_create_watch_path(path)?;
        Self::watch(path, libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR)
    }

    /// Creates a target-FID and PIDFD-reporting group for one filesystem.
    ///
    /// A filesystem mark covers every directory recursively from every mount
    /// of that filesystem. Callers must filter reconstructed paths before
    /// handing events to downstream consumers.
    pub fn watch_filesystem(path: &Path) -> io::Result<Self> {
        validate_create_watch_path(path)?;
        Self::watch(path, libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM)
    }

    /// Select a raw kernel basename before opening a potentially renamed entry.
    /// Unresolved selected names and malformed/overflow records remain losses.
    pub fn watch_directory_with_suffix(path: &Path, suffix: &[u8]) -> io::Result<Self> {
        if suffix.is_empty() || suffix.len() > 255 || suffix.contains(&b'/') || suffix.contains(&0)
        {
            return Err(invalid_data("invalid creation basename suffix"));
        }
        let mut watcher = Self::watch_directory(path)?;
        watcher.name_suffix = Some(suffix.to_vec());
        Ok(watcher)
    }

    fn watch(path: &Path, mark_flags: libc::c_uint) -> io::Result<Self> {
        let (group, mount) = new_file_handle_group(path, mark_flags, libc::FAN_CREATE)?;
        Ok(Self {
            group,
            mount,
            name_suffix: None,
        })
    }

    /// Drains one currently available kernel batch.
    pub fn read_events(&self) -> io::Result<Vec<FanotifyEvent>> {
        let mut buffer = [0_u8; READ_BUFFER_SIZE];
        let (bytes_read, receipt) = notification_identity::read(&self.group, &mut buffer)?;
        if bytes_read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fanotify create group returned end of file",
            ));
        }

        let bindings = notification_identity::bind(&buffer[..bytes_read], receipt);
        decode_create_batch_bound(
            &buffer[..bytes_read],
            &self.mount,
            &bindings,
            self.name_suffix.as_deref(),
        )
    }
}

/// Nonblocking metadata-change group using exact target file handles.
#[derive(Debug)]
pub struct FanotifyAttributeWatcher {
    group: File,
    mount: File,
}

impl FanotifyAttributeWatcher {
    /// Marks one filesystem recursively for file metadata changes.
    pub fn watch_filesystem(path: &Path) -> io::Result<Self> {
        validate_create_watch_path(path)?;
        let (group, mount) = new_file_handle_group(
            path,
            libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
            libc::FAN_ATTRIB,
        )?;
        Ok(Self { group, mount })
    }

    /// Drains one currently available kernel batch.
    pub fn read_events(&self) -> io::Result<Vec<FanotifyEvent>> {
        let mut buffer = [0_u8; READ_BUFFER_SIZE];
        let (bytes_read, receipt) = notification_identity::read(&self.group, &mut buffer)?;
        if bytes_read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fanotify attribute group returned end of file",
            ));
        }

        let bindings = notification_identity::bind(&buffer[..bytes_read], receipt);
        decode_attribute_batch_bound(&buffer[..bytes_read], &self.mount, &bindings)
    }
}

impl AsRawFd for FanotifyAttributeWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_raw_fd()
    }
}

fn validate_create_watch_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fanotify create-watch path must be absolute",
        ));
    }
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fanotify create-watch path must name a directory",
        ));
    }
    Ok(())
}

fn new_file_handle_group(
    path: &Path,
    mark_flags: libc::c_uint,
    mask: u64,
) -> io::Result<(File, File)> {
    let mount = File::open(path)?;
    let init_flags = libc::FAN_CLASS_NOTIF
        | libc::FAN_CLOEXEC
        | libc::FAN_NONBLOCK
        | libc::FAN_REPORT_DFID_NAME_TARGET
        | libc::FAN_REPORT_PIDFD;
    let event_flags = u32::try_from(libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC)
        .map_err(|_| io::Error::other("fanotify event flags exceed u32"))?;

    // SAFETY: fanotify_init has no pointer arguments. A successful call
    // returns a new descriptor owned exclusively by this process.
    let raw_group = unsafe { libc::fanotify_init(init_flags, event_flags) };
    if raw_group < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw_group is fresh and has not been wrapped or closed elsewhere.
    let group = unsafe { File::from_raw_fd(raw_group) };
    // SAFETY: a null pathname marks the open directory identified by dirfd.
    // Its descriptor remains held for resolving records from this group.
    let mark_result = unsafe {
        libc::fanotify_mark(
            group.as_raw_fd(),
            mark_flags,
            mask,
            mount.as_raw_fd(),
            std::ptr::null(),
        )
    };
    if mark_result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((group, mount))
}

impl AsRawFd for FanotifyCreateWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_raw_fd()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DecodedRecord {
    mask: u64,
    event_fd: i32,
    pid: i32,
    pidfd: Option<i32>,
    directory_entry: Option<DirectoryEntryInfo>,
    target: Option<FileHandleInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DirectoryEntryInfo {
    parent: FileHandleInfo,
    name: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileHandleInfo {
    fsid: [u8; 8],
    handle_type: i32,
    bytes: Vec<u8>,
}

fn decode_batch_bound(
    mut bytes: &[u8],
    bindings: &[Option<ProcessAttribution>],
) -> io::Result<Vec<FanotifyEvent>> {
    let mut events = Vec::new();
    while !bytes.is_empty() {
        let (record, event_len) = decode_record(bytes)?;
        events.push(materialize_record_bound(
            record,
            bindings.get(events.len()).copied().flatten(),
        )?);
        bytes = &bytes[event_len..];
    }
    Ok(events)
}

fn decode_create_batch_bound(
    mut bytes: &[u8],
    mount: &File,
    bindings: &[Option<ProcessAttribution>],
    suffix: Option<&[u8]>,
) -> io::Result<Vec<FanotifyEvent>> {
    let mut events = Vec::new();
    while !bytes.is_empty() {
        let (record, event_len) = decode_record(bytes)?;
        events.push(materialize_create_record_bound(
            record,
            bindings.get(events.len()).copied().flatten(),
            mount,
            suffix,
        )?);
        bytes = &bytes[event_len..];
    }
    Ok(events)
}

fn decode_attribute_batch_bound(
    mut bytes: &[u8],
    mount: &File,
    bindings: &[Option<ProcessAttribution>],
) -> io::Result<Vec<FanotifyEvent>> {
    let mut events = Vec::new();
    while !bytes.is_empty() {
        let (record, event_len) = decode_record(bytes)?;
        events.push(materialize_attribute_record_bound(
            record,
            bindings.get(events.len()).copied().flatten(),
            mount,
        )?);
        bytes = &bytes[event_len..];
    }
    Ok(events)
}

fn decode_open_exec_batch(
    mut bytes: &[u8],
    bindings: &[Option<ProcessAttribution>],
) -> io::Result<Vec<FanotifyEvent>> {
    let mut events = Vec::new();
    while !bytes.is_empty() {
        let (record, event_len) = decode_record(bytes)?;
        events.push(materialize_open_exec_record_bound(
            record,
            bindings.get(events.len()).copied().flatten(),
        )?);
        bytes = &bytes[event_len..];
    }
    Ok(events)
}

fn decode_record(bytes: &[u8]) -> io::Result<(DecodedRecord, usize)> {
    if bytes.len() < EVENT_METADATA_SIZE {
        return Err(invalid_data("truncated fanotify event metadata"));
    }

    let event_len = usize::try_from(read_u32(bytes, 0)?)
        .map_err(|_| invalid_data("fanotify event length exceeds usize"))?;
    let version = bytes[4];
    let metadata_len = usize::from(read_u16(bytes, 6)?);
    if version != libc::FANOTIFY_METADATA_VERSION {
        return Err(invalid_data("unsupported fanotify metadata version"));
    }
    if event_len < EVENT_METADATA_SIZE || event_len > bytes.len() {
        return Err(invalid_data("invalid fanotify event length"));
    }
    if metadata_len < EVENT_METADATA_SIZE || metadata_len > event_len {
        return Err(invalid_data("invalid fanotify metadata length"));
    }

    let mask = read_u64(bytes, 8)?;
    let event_fd = read_i32(bytes, 16)?;
    let pid = read_i32(bytes, 20)?;
    let mut pidfd = None;
    let mut directory_entry = None;
    let mut target = None;
    let mut cursor = metadata_len;
    while cursor < event_len {
        if event_len - cursor < EVENT_INFO_HEADER_SIZE {
            return Err(invalid_data("truncated fanotify information header"));
        }
        let info_type = bytes[cursor];
        let info_len = usize::from(read_u16(bytes, cursor + 2)?);
        if info_len < EVENT_INFO_HEADER_SIZE || info_len > event_len - cursor {
            return Err(invalid_data("invalid fanotify information length"));
        }
        match info_type {
            libc::FAN_EVENT_INFO_TYPE_PIDFD => {
                if info_len < PIDFD_INFO_SIZE || pidfd.is_some() {
                    return Err(invalid_data("invalid duplicate or short PIDFD record"));
                }
                pidfd = Some(read_i32(bytes, cursor + EVENT_INFO_HEADER_SIZE)?);
            }
            libc::FAN_EVENT_INFO_TYPE_DFID_NAME => {
                if directory_entry.is_some() {
                    return Err(invalid_data("duplicate fanotify directory-entry record"));
                }
                let (parent, name) = decode_file_handle_info(bytes, cursor, info_len, true)?;
                directory_entry = Some(DirectoryEntryInfo {
                    parent,
                    name: name
                        .ok_or_else(|| invalid_data("directory-entry record omitted name"))?,
                });
            }
            libc::FAN_EVENT_INFO_TYPE_FID => {
                if target.is_some() {
                    return Err(invalid_data("duplicate fanotify target FID record"));
                }
                let (handle, _) = decode_file_handle_info(bytes, cursor, info_len, false)?;
                target = Some(handle);
            }
            _ => {}
        }
        cursor += info_len;
    }

    Ok((
        DecodedRecord {
            mask,
            event_fd,
            pid,
            pidfd,
            directory_entry,
            target,
        },
        event_len,
    ))
}

fn decode_file_handle_info(
    bytes: &[u8],
    cursor: usize,
    info_len: usize,
    has_name: bool,
) -> io::Result<(FileHandleInfo, Option<Vec<u8>>)> {
    if info_len < FID_INFO_PREFIX_SIZE {
        return Err(invalid_data("short fanotify file-handle record"));
    }
    let record = bytes
        .get(cursor..cursor + info_len)
        .ok_or_else(|| invalid_data("truncated fanotify file-handle record"))?;
    let mut fsid = [0_u8; 8];
    fsid.copy_from_slice(&record[EVENT_INFO_HEADER_SIZE..EVENT_INFO_HEADER_SIZE + 8]);
    let handle_bytes = usize::try_from(read_u32(record, 12)?)
        .map_err(|_| invalid_data("fanotify file handle exceeds usize"))?;
    let handle_end = FID_INFO_PREFIX_SIZE
        .checked_add(handle_bytes)
        .ok_or_else(|| invalid_data("fanotify file-handle length overflowed"))?;
    if handle_bytes == 0 || handle_end > info_len {
        return Err(invalid_data("invalid fanotify file-handle length"));
    }
    let handle = FileHandleInfo {
        fsid,
        handle_type: read_i32(record, 16)?,
        bytes: record[FID_INFO_PREFIX_SIZE..handle_end].to_vec(),
    };
    if !has_name {
        return Ok((handle, None));
    }

    let name_and_padding = &record[handle_end..];
    let name_end = name_and_padding
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| invalid_data("fanotify directory-entry name was not terminated"))?;
    if name_end == 0 {
        return Err(invalid_data("fanotify directory-entry name was empty"));
    }
    Ok((handle, Some(name_and_padding[..name_end].to_vec())))
}

fn materialize_record_bound(
    record: DecodedRecord,
    witness: Option<ProcessAttribution>,
) -> io::Result<FanotifyEvent> {
    materialize_descriptor_record_bound(record, libc::FAN_CLOSE_WRITE, witness)
}
fn materialize_descriptor_record(
    record: DecodedRecord,
    requested: u64,
) -> io::Result<FanotifyEvent> {
    materialize_descriptor_record_bound(record, requested, None)
}
fn materialize_descriptor_record_bound(
    record: DecodedRecord,
    requested: u64,
    witness: Option<ProcessAttribution>,
) -> io::Result<FanotifyEvent> {
    // Take ownership before validating higher-level semantics so every real FD
    // is closed even when a later field is malformed or cannot be enriched.
    let event_file = (record.event_fd >= 0).then(|| {
        // SAFETY: fanotify supplies a new event descriptor to this group. This
        // is the first and only ownership conversion performed for the record.
        unsafe { File::from_raw_fd(record.event_fd) }
    });
    let pidfd = record.pidfd.filter(|fd| *fd >= 0).map(|raw_pidfd| {
        // SAFETY: FAN_REPORT_PIDFD makes the kernel install a new PIDFD in this
        // process for the record. This is its sole ownership conversion.
        unsafe { OwnedFd::from_raw_fd(raw_pidfd) }
    });

    if record.mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(FanotifyEvent::QueueOverflow);
    }
    if record.mask & requested == 0 {
        return Err(invalid_data("fanotify returned an unrequested event mask"));
    }

    let reported_pid = u32::try_from(record.pid).ok().filter(|pid| *pid != 0);
    let Some(event_file) = event_file else {
        return Ok(FanotifyEvent::PathResolutionLost { reported_pid });
    };
    let (path, metadata) = match event_path_and_metadata(&event_file) {
        Ok(resolved) => resolved,
        Err(_) => return Ok(FanotifyEvent::PathResolutionLost { reported_pid }),
    };

    let process = match notification_identity::attribution(record.pid, pidfd.as_ref(), witness) {
        Ok(process) => process,
        Err(reason) => {
            return Ok(FanotifyEvent::AttributionLost {
                reported_pid,
                path,
                reason,
            });
        }
    };

    if requested == libc::FAN_ACCESS {
        return Ok(FanotifyEvent::Accessed(AccessEvent::new(
            process, path, &metadata,
        )));
    }
    Ok(FanotifyEvent::CloseWrite(CloseWriteEvent {
        process,
        path,
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
    }))
}

fn materialize_create_record_bound(
    record: DecodedRecord,
    witness: Option<ProcessAttribution>,
    mount: &File,
    suffix: Option<&[u8]>,
) -> io::Result<FanotifyEvent> {
    // FID groups normally report FAN_NOFD. Take ownership defensively if a
    // future kernel supplies a descriptor so malformed records cannot leak it.
    let unexpected_event_file = (record.event_fd >= 0).then(|| {
        // SAFETY: a nonnegative event descriptor in fanotify metadata is newly
        // installed for this process and has no other Rust owner.
        unsafe { File::from_raw_fd(record.event_fd) }
    });
    let pidfd = record.pidfd.filter(|fd| *fd >= 0).map(|raw_pidfd| {
        // SAFETY: FAN_REPORT_PIDFD installs a new descriptor for this record;
        // this is its sole ownership conversion.
        unsafe { OwnedFd::from_raw_fd(raw_pidfd) }
    });

    if record.mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(FanotifyEvent::QueueOverflow);
    }
    if record.mask & libc::FAN_CREATE == 0 {
        return Err(invalid_data("fanotify returned an unrequested create mask"));
    }
    if unexpected_event_file.is_some() {
        return Err(invalid_data("FID create event unexpectedly supplied an FD"));
    }

    let reported_pid = u32::try_from(record.pid).ok().filter(|pid| *pid != 0);
    let (Some(directory_entry), Some(target)) = (record.directory_entry, record.target) else {
        return Ok(FanotifyEvent::PathResolutionLost { reported_pid });
    };
    // The original kernel basename cannot name a selected suffix after a
    // later rename. Filter only valid, explicitly excluded names; never turn a
    // failed selected object/identity read into a successful observation.
    if directory_entry.parent.fsid == target.fsid
        && !directory_entry.parent.bytes.is_empty()
        && !target.bytes.is_empty()
        && suffix.is_some_and(|s| {
            valid_child_name(&directory_entry.name) && !directory_entry.name.ends_with(s)
        })
    {
        return Ok(FanotifyEvent::FilteredCreation);
    }
    let (path, metadata) = match resolve_created_entry(mount, &directory_entry, &target) {
        Ok(resolved) => resolved,
        Err(_) => return Ok(FanotifyEvent::PathResolutionLost { reported_pid }),
    };

    let process = match notification_identity::attribution(record.pid, pidfd.as_ref(), witness) {
        Ok(process) => process,
        Err(reason) => {
            return Ok(FanotifyEvent::AttributionLost {
                reported_pid,
                path,
                reason,
            });
        }
    };

    Ok(FanotifyEvent::Create(CreateEvent {
        process,
        path,
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
    }))
}

fn materialize_open_exec_record_bound(
    record: DecodedRecord,
    witness: Option<ProcessAttribution>,
) -> io::Result<FanotifyEvent> {
    // Take ownership before validation so every kernel-installed descriptor is
    // closed on all malformed-record and enrichment-loss paths.
    let event_file = (record.event_fd >= 0).then(|| {
        // SAFETY: fanotify installed this new descriptor for the record and it
        // has not been converted to an owning Rust value elsewhere.
        unsafe { File::from_raw_fd(record.event_fd) }
    });
    let pidfd = record.pidfd.filter(|fd| *fd >= 0).map(|raw_pidfd| {
        // SAFETY: FAN_REPORT_PIDFD installed this descriptor for the record;
        // this is its sole ownership conversion.
        unsafe { OwnedFd::from_raw_fd(raw_pidfd) }
    });

    if record.mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(FanotifyEvent::QueueOverflow);
    }
    if record.mask & libc::FAN_OPEN_EXEC == 0 {
        return Err(invalid_data(
            "fanotify returned an unrequested executable-open mask",
        ));
    }

    let reported_pid = u32::try_from(record.pid).ok().filter(|pid| *pid != 0);
    let Some(event_file) = event_file else {
        return Ok(FanotifyEvent::PathResolutionLost { reported_pid });
    };
    let (path, metadata) = match event_path_and_metadata(&event_file) {
        Ok(resolved) => resolved,
        Err(_) => return Ok(FanotifyEvent::PathResolutionLost { reported_pid }),
    };

    let process = match notification_identity::attribution(record.pid, pidfd.as_ref(), witness) {
        Ok(process) => process,
        Err(reason) => {
            return Ok(FanotifyEvent::AttributionLost {
                reported_pid,
                path,
                reason,
            });
        }
    };

    Ok(FanotifyEvent::OpenExec(OpenExecEvent {
        process,
        pidfd,
        path,
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        size_bytes: metadata.len(),
        event_file,
    }))
}

fn inspect_process_launch_imports(file: &File, size_bytes: u64) -> Option<bool> {
    let length = usize::try_from(size_bytes).ok()?;
    if length == 0 || size_bytes > MAX_EXEC_IMPORT_INSPECTION_BYTES {
        return None;
    }
    let before = file.metadata().ok()?;
    if !before.is_file() || before.len() != size_bytes {
        return None;
    }
    let mut bytes = vec![0_u8; length];
    let mut cursor = 0;
    while cursor < length {
        let read = file.read_at(&mut bytes[cursor..], cursor as u64).ok()?;
        if read == 0 {
            return None;
        }
        cursor += read;
    }
    let after = file.metadata().ok()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return None;
    }
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let image = object::File::parse(bytes.as_slice()).ok()?;
    if image.dynamic_symbol_table().is_none() || image.dynamic_symbols().next().is_none() {
        return None;
    }
    let imports = image.imports().ok()?;
    Some(
        imports
            .iter()
            .any(|import| is_process_launch_import(import.name())),
    )
}

fn is_process_launch_import(name: &[u8]) -> bool {
    matches!(
        name,
        b"execve"
            | b"execveat"
            | b"execv"
            | b"execvp"
            | b"execvpe"
            | b"fexecve"
            | b"posix_spawn"
            | b"posix_spawnp"
            | b"fork"
            | b"vfork"
            | b"system"
            | b"popen"
    )
}

fn materialize_attribute_record_bound(
    record: DecodedRecord,
    witness: Option<ProcessAttribution>,
    mount: &File,
) -> io::Result<FanotifyEvent> {
    // FID groups normally report FAN_NOFD. Own any unexpected descriptor so
    // even a malformed or future kernel record cannot leak it.
    let unexpected_event_file = (record.event_fd >= 0).then(|| {
        // SAFETY: a nonnegative event descriptor in fanotify metadata is newly
        // installed for this process and has no other Rust owner.
        unsafe { File::from_raw_fd(record.event_fd) }
    });
    let pidfd = record.pidfd.filter(|fd| *fd >= 0).map(|raw_pidfd| {
        // SAFETY: FAN_REPORT_PIDFD installs a new descriptor for this record;
        // this is its sole ownership conversion.
        unsafe { OwnedFd::from_raw_fd(raw_pidfd) }
    });

    if record.mask & libc::FAN_Q_OVERFLOW != 0 {
        return Ok(FanotifyEvent::QueueOverflow);
    }
    if record.mask & libc::FAN_ATTRIB == 0 {
        return Err(invalid_data(
            "fanotify returned an unrequested attribute mask",
        ));
    }
    if unexpected_event_file.is_some() {
        return Err(invalid_data(
            "FID attribute event unexpectedly supplied an FD",
        ));
    }

    let reported_pid = u32::try_from(record.pid).ok().filter(|pid| *pid != 0);
    let (Some(directory_entry), Some(target)) = (record.directory_entry, record.target) else {
        return Ok(FanotifyEvent::PathResolutionLost { reported_pid });
    };
    let (path, metadata) = match file_handle_path_and_metadata(mount, &directory_entry, &target) {
        Ok(resolved) => resolved,
        Err(_) => return Ok(FanotifyEvent::PathResolutionLost { reported_pid }),
    };

    let process = match notification_identity::attribution(record.pid, pidfd.as_ref(), witness) {
        Ok(process) => process,
        Err(reason) => {
            return Ok(FanotifyEvent::AttributionLost {
                reported_pid,
                path,
                reason,
            });
        }
    };

    Ok(FanotifyEvent::AttributeChanged(AttributeEvent {
        process,
        path,
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
    }))
}

fn file_handle_path_and_metadata(
    mount: &File,
    directory_entry: &DirectoryEntryInfo,
    target: &FileHandleInfo,
) -> io::Result<(PathBuf, Metadata)> {
    if directory_entry.parent.fsid != target.fsid
        || directory_entry.name == b"."
        || directory_entry.name == b".."
        || directory_entry.name.contains(&b'/')
        || directory_entry.name.contains(&0)
    {
        return Err(invalid_data("invalid fanotify file-handle identity"));
    }

    let parent = open_by_kernel_handle(
        mount,
        &directory_entry.parent,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )?;
    let target_file = open_by_kernel_handle(
        mount,
        target,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    let named_file = open_named_child(&parent, &directory_entry.name)?;
    let target_metadata = target_file.metadata()?;
    let named_metadata = named_file.metadata()?;
    if target_metadata.dev() != named_metadata.dev()
        || target_metadata.ino() != named_metadata.ino()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory entry no longer identifies the target handle",
        ));
    }

    Ok((child_path(&parent, &directory_entry.name)?, target_metadata))
}

fn child_path(parent: &File, name: &[u8]) -> io::Result<PathBuf> {
    let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let parent_path = fs::read_link(descriptor_path)?;
    if !parent_path.is_absolute() {
        return Err(invalid_data(
            "fanotify parent handle resolved to a relative path",
        ));
    }
    Ok(parent_path.join(OsStr::from_bytes(name)))
}

fn resolve_created_entry(
    marked: &File,
    entry: &DirectoryEntryInfo,
    target: &FileHandleInfo,
) -> io::Result<(PathBuf, Metadata)> {
    match file_handle_path_and_metadata(marked, entry, target) {
        Err(e) if e.raw_os_error() == Some(libc::ESTALE) => {
            // OverlayFS can report comparable FIDs without supporting reopen.
            // Only a direct child of the pinned mark can be recovered this way.
            if !valid_child_name(&entry.name) || entry.parent.fsid != target.fsid {
                return Err(e);
            }
            let parent_mount = matching_fid_mount(marked, &entry.parent)?;
            let child = open_named_child(marked, &entry.name)?;
            if matching_fid_mount(&child, target)? != parent_mount {
                return Err(invalid_data("fanotify child is on a different mount"));
            }
            Ok((child_path(marked, &entry.name)?, child.metadata()?))
        }
        resolved => resolved,
    }
}

fn matching_fid_mount(file: &File, expected: &FileHandleInfo) -> io::Result<i32> {
    let mut handle = AlignedFileHandle {
        bytes: [0; FILE_HANDLE_HEADER_SIZE + MAX_FILE_HANDLE_BYTES],
    };
    handle.bytes[..4].copy_from_slice(&(MAX_FILE_HANDLE_BYTES as u32).to_ne_bytes());
    let mut mount_id = 0;
    // SAFETY: the empty pathname addresses the held FD. The aligned buffer
    // declares its available capacity and mount_id is a writable Linux int.
    let rc = unsafe {
        libc::name_to_handle_at(
            file.as_raw_fd(),
            c"".as_ptr(),
            handle.bytes.as_mut_ptr().cast(),
            &mut mount_id,
            libc::AT_EMPTY_PATH | libc::AT_HANDLE_FID,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let (header, bytes) = handle.bytes.split_at(FILE_HANDLE_HEADER_SIZE);
    let size = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let kind = i32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    if size == 0
        || kind != expected.handle_type
        || bytes.get(..size) != Some(expected.bytes.as_slice())
    {
        return Err(invalid_data(
            "fanotify descriptor no longer identifies the reported file handle",
        ));
    }
    Ok(mount_id)
}

fn valid_child_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0)
}

fn open_named_child(parent: &File, name: &[u8]) -> io::Result<File> {
    let name = CString::new(name)
        .map_err(|_| invalid_data("fanotify directory-entry name contained NUL"))?;
    // SAFETY: parent is an open directory, name is live and NUL-terminated,
    // and a successful call returns a fresh descriptor owned by this process.
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a fresh descriptor returned by openat and has no owner.
    Ok(unsafe { File::from_raw_fd(raw) })
}

#[repr(C, align(8))]
struct AlignedFileHandle {
    bytes: [u8; FILE_HANDLE_HEADER_SIZE + MAX_FILE_HANDLE_BYTES],
}

fn open_by_kernel_handle(
    mount: &File,
    handle: &FileHandleInfo,
    flags: libc::c_int,
) -> io::Result<File> {
    if handle.bytes.is_empty() || handle.bytes.len() > MAX_FILE_HANDLE_BYTES {
        return Err(invalid_data("fanotify file handle exceeds supported bound"));
    }
    let handle_len = u32::try_from(handle.bytes.len())
        .map_err(|_| invalid_data("fanotify file handle length exceeds u32"))?;
    let mut encoded = AlignedFileHandle {
        bytes: [0_u8; FILE_HANDLE_HEADER_SIZE + MAX_FILE_HANDLE_BYTES],
    };
    encoded.bytes[0..4].copy_from_slice(&handle_len.to_ne_bytes());
    encoded.bytes[4..8].copy_from_slice(&handle.handle_type.to_ne_bytes());
    encoded.bytes[FILE_HANDLE_HEADER_SIZE..FILE_HANDLE_HEADER_SIZE + handle.bytes.len()]
        .copy_from_slice(&handle.bytes);

    // SAFETY: AlignedFileHandle has sufficient size and alignment for the C
    // header plus the bounded opaque bytes. mount is an open descriptor on the
    // same filesystem, and success returns a fresh descriptor.
    let raw = unsafe {
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            encoded.bytes.as_mut_ptr().cast::<libc::file_handle>(),
            flags,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a fresh descriptor returned by open_by_handle_at.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn event_path_and_metadata(event_file: &File) -> io::Result<(PathBuf, Metadata)> {
    let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", event_file.as_raw_fd()));
    let path = fs::read_link(descriptor_path)?;
    let metadata = event_file.metadata()?;
    Ok((path, metadata))
}

fn stable_process_attribution(pid: u32, pidfd: &OwnedFd) -> io::Result<ProcessAttribution> {
    if let Some(birth) = process_birth::exact_event_birth(pid, pidfd.as_fd()) {
        return birth.map(|start_time_monotonic_ns| ProcessAttribution {
            pid,
            start_time_monotonic_ns,
        });
    }
    if pid_from_pidfd(pidfd)? != pid {
        return Err(invalid_data("PIDFD does not refer to the reported PID"));
    }
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    let start_ticks = parse_process_start_ticks(&stat)?;
    if pid_from_pidfd(pidfd)? != pid {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "process exited while its identity was enriched",
        ));
    }
    Ok(ProcessAttribution {
        pid,
        start_time_monotonic_ns: ticks_to_nanoseconds(start_ticks)?,
    })
}

/// Reads a process's boot-relative start time from procfs in nanoseconds.
///
/// Callers that need a stable identity must also protect against PID reuse,
/// for example by holding a PIDFD or checking this value before and after the
/// associated procfs lookup.
pub fn process_start_time_ns(pid: u32) -> io::Result<u64> {
    if let Some(birth) = process_birth::exact_unpinned_live_birth(pid) {
        return birth;
    }
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    ticks_to_nanoseconds(parse_process_start_ticks(&stat)?)
}

/// Read a live generation under the caller's existing pidfd guard. Exact mode
/// also validates the pidfd before and after its kernel iterator query.
pub fn pinned_process_start_time_ns(
    pid: u32,
    pidfd: std::os::fd::BorrowedFd<'_>,
) -> io::Result<u64> {
    if let Some(birth) = process_birth::exact_live_birth(pid, pidfd) {
        return birth;
    }
    // Legacy callers retain their before/after pidfd lifetime checks. Keep this
    // historical contract separate from exact-source publication.
    let owned = pidfd.try_clone_to_owned()?;
    stable_process_attribution(pid, &owned).map(|p| p.start_time_monotonic_ns)
}

fn pid_from_pidfd(pidfd: &OwnedFd) -> io::Result<u32> {
    let contents = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let value = contents
        .lines()
        .find_map(|line| line.strip_prefix("Pid:\t"))
        .ok_or_else(|| invalid_data("PIDFD fdinfo omitted Pid"))?;
    value
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "PIDFD process has exited"))
}

fn parse_process_start_ticks(stat: &[u8]) -> io::Result<u64> {
    // The command field is parenthesized and may itself contain spaces or ')'.
    // The final ')' therefore provides the only safe boundary before field 3.
    let command_end = stat
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| invalid_data("process stat omitted command terminator"))?;
    let fields = stat
        .get(command_end + 1..)
        .ok_or_else(|| invalid_data("process stat ended after command"))?
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    // fields[0] is stat field 3 (state); starttime is field 22.
    let start_time = fields
        .get(19)
        .ok_or_else(|| invalid_data("process stat omitted starttime"))?;
    std::str::from_utf8(start_time)
        .map_err(|_| invalid_data("process starttime was not ASCII"))?
        .parse::<u64>()
        .map_err(|_| invalid_data("process starttime was not an integer"))
}

fn ticks_to_nanoseconds(ticks: u64) -> io::Result<u64> {
    static CLOCK_TICKS_PER_SECOND: OnceLock<libc::c_long> = OnceLock::new();
    let ticks_per_second = *CLOCK_TICKS_PER_SECOND.get_or_init(|| {
        // SAFETY: sysconf with _SC_CLK_TCK has no pointer arguments and does
        // not mutate Rust-managed memory.
        unsafe { libc::sysconf(libc::_SC_CLK_TCK) }
    });
    let ticks_per_second = u64::try_from(ticks_per_second)
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| io::Error::other("sysconf(_SC_CLK_TCK) returned no usable value"))?;
    let nanoseconds = u128::from(ticks)
        .checked_mul(NANOS_PER_SECOND)
        .ok_or_else(|| invalid_data("process start time overflowed"))?
        / u128::from(ticks_per_second);
    u64::try_from(nanoseconds).map_err(|_| invalid_data("process start time exceeds u64"))
}

/// Returns the nanosecond duration of one procfs process-start clock tick.
///
/// Fanotify attribution obtains start time from `/proc/<pid>/stat`, while the
/// eBPF fork source timestamps the nearby scheduling tracepoint at nanosecond
/// precision. Correlators use this duration to compare those two clocks
/// without pretending procfs has finer precision than it does.
pub fn process_clock_tick_ns() -> io::Result<u64> {
    let one_tick = ticks_to_nanoseconds(1)?;
    if one_tick == 0 {
        return Err(io::Error::other(
            "procfs process-start clock tick is below nanosecond precision",
        ));
    }
    Ok(one_tick)
}

fn read_u16(bytes: &[u8], offset: usize) -> io::Result<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid_data("truncated u16 in fanotify record"))?;
    Ok(u16::from_ne_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> io::Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid_data("truncated u32 in fanotify record"))?;
    Ok(u32::from_ne_bytes([value[0], value[1], value[2], value[3]]))
}

fn read_i32(bytes: &[u8], offset: usize) -> io::Result<i32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid_data("truncated i32 in fanotify record"))?;
    Ok(i32::from_ne_bytes([value[0], value[1], value[2], value[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> io::Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| invalid_data("truncated u64 in fanotify record"))?;
    Ok(u64::from_ne_bytes([
        value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
    ]))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::process::Command;

    use super::{
        DecodedRecord, EVENT_METADATA_SIZE, FileHandleInfo, PIDFD_INFO_SIZE, ProcessIdentityPin,
        READ_BUFFER_SIZE, decode_record, inspect_process_launch_imports, is_process_launch_import,
        parse_process_start_ticks,
    };

    #[test]
    fn pinned_process_liveness_stops_at_exit() {
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn disposable child");
        // SAFETY: pidfd_open returns a new FD; zero flags are required here.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        if raw < 0 {
            let error = std::io::Error::last_os_error();
            child.kill().expect("stop child after PIDFD failure");
            child.wait().expect("reap child after PIDFD failure");
            assert!(raw >= 0, "pidfd_open failed: {error}");
        }
        // SAFETY: raw is the fresh descriptor returned by pidfd_open.
        let pin = ProcessIdentityPin {
            pidfd: unsafe { OwnedFd::from_raw_fd(raw as i32) },
        };
        assert!(pin.is_live().expect("poll live child"));
        child.kill().expect("stop disposable child");
        child.wait().expect("reap disposable child");
        assert!(!pin.is_live().expect("poll exited child"));
    }

    #[test]
    fn descriptor_mode_read_batch_stays_within_fd_budget() {
        let maximum_records = READ_BUFFER_SIZE / (EVENT_METADATA_SIZE + PIDFD_INFO_SIZE);
        let maximum_installed_descriptors = maximum_records * 2;

        assert_eq!(maximum_records, 128);
        assert_eq!(maximum_installed_descriptors, 256);
    }

    #[test]
    fn decodes_queue_overflow_metadata_without_a_pidfd() {
        let mut record = vec![0_u8; 24];
        record[0..4].copy_from_slice(&24_u32.to_ne_bytes());
        record[4] = libc::FANOTIFY_METADATA_VERSION;
        record[6..8].copy_from_slice(&24_u16.to_ne_bytes());
        record[8..16].copy_from_slice(&libc::FAN_Q_OVERFLOW.to_ne_bytes());
        record[16..20].copy_from_slice(&libc::FAN_NOFD.to_ne_bytes());
        record[20..24].copy_from_slice(&0_i32.to_ne_bytes());

        let (decoded, length) = decode_record(&record).expect("overflow record should decode");
        assert_eq!(length, 24);
        assert_eq!(
            decoded,
            DecodedRecord {
                mask: libc::FAN_Q_OVERFLOW,
                event_fd: libc::FAN_NOFD,
                pid: 0,
                pidfd: None,
                directory_entry: None,
                target: None,
            }
        );
    }

    #[test]
    fn decodes_pidfd_information_after_metadata() {
        let mut record = vec![0_u8; 32];
        record[0..4].copy_from_slice(&32_u32.to_ne_bytes());
        record[4] = libc::FANOTIFY_METADATA_VERSION;
        record[6..8].copy_from_slice(&24_u16.to_ne_bytes());
        record[8..16].copy_from_slice(&libc::FAN_CLOSE_WRITE.to_ne_bytes());
        record[16..20].copy_from_slice(&41_i32.to_ne_bytes());
        record[20..24].copy_from_slice(&123_i32.to_ne_bytes());
        record[24] = libc::FAN_EVENT_INFO_TYPE_PIDFD;
        record[26..28].copy_from_slice(&8_u16.to_ne_bytes());
        record[28..32].copy_from_slice(&42_i32.to_ne_bytes());

        let (decoded, length) = decode_record(&record).expect("PIDFD record should decode");
        assert_eq!(length, 32);
        assert_eq!(decoded.pidfd, Some(42));
        assert_eq!(decoded.pid, 123);
        assert_eq!(decoded.event_fd, 41);
    }

    #[test]
    fn decodes_stacked_create_identity_records_without_assuming_order() {
        let mut record = vec![0_u8; 90];
        record[0..4].copy_from_slice(&90_u32.to_ne_bytes());
        record[4] = libc::FANOTIFY_METADATA_VERSION;
        record[6..8].copy_from_slice(&24_u16.to_ne_bytes());
        record[8..16].copy_from_slice(&libc::FAN_CREATE.to_ne_bytes());
        record[16..20].copy_from_slice(&libc::FAN_NOFD.to_ne_bytes());
        record[20..24].copy_from_slice(&123_i32.to_ne_bytes());

        let fsid = [1_u8, 2, 3, 4, 5, 6, 7, 8];
        record[24] = libc::FAN_EVENT_INFO_TYPE_FID;
        record[26..28].copy_from_slice(&24_u16.to_ne_bytes());
        record[28..36].copy_from_slice(&fsid);
        record[36..40].copy_from_slice(&4_u32.to_ne_bytes());
        record[40..44].copy_from_slice(&7_i32.to_ne_bytes());
        record[44..48].copy_from_slice(&[9, 10, 11, 12]);

        record[48] = libc::FAN_EVENT_INFO_TYPE_DFID_NAME;
        record[50..52].copy_from_slice(&34_u16.to_ne_bytes());
        record[52..60].copy_from_slice(&fsid);
        record[60..64].copy_from_slice(&4_u32.to_ne_bytes());
        record[64..68].copy_from_slice(&8_i32.to_ne_bytes());
        record[68..72].copy_from_slice(&[13, 14, 15, 16]);
        record[72..82].copy_from_slice(b"created-\xff\0");

        record[82] = libc::FAN_EVENT_INFO_TYPE_PIDFD;
        record[84..86].copy_from_slice(&8_u16.to_ne_bytes());
        record[86..90].copy_from_slice(&42_i32.to_ne_bytes());

        let (decoded, length) = decode_record(&record).expect("create record should decode");
        assert_eq!(length, 90);
        assert_eq!(decoded.pidfd, Some(42));
        assert_eq!(
            decoded.target,
            Some(FileHandleInfo {
                fsid,
                handle_type: 7,
                bytes: vec![9, 10, 11, 12],
            })
        );
        let directory_entry = decoded
            .directory_entry
            .expect("directory entry should be present");
        assert_eq!(directory_entry.parent.handle_type, 8);
        assert_eq!(directory_entry.parent.bytes, vec![13, 14, 15, 16]);
        assert_eq!(directory_entry.name, b"created-\xff");
    }

    #[test]
    fn rejects_truncated_event_length() {
        let mut record = vec![0_u8; 24];
        record[0..4].copy_from_slice(&32_u32.to_ne_bytes());
        record[4] = libc::FANOTIFY_METADATA_VERSION;
        record[6..8].copy_from_slice(&24_u16.to_ne_bytes());

        let error = decode_record(&record).expect_err("truncated record must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn parses_start_ticks_after_commands_containing_spaces_and_parens() {
        let stat = b"123 (odd ) command) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 23";
        assert_eq!(
            parse_process_start_ticks(stat).expect("valid stat should parse"),
            4242
        );
    }

    #[test]
    fn process_launch_import_vocabulary_is_closed() {
        for name in [b"execve".as_slice(), b"posix_spawn", b"fork", b"popen"] {
            assert!(is_process_launch_import(name));
        }
        for name in [b"dlopen".as_slice(), b"execve_extra", b"sleep", b""] {
            assert!(!is_process_launch_import(name));
        }
    }

    #[test]
    fn oversized_or_unreadable_image_is_unknown() {
        let file = std::fs::File::open("/dev/null").expect("local device exists");
        assert_eq!(inspect_process_launch_imports(&file, 0), None);
        assert_eq!(
            inspect_process_launch_imports(&file, 2 * 1024 * 1024 + 1),
            None
        );
        assert_eq!(inspect_process_launch_imports(&file, 64), None);
    }
}

#[cfg(test)]
mod creation_suffix_tests {
    use super::*;
    fn record(name: &[u8]) -> DecodedRecord {
        let handle = FileHandleInfo {
            fsid: [1; 8],
            handle_type: 1,
            bytes: vec![1; 8],
        };
        DecodedRecord {
            mask: u64::from(libc::FAN_CREATE),
            event_fd: -1,
            pid: 42,
            pidfd: None,
            directory_entry: Some(DirectoryEntryInfo {
                parent: handle.clone(),
                name: name.to_vec(),
            }),
            target: Some(handle),
        }
    }
    #[test]
    fn excluded_staging_name_needs_no_racy_child_open() {
        let mount = File::open("/dev/null").unwrap();
        assert!(matches!(
            materialize_create_record_bound(
                record(b"owned.service.dpkg-new"),
                None,
                &mount,
                Some(b".service")
            )
            .unwrap(),
            FanotifyEvent::FilteredCreation
        ));
        assert!(matches!(
            materialize_create_record_bound(
                record(b"unrelated-name"),
                None,
                &mount,
                Some(b".service")
            )
            .unwrap(),
            FanotifyEvent::FilteredCreation
        ));
    }
    #[test]
    fn selected_names_and_unfiltered_watchers_keep_resolution_loss() {
        let mount = File::open("/dev/null").unwrap();
        assert!(matches!(
            materialize_create_record_bound(
                record(b"owned.service"),
                None,
                &mount,
                Some(b".service")
            )
            .unwrap(),
            FanotifyEvent::PathResolutionLost { .. }
        ));
        assert!(matches!(
            materialize_create_record_bound(record(b"stage"), None, &mount, None).unwrap(),
            FanotifyEvent::PathResolutionLost { .. }
        ));
    }
    #[test]
    fn overflow_missing_handles_and_malformed_names_are_not_filtered() {
        let mount = File::open("/dev/null").unwrap();
        let mut overflow = record(b"stage");
        overflow.mask = u64::from(libc::FAN_Q_OVERFLOW);
        assert!(matches!(
            materialize_create_record_bound(overflow, None, &mount, Some(b".service")).unwrap(),
            FanotifyEvent::QueueOverflow
        ));
        for case in 0..4 {
            let mut v = record(b"stage");
            match case {
                0 => v.target = None,
                1 => v.directory_entry.as_mut().unwrap().name = b"../stage".to_vec(),
                2 => v.target.as_mut().unwrap().fsid = [2; 8],
                _ => v.target.as_mut().unwrap().bytes.clear(),
            };
            assert!(
                matches!(
                    materialize_create_record_bound(v, None, &mount, Some(b".service")).unwrap(),
                    FanotifyEvent::PathResolutionLost { .. }
                ),
                "case {case}"
            );
        }
    }
}

#[cfg(test)]
mod executable_delivery_tests {
    use super::*;
    use std::os::fd::IntoRawFd;
    fn record() -> DecodedRecord {
        DecodedRecord {
            mask: libc::FAN_OPEN_EXEC,
            event_fd: File::open("/dev/null").unwrap().into_raw_fd(),
            pid: 42,
            pidfd: None,
            directory_entry: None,
            target: None,
        }
    }
    #[test]
    fn historical_exec_proof_retains_event_type_without_creating_live_authority() {
        let identity = ProcessAttribution {
            pid: 42,
            start_time_monotonic_ns: 123,
        };
        let event = materialize_open_exec_record_bound(record(), Some(identity)).unwrap();
        let FanotifyEvent::OpenExec(event) = event else {
            panic!("exec must retain its own event type")
        };
        assert_eq!(event.process(), identity);
        assert!(
            event.into_identity_pin().is_none(),
            "delivery proof is not a live pidfd"
        );
    }
    #[test]
    fn absent_or_wrong_pid_proof_remains_an_attribution_gap() {
        for witness in [
            None,
            Some(ProcessAttribution {
                pid: 43,
                start_time_monotonic_ns: 123,
            }),
        ] {
            assert!(matches!(
                materialize_open_exec_record_bound(record(), witness).unwrap(),
                FanotifyEvent::AttributionLost {
                    reason: AttributionFailure::MissingPidfd,
                    ..
                }
            ));
        }
    }
}
