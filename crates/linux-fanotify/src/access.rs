//! Explicit inode-directory access marks. Never permission events or file contents.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

/// One access with descriptor object identity, not script-execution proof.
#[derive(Debug)]
pub struct AccessEvent {
    process: ProcessAttribution,
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    version: (u64, i64, i64, i64, i64),
}
impl AccessEvent {
    pub(super) fn new(process: ProcessAttribution, path: PathBuf, m: &Metadata) -> Self {
        Self {
            process,
            path,
            device: m.dev(),
            inode: m.ino(),
            mode: m.mode(),
            version: (
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ),
        }
    }
    /// PIDFD-validated process generation; not an operation-time execution epoch.
    pub const fn process(&self) -> ProcessAttribution {
        self.process
    }
    /// Resolved event descriptor path, with no text decoding.
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Descriptor device identity.
    pub const fn device(&self) -> u64 {
        self.device
    }
    /// Descriptor inode identity.
    pub const fn inode(&self) -> u64 {
        self.inode
    }
    /// Descriptor file type/mode.
    pub const fn mode(&self) -> u32 {
        self.mode
    }
    /// Delivery-time metadata, used only to avoid coalescing observed changes.
    /// This is not a content digest or proof of the bytes read.
    pub const fn observed_version(&self) -> (u64, i64, i64, i64, i64) {
        self.version
    }
}

/// One bounded, nonrecursive notification group with held directory identities.
#[derive(Debug)]
pub struct FanotifyAccessWatcher {
    group: File,
    directories: Vec<(PathBuf, PathBuf, File)>,
}
impl FanotifyAccessWatcher {
    /// Mark only the supplied directories' immediate files. Holds the marked
    /// directory descriptors so a path replacement cannot retarget a mark.
    pub fn watch_directories(paths: &[PathBuf]) -> io::Result<Self> {
        if paths.is_empty() || paths.len() > 32 {
            return Err(invalid_data("access scopes require 1–32 directories"));
        }
        let descriptor = FanotifyCloseWriteWatcher::new_group()?;
        let mut directories = Vec::new();
        for original in paths {
            if !original.is_absolute() || original.parent().is_none() {
                return Err(invalid_data("access scope must be non-root and absolute"));
            }
            let path = fs::canonicalize(original)?;
            if path.parent().is_none() {
                return Err(invalid_data("root access marks are refused"));
            }
            let held = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)?;
            let metadata = held.metadata()?;
            if !metadata.is_dir() {
                return Err(invalid_data("access scope is not a directory"));
            }
            if directories
                .iter()
                .any(|(_, _, other): &(PathBuf, PathBuf, File)| {
                    other
                        .metadata()
                        .is_ok_and(|m| m.dev() == metadata.dev() && m.ino() == metadata.ino())
                })
            {
                return Err(invalid_data("duplicate access directory identity"));
            }
            // SAFETY: both descriptors are held Files. A null pathname makes
            // dirfd the exact marked object; no mutable path lookup is used.
            let result = unsafe {
                libc::fanotify_mark(
                    descriptor.group.as_raw_fd(),
                    libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR,
                    libc::FAN_ACCESS | libc::FAN_EVENT_ON_CHILD,
                    held.as_raw_fd(),
                    std::ptr::null(),
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            directories.push((original.clone(), path, held));
        }
        let watcher = Self {
            group: descriptor.group,
            directories,
        };
        watcher.scope_current()?;
        Ok(watcher)
    }
    /// Reject removed/replaced scopes or a changed configured symlink alias.
    pub fn scope_current(&self) -> io::Result<()> {
        for (original, path, held) in &self.directories {
            if fs::canonicalize(original)? != *path {
                return Err(invalid_data("access directory alias changed"));
            }
            let live = fs::metadata(path)?;
            let pinned = held.metadata()?;
            if !live.is_dir() || live.dev() != pinned.dev() || live.ino() != pinned.ino() {
                return Err(invalid_data("access directory identity changed"));
            }
        }
        Ok(())
    }
    /// Canonical resolved paths of the actual inode-directory scopes.
    pub fn directories(&self) -> impl Iterator<Item = &Path> {
        self.directories.iter().map(|(_, p, _)| p.as_path())
    }
    /// Decode a small kernel batch and release every event/PIDFD on every path.
    pub fn read_events(&self) -> io::Result<Vec<FanotifyEvent>> {
        let mut bytes = [0u8; READ_BUFFER_SIZE];
        let count = (&self.group).read(&mut bytes)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "access notification group ended",
            ));
        }
        let mut remaining = &bytes[..count];
        let mut events = Vec::new();
        while !remaining.is_empty() {
            let (record, len) = decode_record(remaining)?;
            events.push(materialize_descriptor_record(record, libc::FAN_ACCESS)?);
            remaining = &remaining[len..];
        }
        Ok(events)
    }
}
impl AsRawFd for FanotifyAccessWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_raw_fd()
    }
}
