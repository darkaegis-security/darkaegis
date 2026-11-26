//! Owned fanotify execution-permission records. Unanswered records allow on drop.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const READ_BUFFER_SIZE: usize = 4096;

/// A pending execution request. Dropping it without a decision allows the
/// request, avoiding an indefinitely blocked process on an error path.
#[derive(Debug)]
pub struct ExecPermissionEvent {
    group: Arc<File>,
    file: File,
    reported_pid: Option<u32>,
    pidfd: Option<OwnedFd>,
    answered: bool,
}

impl ExecPermissionEvent {
    /// Kernel-supplied descriptor for the exact file opened for execution.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Numeric PID supplied by fanotify. This is context, not a stable identity.
    pub const fn reported_pid(&self) -> Option<u32> {
        self.reported_pid
    }

    /// Hold the original PID object across a best-effort process snapshot.
    /// A legacy kernel or an exited/recycled caller cannot supply actor evidence.
    pub fn with_live_requester<T>(&self, sample: impl FnOnce(u32) -> Option<T>) -> Option<T> {
        let pid = self.reported_pid?;
        let fd = self.pidfd.as_ref()?;
        if super::pid_from_pidfd(fd).ok()? != pid {
            return None;
        }
        let value = sample(pid)?;
        (super::pid_from_pidfd(fd).ok()? == pid).then_some(value)
    }

    /// Responds to the kernel. An unsuccessful write is retried as allow on drop.
    pub fn respond(mut self, allow: bool) -> io::Result<()> {
        write_response(&self.group, self.file.as_raw_fd(), allow)?;
        self.answered = true;
        Ok(())
    }
}

impl Drop for ExecPermissionEvent {
    fn drop(&mut self) {
        if !self.answered {
            let _ = write_response(&self.group, self.file.as_raw_fd(), true);
        }
    }
}

/// A pending request or a visible kernel queue overflow.
#[derive(Debug)]
pub enum ExecPermissionRecord {
    /// Execution request needing an allow/deny answer.
    Request(ExecPermissionEvent),
    /// At least one request was lost; no unobserved request can be denied.
    QueueOverflow,
}

/// Nonblocking execution-permission fanotify group for explicitly selected mounts.
#[derive(Debug)]
pub struct ExecPermissionWatcher {
    group: Option<Arc<File>>,
}

impl ExecPermissionWatcher {
    /// Marks the mounts containing the supplied paths, not merely those paths.
    /// Caller must verify that each path is the intended mount root.
    pub fn watch_mounts(mount_paths: &[PathBuf]) -> io::Result<Self> {
        if mount_paths.is_empty() || mount_paths.len() > 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1-16 mount paths",
            ));
        }
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        let event_flags = u32::try_from(libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC)
            .map_err(|_| io::Error::other("fanotify event flags exceed u32"))?;
        // SAFETY: The syscall returns a new descriptor and takes no pointers.
        let mut raw = unsafe { libc::fanotify_init(flags | libc::FAN_REPORT_PIDFD, event_flags) };
        if raw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            // Older kernels still enforce; process attribution then stays unavailable.
            // SAFETY: same scalar arguments without the optional reporting flag.
            raw = unsafe { libc::fanotify_init(flags, event_flags) };
        }
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: This is the sole ownership conversion of the new descriptor.
        let group = Arc::new(unsafe { File::from_raw_fd(raw) });
        for path in mount_paths {
            if !is_exact_nonroot_mountpoint(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "permission scope must be an exact non-root mountpoint",
                ));
            }
            let encoded = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "mount path contains NUL")
            })?;
            // SAFETY: Encoded path and fanotify descriptor remain live.
            let result = unsafe {
                libc::fanotify_mark(
                    group.as_raw_fd(),
                    libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                    libc::FAN_OPEN_EXEC_PERM,
                    libc::AT_FDCWD,
                    encoded.as_ptr(),
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { group: Some(group) })
    }

    /// Reads the next available batch. `WouldBlock` means no request is ready.
    /// A malformed batch closes the group, releasing outstanding requests.
    pub fn read_events(&mut self) -> io::Result<Vec<ExecPermissionRecord>> {
        let group = self
            .group
            .as_ref()
            .ok_or_else(|| io::Error::other("permission group closed"))?;
        let mut buffer = [0_u8; READ_BUFFER_SIZE];
        let bytes_read = (&**group).read(&mut buffer)?;
        if bytes_read == 0 {
            self.group = None;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "permission group closed",
            ));
        }
        let result = decode_batch(&buffer[..bytes_read], group);
        if result.is_err() {
            self.group = None;
        }
        result
    }
}

fn is_exact_nonroot_mountpoint(path: &Path) -> io::Result<bool> {
    if !path.is_absolute() || !path.is_dir() || path.is_symlink() || path == Path::new("/") {
        return Ok(false);
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Ok(false);
    }
    let mountinfo = fs::read("/proc/self/mountinfo")?;
    Ok(mountinfo.split(|byte| *byte == b'\n').any(|line| {
        let Some(encoded) = line.split(|byte| *byte == b' ').nth(4) else {
            return false;
        };
        decode_mountinfo_path(encoded).as_deref() == Some(canonical.as_os_str().as_bytes())
    }))
}

fn decode_mountinfo_path(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut cursor = 0;
    while cursor < encoded.len() {
        if encoded[cursor] == b'\\' {
            let octal = encoded.get(cursor + 1..cursor + 4)?;
            if !octal.iter().all(|byte| (b'0'..=b'7').contains(byte)) {
                return None;
            }
            let value = u16::from(octal[0] - b'0') * 64
                + u16::from(octal[1] - b'0') * 8
                + u16::from(octal[2] - b'0');
            decoded.push(u8::try_from(value).ok()?);
            cursor += 4;
        } else {
            decoded.push(encoded[cursor]);
            cursor += 1;
        }
    }
    Some(decoded)
}

impl AsRawFd for ExecPermissionWatcher {
    fn as_raw_fd(&self) -> RawFd {
        self.group.as_ref().map_or(-1, |group| group.as_raw_fd())
    }
}

fn decode_batch(mut bytes: &[u8], group: &Arc<File>) -> io::Result<Vec<ExecPermissionRecord>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let (record, event_len) = super::decode_record(bytes)?;
        let fd = record.event_fd;
        let mask = record.mask;
        let pid = record.pid;
        let pidfd = record.pidfd.filter(|fd| *fd >= 0).map(|fd| {
            // SAFETY: fanotify installed this descriptor for this event exactly once.
            unsafe { OwnedFd::from_raw_fd(fd) }
        });
        if mask & libc::FAN_Q_OVERFLOW != 0 {
            if fd >= 0 {
                let _ = write_response(group, fd, true);
                // SAFETY: Valid metadata identifies a kernel-installed event FD.
                let _file = unsafe { File::from_raw_fd(fd) };
            }
            result.push(ExecPermissionRecord::QueueOverflow);
        } else if fd >= 0 {
            // SAFETY: The kernel installed the event FD once for this record.
            let file = unsafe { File::from_raw_fd(fd) };
            if mask & libc::FAN_OPEN_EXEC_PERM == 0 {
                let _ = write_response(group, fd, true);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected permission event mask",
                ));
            }
            result.push(ExecPermissionRecord::Request(ExecPermissionEvent {
                group: Arc::clone(group),
                file,
                reported_pid: u32::try_from(pid).ok().filter(|value| *value != 0),
                pidfd,
                answered: false,
            }));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "permission event missing file descriptor",
            ));
        }
        bytes = &bytes[event_len..];
    }
    Ok(result)
}

fn write_response(group: &File, fd: RawFd, allow: bool) -> io::Result<()> {
    let mut response = [0_u8; 8];
    response[..4].copy_from_slice(&fd.to_ne_bytes());
    response[4..].copy_from_slice(
        &(if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        })
        .to_ne_bytes(),
    );
    (&*group).write_all(&response)
}
