//! Bounded protected inputs and fixed, offline tool execution.
use super::{Error, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) fn err(code: &'static str) -> Error {
    Error(code)
}
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn normalized(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path.as_os_str().len() <= 4096
}
fn allowed_owner(m: &Metadata) -> bool {
    m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw()
}
fn stamp(m: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64, u32, u32, u32) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
        m.gid(),
    )
}
fn parents(path: &Path) -> Result<()> {
    if !normalized(path) {
        return Err(err("path_not_normalized"));
    }
    let mut current = PathBuf::from("/");
    for part in path
        .parent()
        .ok_or(err("path_parent_missing"))?
        .components()
    {
        if let Component::Normal(part) = part {
            current.push(part);
        }
        let m = fs::symlink_metadata(&current).map_err(|_| err("protected_parent_unavailable"))?;
        let sticky = allowed_owner(&m) && m.mode() & 0o1000 != 0;
        if !m.is_dir() || !allowed_owner(&m) || (m.mode() & 0o022 != 0 && !sticky) {
            return Err(err("protected_parent_refused"));
        }
    }
    Ok(())
}
pub(super) fn held(path: &Path, maximum: u64) -> Result<(File, Metadata)> {
    parents(path)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| err("protected_file_unavailable"))?;
    let m = f
        .metadata()
        .map_err(|_| err("protected_file_unavailable"))?;
    if !m.is_file() || !allowed_owner(&m) || m.mode() & 0o022 != 0 || m.len() > maximum {
        return Err(err("protected_file_refused"));
    }
    Ok((f, m))
}
pub(super) fn check_directory(path: &Path) -> Result<()> {
    parents(&path.join("receipt"))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| err("protected_directory_unavailable"))?;
    if !metadata.is_dir() || !allowed_owner(&metadata) || metadata.mode() & 0o022 != 0 {
        return Err(err("protected_directory_refused"));
    }
    Ok(())
}
pub(super) fn read(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let (mut f, m) = held(path, maximum)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut f)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| err("protected_read_failed"))?;
    if bytes.len() as u64 > maximum
        || stamp(&m) != stamp(&f.metadata().map_err(|_| err("protected_read_failed"))?)
    {
        return Err(err("protected_file_changed"));
    }
    Ok(bytes)
}

/// Never materialize an index/archive in RAM or use its original path in a child.
pub(super) struct Scratch {
    pub path: PathBuf,
}
impl Scratch {
    pub fn new(parent: &Path) -> Result<Self> {
        parents(&parent.join("review"))?;
        let m = fs::symlink_metadata(parent).map_err(|_| err("scratch_parent_unavailable"))?;
        if !m.is_dir() || !allowed_owner(&m) || m.mode() & 0o077 != 0 {
            return Err(err("scratch_parent_unprotected"));
        }
        for _ in 0..8 {
            let bytes = fs::read("/proc/sys/kernel/random/uuid")
                .map_err(|_| err("scratch_id_unavailable"))?;
            let id = std::str::from_utf8(&bytes)
                .map_err(|_| err("scratch_id_unavailable"))?
                .trim();
            if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return Err(err("scratch_id_unavailable"));
            }
            let path = parent.join(format!("package-review-{id}"));
            use std::os::unix::fs::DirBuilderExt;
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(err("scratch_creation_failed")),
            }
        }
        Err(err("scratch_creation_failed"))
    }
    pub fn snapshot(
        &self,
        source: &Path,
        name: &str,
        maximum: u64,
    ) -> Result<(PathBuf, String, u64)> {
        let (mut input, before) = held(source, maximum)?;
        let target = self.path.join(name);
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&target)
            .map_err(|_| err("scratch_write_failed"))?;
        let mut hash = Sha256::new();
        let mut count = 0;
        let mut buffer = [0u8; 65536];
        loop {
            let n = input
                .read(&mut buffer)
                .map_err(|_| err("protected_read_failed"))?;
            if n == 0 {
                break;
            }
            count += n as u64;
            if count > maximum {
                return Err(err("input_size_exceeded"));
            }
            hash.update(&buffer[..n]);
            output
                .write_all(&buffer[..n])
                .map_err(|_| err("scratch_write_failed"))?;
        }
        if stamp(&before) != stamp(&input.metadata().map_err(|_| err("protected_read_failed"))?)
            || count != before.len()
        {
            return Err(err("protected_file_changed"));
        }
        Ok((target, hex(&hash.finalize()), count))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Bound both pipes, child lifetime and decompressed output. The unreaped child
/// keeps its process-group ID reserved until group cleanup has completed.
pub(super) fn tool(
    program: &str,
    args: &[&std::ffi::OsStr],
    output: &Path,
    maximum: u64,
    seconds: u64,
) -> Result<()> {
    let resolved = fs::canonicalize(program).map_err(|_| err("required_tool_unavailable"))?;
    let (image, before) = held(&resolved, 32 * 1024 * 1024)?;
    if before.mode() & 0o111 == 0 {
        return Err(err("required_tool_unprotected"));
    }
    let limiter =
        fs::canonicalize("/usr/bin/prlimit").map_err(|_| err("required_limiter_unavailable"))?;
    let (limiter_image, limiter_before) = held(&limiter, 32 * 1024 * 1024)?;
    if limiter_before.mode() & 0o111 == 0 {
        return Err(err("required_tool_unprotected"));
    }
    // Bound files opened directly by a tool, including signed-message output.
    let file_limit = format!("--fsize={}", maximum.max(4 * 1024 * 1024));
    let mut child = Command::new(&limiter)
        .args([
            OsStr::new("--core=0"),
            OsStr::new("--cpu=30"),
            OsStr::new("--as=536870912"),
            OsStr::new("--nofile=64"),
            OsStr::new(&file_limit),
            OsStr::new("--"),
            resolved.as_os_str(),
        ])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| err("required_tool_failed"))?;
    let mut reaped = false;
    let result = (|| {
        let mut stdout = child.stdout.take().ok_or(err("tool_pipe_unavailable"))?;
        let mut stderr = child.stderr.take().ok_or(err("tool_pipe_unavailable"))?;
        for flags in [
            &stdout as &dyn std::os::fd::AsFd,
            &stderr as &dyn std::os::fd::AsFd,
        ] {
            let current =
                rustix::fs::fcntl_getfl(flags).map_err(|_| err("tool_pipe_unavailable"))?;
            rustix::fs::fcntl_setfl(flags, current | rustix::fs::OFlags::NONBLOCK)
                .map_err(|_| err("tool_pipe_unavailable"))?;
        }
        let mut sink = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(output)
            .map_err(|_| err("scratch_write_failed"))?;
        let (mut out_bytes, mut err_bytes) = (0u64, 0u64);
        let (mut out_closed, mut err_closed) = (false, false);
        let until = Instant::now() + Duration::from_secs(seconds);
        let mut buffer = [0u8; 65536];
        loop {
            if Instant::now() >= until {
                return Err(err("tool_deadline_exceeded"));
            }
            if !out_closed {
                match stdout.read(&mut buffer) {
                    Ok(0) => out_closed = true,
                    Ok(n) => {
                        out_bytes += n as u64;
                        if out_bytes > maximum {
                            return Err(err("tool_output_exceeded"));
                        }
                        sink.write_all(&buffer[..n])
                            .map_err(|_| err("scratch_write_failed"))?;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => return Err(err("tool_read_failed")),
                }
            }
            if !err_closed {
                match stderr.read(&mut buffer) {
                    Ok(0) => err_closed = true,
                    Ok(n) => {
                        err_bytes += n as u64;
                        if err_bytes > 65536 {
                            return Err(err("tool_output_exceeded"));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => return Err(err("tool_read_failed")),
                }
            }
            if out_closed && err_closed {
                if let Some(status) = child.try_wait().map_err(|_| err("tool_wait_failed"))? {
                    reaped = true;
                    if !status.success() {
                        return Err(err("tool_rejected_input"));
                    }
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        if stamp(&before) != stamp(&image.metadata().map_err(|_| err("required_tool_changed"))?)
            || stamp(&before)
                != stamp(&fs::metadata(&resolved).map_err(|_| err("required_tool_changed"))?)
            || stamp(&limiter_before)
                != stamp(
                    &limiter_image
                        .metadata()
                        .map_err(|_| err("required_tool_changed"))?,
                )
            || stamp(&limiter_before)
                != stamp(&fs::metadata(&limiter).map_err(|_| err("required_tool_changed"))?)
        {
            return Err(err("required_tool_changed"));
        }
        Ok(())
    })();
    if result.is_err() {
        // The child is not reaped until after this group cancellation. In the
        // exit-status failure case try_wait has already reaped it; no pipes or
        // descendants remain, and killing a recycled group must be avoided.
        if !reaped {
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::Kill);
            }
            let _ = child.wait();
        }
    }
    result
}

pub(super) fn current(path: &Path, maximum: u64) -> Result<(String, super::FileObject)> {
    let (mut file, before) = held(path, maximum)?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|_| err("target_read_failed"))?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > maximum {
            return Err(err("target_size_exceeded"));
        }
        hash.update(&buffer[..n]);
    }
    if stamp(&before) != stamp(&file.metadata().map_err(|_| err("target_changed"))?)
        || stamp(&before) != stamp(&fs::symlink_metadata(path).map_err(|_| err("target_changed"))?)
        || before.len() != count
    {
        return Err(err("target_changed"));
    }
    Ok((
        hex(&hash.finalize()),
        super::FileObject {
            device: before.dev().to_string(),
            inode: before.ino().to_string(),
            bytes: count,
            mode: before.mode() & 0o7777,
            uid: before.uid(),
            gid: before.gid(),
            mtime_ns: format!("{}:{:09}", before.mtime(), before.mtime_nsec()),
            ctime_ns: format!("{}:{:09}", before.ctime(), before.ctime_nsec()),
        },
    ))
}
