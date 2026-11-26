//! Held single-thread worker. Fixed updater only; no shell or caller argv.
use super::*;
use std::{os::unix::net::UnixStream, process::Stdio};

fn stamp(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64, u32, u32, u32) {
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
pub(super) fn digest(file: &File, maximum: u64) -> Result<String, String> {
    use std::os::unix::fs::FileExt;
    let before = file.metadata().map_err(|_| "held_file_unavailable")?;
    if !before.is_file()
        || before.uid() != 0
        || before.mode() & 0o022 != 0
        || before.len() > maximum
    {
        return Err("held_file_unprotected_or_too_large".into());
    }
    let mut sha = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut offset = 0;
    loop {
        let n = file
            .read_at(&mut buffer, offset)
            .map_err(|_| "held_file_read_failed")?;
        if n == 0 {
            break;
        }
        offset += n as u64;
        if offset > maximum {
            return Err("held_file_bound_exceeded".into());
        }
        sha.update(&buffer[..n]);
    }
    if offset != before.len()
        || stamp(&before) != stamp(&file.metadata().map_err(|_| "held_file_unavailable")?)
    {
        return Err("held_file_changed".into());
    }
    Ok(hex(&sha.finalize()))
}
pub(super) fn open_manager(
    kind: MaintenanceManager,
    expected: &str,
) -> Result<(File, MaintenanceManagerPin), String> {
    package::protected_directory(Path::new("/usr/bin")).map_err(|e| e.to_string())?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(kind.executable())
        .map_err(|_| "updater_image_unavailable")?;
    let observed = digest(&file, 64 * 1024 * 1024)?;
    let metadata = file.metadata().map_err(|_| "updater_image_unavailable")?;
    if observed != expected || metadata.mode() & 0o111 == 0 {
        return Err("independently_approved_updater_pin_mismatch".into());
    }
    // fexecve is restricted to an ELF executable, never an interpreter script.
    use std::os::unix::fs::FileExt;
    let mut magic = [0; 4];
    file.read_exact_at(&mut magic, 0)
        .map_err(|_| "updater_image_invalid")?;
    if magic != *b"\x7fELF" {
        return Err("updater_must_be_native_elf".into());
    }
    let pin = MaintenanceManagerPin {
        kind,
        expected_sha256: expected.into(),
        observed_sha256: observed,
        object: object(&metadata),
    };
    Ok((file, pin))
}
pub(super) fn peer(socket: &UnixStream, pid: u32) -> Result<(), String> {
    let credentials = rustix::net::sockopt::get_socket_peercred(socket)
        .map_err(|_| "approval_peer_unavailable")?;
    if credentials.uid.as_raw() != 0 || credentials.pid.as_raw_nonzero().get() != pid as i32 {
        return Err("approval_peer_mismatch".into());
    }
    Ok(())
}
pub(super) fn run(args: Vec<OsString>) -> Result<(), String> {
    root()?;
    if args.len() != 2 || args[0] != "--id" {
        return Err("invalid_internal_worker_request".into());
    }
    let id = args[1]
        .to_str()
        .filter(|v| reference_id(v))
        .ok_or("invalid_worker_id")?;
    let parent = rustix::process::getppid().ok_or("worker_parent_unavailable")?;
    // Before approval, parent death cancels this waiting helper. After Go the
    // updater must survive observer death; clear this setting before fexecve.
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::Term))
        .map_err(|_| "worker_parent_guard_failed")?;
    if rustix::process::getppid() != Some(parent) {
        return Err("worker_parent_changed".into());
    }
    let dir = Path::new(ROOT).join("runs").join(id);
    let spec: WorkerSpec = read_json(&dir.join("prepared.json"))?;
    if spec.schema_version != 1
        || spec.archives.is_empty()
        || spec.archives.len() > MAX_MAINTENANCE_TARGETS
        || !normalized(&spec.cgroup_path)
        || !spec.cgroup_path.starts_with("/sys/fs/cgroup")
        || spec.cgroup_path == Path::new("/sys/fs/cgroup")
        || spec.manager.expected_sha256 != spec.manager.observed_sha256
    {
        return Err("worker_preparation_invalid".into());
    }
    let manager =
        File::open("/proc/self/fd/1").map_err(|_| "worker_updater_descriptor_unavailable")?;
    if digest(&manager, 64 * 1024 * 1024)? != spec.manager.expected_sha256
        || object(&manager.metadata().map_err(|_| "updater_unavailable")?) != spec.manager.object
    {
        return Err("worker_updater_changed".into());
    }
    let mut names = Vec::new();
    for (i, archive) in spec.archives.iter().enumerate() {
        // The prepared name must be one fixed numbered archive, not an option,
        // path traversal, arbitrary operand or shell fragment.
        let expected_suffix = if spec.manager.kind == MaintenanceManager::Dpkg {
            ".deb"
        } else {
            ".pkg.tar"
        };
        if !(0..MAX_MAINTENANCE_TARGETS)
            .any(|n| archive.name == format!("package-{n}{expected_suffix}"))
            || !valid_hash(&archive.sha256)
            || spec.archives[..i].iter().any(|a| a.name == archive.name)
        {
            return Err("worker_archive_name_invalid".into());
        }
        let path = dir.join(&archive.name);
        package::protected_directory(&dir).map_err(|e| e.to_string())?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| "worker_archive_unavailable")?;
        if digest(&file, 128 * 1024 * 1024)? != archive.sha256 {
            return Err("worker_archive_changed".into());
        }
        if spec.manager.kind == MaintenanceManager::Pacman {
            let expected = archive
                .signature_sha256
                .as_ref()
                .filter(|v| valid_hash(v))
                .ok_or("worker_signature_missing")?;
            if hash(
                &package::read_protected(&dir.join(format!("{}.sig", archive.name)), 65536)
                    .map_err(|e| e.to_string())?,
            ) != *expected
            {
                return Err("worker_signature_changed".into());
            }
        }
        names.push(path);
    }
    package::protected_directory(&spec.cgroup_path).map_err(|e| e.to_string())?;
    if fs::metadata(&spec.cgroup_path)
        .map_err(|_| "worker_cgroup_unavailable")?
        .ino()
        .to_string()
        != spec.cgroup_id
    {
        return Err("worker_cgroup_changed".into());
    }
    let mut procs = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(spec.cgroup_path.join("cgroup.procs"))
        .map_err(|_| "worker_cgroup_join_refused")?;
    // kernfs parses each write as a complete request; write_fmt may split the
    // decimal PID and newline into separate writes. Supply one small buffer.
    procs
        .write_all(format!("{}\n", std::process::id()).as_bytes())
        .map_err(|_| "worker_cgroup_join_failed")?;
    drop(procs);
    let mut socket =
        UnixStream::connect(dir.join("gate")).map_err(|_| "worker_gate_unavailable")?;
    peer(&socket, parent.as_raw_nonzero().get() as u32)?;
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "worker_gate_timeout_failed")?;
    socket.write_all(b"R").map_err(|_| "worker_ready_failed")?;
    let mut go = [0];
    socket
        .read_exact(&mut go)
        .map_err(|_| "worker_not_approved")?;
    if go != [b'G'] {
        return Err("worker_not_approved".into());
    }
    let approval: MaintenanceTransaction = read_json(&dir.join("approval.json"))?;
    if !approval.validate()
        || approval.id != id
        || approval.actor.pid != std::process::id()
        || approval.manager != spec.manager
        || approval.cgroup_id.to_string() != spec.cgroup_id
        || approval.namespaces != namespaces(std::process::id())?
        || mono()?.saturating_sub(approval.approved_monotonic_ns) > 5_000_000_000
    {
        return Err("worker_approval_mismatch_or_expired".into());
    }
    if digest(&manager, 64 * 1024 * 1024)? != spec.manager.expected_sha256 {
        return Err("updater_changed_before_exec".into());
    }
    drop(socket);
    // /proc/self/fd selects the same held ELF object. The descriptor is only
    // closed after successful exec, so no pathname replacement can substitute
    // an updater. Standard Command owns argv/environment/redirection safely.
    let mut command = Command::new(format!("/proc/self/fd/{}", manager.as_raw_fd()));
    command.arg0(spec.manager.kind.executable()).arg(
        if spec.manager.kind == MaintenanceManager::Dpkg {
            "--install"
        } else {
            "--upgrade"
        },
    );
    if spec.manager.kind == MaintenanceManager::Pacman {
        command.arg("--noconfirm");
    }
    command
        .args(names)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdout(Stdio::from(std::io::stderr()));
    rustix::process::set_parent_process_death_signal(None)
        .map_err(|_| "worker_parent_guard_clear_failed")?;
    let _ = command.exec();
    Err("fixed_updater_exec_failed".into())
}
