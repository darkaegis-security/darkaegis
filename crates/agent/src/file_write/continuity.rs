//! A separate system service retains the already-attached kernel links and inode
//! references. Only the endpoint that owns the guard can arm it.
use super::{Result, hook_abi, parents_trusted};
use darkaegis_protocol::{MAX_FRAME_BYTES, Request, Response};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, sockopt::get_socket_peercred,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zbus::zvariant::{Fd, OwnedObjectPath, Value};

const WAIT: Duration = Duration::from_secs(8);
pub(crate) const ARG: &str = "--retain-file-write-guard";

#[derive(Serialize, Deserialize)]
pub(super) struct Selection {
    pub unit: String,
    pub policy: super::FileWritePolicy,
    pub boot: String,
    pub state_path: PathBuf,
    pub attachment: String,
    pub socket: PathBuf,
    pub agent_unit: Option<String>,
}

fn manager_call<T>(request: impl Future<Output = Result<T>>) -> Result<T> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async { tokio::time::timeout(WAIT, request).await? })
}

async fn launch(channel: &UnixStream) -> Result<()> {
    let exe = std::env::current_exe()?;
    parents_trusted(&exe)?;
    let meta = fs::symlink_metadata(&exe)?;
    let running = fs::metadata("/proc/self/exe")?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || (meta.dev(), meta.ino()) != (running.dev(), running.ino())
    {
        return Err("file guard requires a root-owned installed agent executable".into());
    }
    let exe = exe.to_str().ok_or("agent executable path is not UTF-8")?;
    // A unique activation also allows a replacement after an independent holder fails.
    let instance = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let name = format!(
        "darkaegis-file-guard-{}-{}.service",
        std::process::id(),
        instance.trim()
    );
    let props = vec![
        (
            "Description",
            Value::from("Retain DarkAegis file protection through workload shutdown"),
        ),
        ("Type", Value::from("exec")),
        // Retire on the observed cgroup lifetime, including during host shutdown.
        // A unit dependency on the workload would reserve its name and prevent
        // transient services from being created or recreated under that name.
        ("DefaultDependencies", Value::from(false)),
        ("NoNewPrivileges", Value::from(true)),
        ("CapabilityBoundingSet", Value::from(0_u64)),
        ("CollectMode", Value::from("inactive-or-failed")),
        (
            "StandardInputFileDescriptor",
            Value::from(Fd::from(channel.as_fd())),
        ),
        ("ExecStart", Value::from(vec![(exe, vec![exe, ARG], false)])),
    ];
    let auxiliary: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
    let bus = zbus::Connection::system().await?;
    let reply = bus
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "StartTransientUnit",
            &(name, "fail", props, auxiliary),
        )
        .await?;
    let _: OwnedObjectPath = reply.body().deserialize()?;
    Ok(())
}

impl Selection {
    pub(super) fn retain(&self, handles: &[OwnedFd]) -> Result<UnixStream> {
        let (mut owner, receiver) = UnixStream::pair()?;
        owner.set_read_timeout(Some(WAIT))?;
        owner.set_write_timeout(Some(WAIT))?;
        manager_call(launch(&receiver))?;
        drop(receiver);
        send_handles(&owner, &handles.iter().map(AsFd::as_fd).collect::<Vec<_>>())?;
        serde_json::to_writer(&mut owner, self)?;
        owner.write_all(b"\n")?;
        let mut ready = [0; 1];
        owner.read_exact(&mut ready)?;
        if ready != *b"R" {
            return Err("independent file guard did not confirm attachment".into());
        }
        owner.set_nonblocking(true)?;
        Ok(owner)
    }
}

// Linux UAPI bpf_attr for GET_FD_BY_ID consists of id, next_id, open_flags.
// Aya exposes a link's kernel ID but does not expose its owned file descriptor.
#[allow(unsafe_code)]
pub(super) fn retain_link(id: u32) -> io::Result<OwnedFd> {
    const BPF_LINK_GET_FD_BY_ID: libc::c_long = 30;
    let attr = [id, 0u32, 0u32];
    // SAFETY: the kernel reads the provided three u32 fields. A successful
    // GET_FD_BY_ID returns one new, owned file descriptor.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_LINK_GET_FD_BY_ID,
            attr.as_ptr(),
            size_of_val(&attr),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

const HANDLE_COUNT: usize = hook_abi::HOOKS.len() + 5;

fn send_handles(channel: &UnixStream, handles: &[BorrowedFd<'_>]) -> Result<()> {
    let mut space = [0; rustix::cmsg_space!(ScmRights(HANDLE_COUNT))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if handles.len() != HANDLE_COUNT
        || !control.push(SendAncillaryMessage::ScmRights(handles))
        || net::sendmsg(
            channel,
            &[IoSlice::new(b"F")],
            &mut control,
            SendFlags::NOSIGNAL,
        )? != 1
    {
        return Err("incomplete file guard descriptors".into());
    }
    Ok(())
}

fn receive_handles(channel: &UnixStream) -> Result<Vec<OwnedFd>> {
    let mut space = [0; rustix::cmsg_space!(ScmRights(HANDLE_COUNT))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut marker = [0];
    let msg = net::recvmsg(
        channel,
        &mut [IoSliceMut::new(&mut marker)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut handles = Vec::new();
    for item in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = item {
            handles.extend(fds);
        }
    }
    if msg.bytes != 1
        || marker != *b"F"
        || msg.flags.bits() & libc::MSG_CTRUNC as u32 != 0
        || handles.len() != HANDLE_COUNT
    {
        return Err("incomplete file guard descriptors".into());
    }
    Ok(handles)
}

pub(super) fn agent_unit() -> Result<Option<String>> {
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let path = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("missing cgroup v2 membership")?;
    Ok(Path::new(path)
        .ancestors()
        .filter_map(|p| p.file_name()?.to_str())
        .find(|n| n.ends_with(".service"))
        .map(str::to_owned))
}

async fn depends_on_agent(unit: &str, agent: &str) -> Result<bool> {
    let bus = zbus::Connection::system().await?;
    let manager = zbus::Proxy::new(
        &bus,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?;
    let path: OwnedObjectPath = manager.call("GetUnit", &(unit,)).await?;
    let workload = zbus::Proxy::new(
        &bus,
        "org.freedesktop.systemd1",
        path,
        "org.freedesktop.systemd1.Unit",
    )
    .await?;
    let bindings: Vec<String> = workload.get_property("BindsTo").await?;
    Ok(bindings.iter().any(|name| name == agent))
}

// Keep the original cgroup.events open. A later activation can reuse the
// same service name while shutdown of the original holder is in progress.
fn workload_retired(path: &Path, events: &mut Option<File>) -> bool {
    if events.is_none() {
        match File::open(path) {
            Ok(file) => *events = Some(file),
            Err(e) => return e.kind() == io::ErrorKind::NotFound,
        }
    }
    let mut bytes = [0u8; 1024];
    match events.as_ref().map(|f| f.read_at(&mut bytes, 0)) {
        Some(Ok(n)) => bytes[..n]
            .split(|b| *b == b'\n')
            .any(|line| line == b"populated 0"),
        Some(Err(e)) => matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENOENT)),
        None => false,
    }
}

fn replacement_ready(socket: &Path, previous_pid: i32) -> Result<bool> {
    let fd = net::socket_with(
        net::AddressFamily::UNIX,
        net::SocketType::STREAM,
        net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
        None,
    )?;
    net::connect_unix(&fd, &net::SocketAddrUnix::new(socket)?)?;
    let mut stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    let peer = get_socket_peercred(&stream)?;
    if !peer.uid.is_root() || peer.pid.as_raw_nonzero().get() == previous_pid {
        return Ok(false);
    }
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    serde_json::to_writer(&stream, &Request::ProtectionWithFileWrites)?;
    stream.write_all(b"\n")?;
    let mut frame = Vec::new();
    BufReader::new(stream)
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut frame)?;
    if frame.len() > MAX_FRAME_BYTES || frame.last() != Some(&b'\n') {
        return Ok(false);
    }
    Ok(
        matches!(serde_json::from_slice::<Response>(&frame)?, Response::FileWriteStatus(s)
        if s.mode == "off" || (s.active && matches!(s.mode.as_str(), "enforce" | "audit"))),
    )
}

pub(crate) fn run() -> Result<()> {
    let mut stream = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let peer = get_socket_peercred(&stream)?;
    if !peer.uid.is_root() {
        return Err("file guard requires a root agent".into());
    }
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut handles = receive_handles(&stream)?;
    let mut frame = Vec::new();
    BufReader::new(&stream)
        .take(8193)
        .read_until(b'\n', &mut frame)?;
    if frame.len() > 8192 || frame.last() != Some(&b'\n') {
        return Err("invalid file guard request".into());
    }
    let scope: Selection = serde_json::from_slice(&frame)?;
    if !scope.unit.ends_with(".service")
        || !scope
            .unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@_.-".contains(&b))
    {
        return Err("invalid file guard selection".into());
    }
    let losses = aya::maps::Array::<_, u64>::try_from(aya::maps::Map::Array(
        aya::maps::MapData::from_fd(handles.pop().ok_or("missing loss descriptor")?)?,
    ))?;
    let reader = super::reader::Reader::new(handles.pop().ok_or("missing ring descriptor")?)?;
    let mut journal = super::journal::Journal::open(&scope.state_path, true)?;
    let mut saved_loss = 0;
    let mut prior_error = None;
    let mut capture = |journal: &mut super::journal::Journal| -> Option<bool> {
        let result = (|| -> Result<bool> {
            let mut batch = Vec::new();
            let mut malformed = false;
            let pos = reader.peek(|raw| match super::decode(raw, &scope.boot, &scope.policy) {
                Some(d) if d.blocked => batch.push(d),
                _ => malformed = true,
            })?;
            let lost = losses.get(&0, 0)?;
            if malformed {
                journal.mark_gap()?;
            }
            if !batch.is_empty() || lost != saved_loss {
                journal.capture(&batch, &scope.attachment, lost)?;
                saved_loss = lost;
            }
            reader.acknowledge(pos);
            Ok(batch.len() == super::journal::BATCH)
        })();
        match result {
            Ok(more) => {
                prior_error = None;
                Some(more)
            }
            Err(e) => {
                let message = e.to_string();
                let marker = journal.mark_gap();
                if prior_error.as_ref() != Some(&message) {
                    tracing::error!(%message,?marker,"file-write evidence incomplete, kernel denial remains active");
                    prior_error = Some(message);
                }
                None
            }
        }
    };
    stream.set_read_timeout(None)?;
    stream.write_all(b"R")?;
    stream.set_nonblocking(true)?;
    loop {
        let more = capture(&mut journal);
        match stream.read(&mut [0]) {
            Ok(0) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
            Ok(_) => {}
        }
        if more != Some(true) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let events = Path::new("/sys/fs/cgroup/system.slice")
        .join(&scope.unit)
        .join("cgroup.events");
    let mut original = None;
    let mut check_successor = true;
    let mut next_check = Instant::now();
    while !workload_retired(&events, &mut original) {
        capture(&mut journal);
        if check_successor && Instant::now() >= next_check {
            next_check = Instant::now() + Duration::from_secs(1);
            if replacement_ready(&scope.socket, peer.pid.as_raw_nonzero().get()).unwrap_or(false) {
                // A bound workload must finish stopping even if a new agent
                // has already started with another policy. On a manager error
                // retain all handles and retry. Ungated services can hand off.
                match scope
                    .agent_unit
                    .as_deref()
                    .map(|agent| manager_call(depends_on_agent(&scope.unit, agent)))
                {
                    None | Some(Ok(false)) => break,
                    Some(Ok(true)) => check_successor = false,
                    Some(Err(_)) => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    drop(handles);
    // The original protection can retire now. Keep the map alone alive for a
    // short retry if storage is temporarily busy or full during handoff.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match capture(&mut journal) {
            Some(true) => continue,
            Some(false) => break,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(250)),
            None => break,
        }
    }
    journal.retire(&scope.attachment)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileTypeExt;

    #[test]
    fn accepts_only_all_guard_descriptors() -> Result<()> {
        let (owner, helper) = UnixStream::pair()?;
        let source = File::open("/dev/null")?;
        let handles = vec![source.as_fd(); HANDLE_COUNT];
        assert!(send_handles(&owner, &handles[1..]).is_err());
        send_handles(&owner, &handles)?;
        let retained = receive_handles(&helper)?;
        drop(source);
        for handle in retained {
            assert!(File::from(handle).metadata()?.file_type().is_char_device());
        }
        Ok(())
    }

    #[test]
    fn missing_handles_cannot_acknowledge() -> Result<()> {
        let (mut owner, helper) = UnixStream::pair()?;
        owner.write_all(b"F")?;
        assert!(receive_handles(&helper).is_err());
        Ok(())
    }
}
