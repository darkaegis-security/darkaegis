//! File modification policy for one system service and a selected file.
pub(crate) mod continuity;
mod hook_abi;
mod journal;
mod reader;
use aya::{
    Btf, Ebpf,
    maps::{Array, HashMap, MapData, RingBuf},
    programs::{Lsm, links::FdLink},
};
use darkaegis_common::config::{ExecutionPreventionMode as Mode, FileWritePolicy};
use darkaegis_detection::DetectionFinding;
use darkaegis_events::{
    AlertConfidence, AlertEvidenceStep, AlertEvidenceStepKind, AlertEvidenceStepRelation,
    AlertSeverity, BehaviorCategory, ProcessGenerationDomain, ProcessIdentity,
};
use darkaegis_protocol::{FileWriteDecision, FileWriteOperation, FileWriteStatus};
use darkaegis_storage::{load_protected_json, store_protected_json};
use std::{
    error::Error,
    fs::{self, File, Metadata, OpenOptions},
    io::Read,
    os::fd::{AsFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const OBJECT: &str = "/usr/lib/darkaegis/ebpf/darkaegis-file-write.bpf.o";
const MAX_BYTES: usize = 256 * 1024;
const KEEP: usize = 32;
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) struct Guard {
    policy: FileWritePolicy,
    state_path: PathBuf,
    socket: PathBuf,
    uid: u32,
    history_readable: bool,
    status: Mutex<FileWriteStatus>,
}

fn parents_trusted(path: &Path) -> Result<()> {
    for dir in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("path has a symlink or a directory writable outside root".into());
        }
    }
    Ok(())
}

fn pin(path: &Path, directory: bool) -> Result<File> {
    parents_trusted(path)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    let m = f.metadata()?;
    if m.uid() != 0
        || (directory && (!m.is_dir() || m.mode() & 0o022 != 0))
        || (!directory && !m.is_file())
    {
        return Err(
            "selected object must be a root-owned regular file or service directory".into(),
        );
    }
    Ok(f)
}

fn device(m: &Metadata) -> u32 {
    (nix::sys::stat::major(m.dev()) << 20 | nix::sys::stat::minor(m.dev())) as u32
}

fn still_selected(path: &Path, selected: &Metadata) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.dev() == selected.dev() && m.ino() == selected.ino())
}

struct Attachment {
    _program: Ebpf,
    retention: Option<(continuity::Selection, std::os::unix::net::UnixStream)>,
    handles: Vec<OwnedFd>,
    ring: RingBuf<MapData>,
    losses: Array<MapData, u64>,
}

impl Attachment {
    fn open(
        policy: &FileWritePolicy,
        path: &Path,
        socket: &Path,
        state_path: &Path,
        boot: &str,
        target_file: &File,
        parent_file: &File,
    ) -> Result<Self> {
        if !fs::read_to_string("/sys/kernel/security/lsm")?
            .trim()
            .split(',')
            .any(|name| name == "bpf")
        {
            return Err("BPF is absent from the active kernel LSM list".into());
        }
        let target = &target_file.metadata()?;
        let parent = &parent_file.metadata()?;
        let slice = pin(Path::new("/sys/fs/cgroup/system.slice"), true)?;
        if rustix::fs::fstatfs(&slice)?.f_type as i64 != 0x63677270 {
            return Err("system service requires cgroup v2".into());
        }
        parents_trusted(Path::new(OBJECT))?;
        let object = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(OBJECT)?;
        let meta = object.metadata()?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || meta.len() > 1024 * 1024
        {
            return Err("unsafe file-write kernel object".into());
        }
        let mut bytes = Vec::new();
        object.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        let mut program = Ebpf::load(&bytes)?;
        let basename = path.file_name().ok_or("missing target name")?.as_bytes();
        let mut file_key = [0u8; 256];
        let mut unit_key = [0u8; 132];
        if basename.len() >= file_key.len() || policy.service_unit.len() >= unit_key.len() {
            return Err("file or service name exceeds kernel selector size".into());
        }
        file_key[..basename.len()].copy_from_slice(basename);
        unit_key[..policy.service_unit.len()].copy_from_slice(policy.service_unit.as_bytes());
        HashMap::<_, [u8; 256], u32>::try_from(
            program
                .map_mut("file_names")
                .ok_or("missing file selector")?,
        )?
        .insert(file_key, 1, 0)?;
        HashMap::<_, [u8; 132], u32>::try_from(
            program
                .map_mut("unit_names")
                .ok_or("missing service selector")?,
        )?
        .insert(unit_key, 1, 0)?;
        let mut selector = [0u8; 40];
        selector[..8].copy_from_slice(&slice.metadata()?.ino().to_ne_bytes());
        selector[8..16].copy_from_slice(&target.ino().to_ne_bytes());
        selector[16..24].copy_from_slice(&parent.ino().to_ne_bytes());
        selector[24..28].copy_from_slice(&device(target).to_ne_bytes());
        selector[28..32].copy_from_slice(&device(parent).to_ne_bytes());
        selector[32..36].copy_from_slice(
            &(if policy.mode == Mode::Enforce {
                2u32
            } else {
                1
            })
            .to_ne_bytes(),
        );
        selector[36..].copy_from_slice(&(basename.len() as u32).to_ne_bytes());
        let ring = RingBuf::try_from(
            program
                .take_map("decisions")
                .ok_or("missing decision ring")?,
        )?;
        let loss_map = program.take_map("losses").ok_or("missing loss counter")?;
        let aya::maps::Map::Array(map) = &loss_map else {
            return Err("invalid loss map".into());
        };
        let loss_fd = map.fd().as_fd().try_clone_to_owned()?;
        let losses = Array::try_from(loss_map)?;
        let btf = Btf::from_sys_fs()?;
        hook_abi::verify(&fs::read("/sys/kernel/btf/vmlinux")?, hook_abi::HOOKS)?;
        let mut handles = Vec::new();
        for &(name, hook, _) in hook_abi::HOOKS {
            let lsm: &mut Lsm = program
                .program_mut(name)
                .ok_or("missing file protection program")?
                .try_into()?;
            lsm.load(hook, &btf)
                .map_err(|e| format!("cannot load {hook}: {e}"))?;
            let id = lsm
                .attach()
                .map_err(|e| format!("cannot attach {hook}: {e}"))?;
            if policy.mode == Mode::Enforce {
                let link = FdLink::from(lsm.take_link(id)?);
                handles.push(continuity::retain_link(link.info()?.id())?);
            }
        }
        let retention = if policy.mode == Mode::Enforce {
            handles.push(target_file.as_fd().try_clone_to_owned()?);
            handles.push(parent_file.as_fd().try_clone_to_owned()?);
            handles.push(slice.into());
            handles.push(ring.as_fd().try_clone_to_owned()?);
            handles.push(loss_fd);
            let scope = continuity::Selection {
                boot: boot.into(),
                policy: policy.clone(),
                state_path: state_path.to_owned(),
                attachment: fs::read_to_string("/proc/sys/kernel/random/uuid")?
                    .trim()
                    .into(),
                unit: policy.service_unit.clone(),
                socket: socket.to_owned(),
                agent_unit: continuity::agent_unit()?,
            };
            let owner = scope
                .retain(&handles)
                .map_err(|e| format!("cannot retain file guard across agent exit: {e}"))?;
            Some((scope, owner))
        } else {
            handles.push(slice.into());
            None
        };
        // All hooks stay inert until this single initial publication.
        Array::<_, [u8; 40]>::try_from(program.map_mut("policy_v2").ok_or("missing file policy")?)?
            .set(0, selector, 0)?;
        Ok(Self {
            _program: program,
            retention,
            handles,
            ring,
            losses,
        })
    }
}

impl Guard {
    pub(crate) fn new(policy: &FileWritePolicy, base: &Path, socket: &Path, uid: u32) -> Arc<Self> {
        let mut name = base.as_os_str().to_owned();
        name.push(".file-write");
        let state_path = PathBuf::from(name);
        let load = (|| -> Result<Vec<FileWriteDecision>> {
            let parent = state_path.parent().ok_or("missing receipt directory")?;
            if !parent.exists() {
                if policy.mode == Mode::Off {
                    return Ok(Vec::new());
                }
                fs::DirBuilder::new().mode(0o700).create(parent)?;
            }
            let recent =
                load_protected_json::<Vec<FileWriteDecision>>(&state_path, MAX_BYTES, uid)?
                    .unwrap_or_default();
            if recent.len() > KEEP {
                return Err("invalid file-write receipt count".into());
            }
            Ok(recent)
        })();
        let mode = match policy.mode {
            Mode::Off => "off",
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
        };
        let status = FileWriteStatus {
            service_unit: (policy.mode != Mode::Off).then(|| policy.service_unit.clone()),
            protected_path: policy
                .path
                .as_ref()
                .and_then(|p| p.to_str())
                .map(str::to_owned),
            mode: mode.into(),
            storage_error: load.is_err(),
            recent: load.unwrap_or_default(),
            ..Default::default()
        };
        Arc::new(Self {
            policy: policy.clone(),
            state_path,
            socket: socket.to_owned(),
            uid,
            history_readable: !status.storage_error,
            status: Mutex::new(status),
        })
    }
    pub(crate) fn snapshot(&self) -> FileWriteStatus {
        let mut s = self.status.lock().unwrap().clone();
        // Newest eight, with room for escaped paths inside one IPC frame.
        if s.recent.len() > 8 {
            s.recent.drain(..s.recent.len() - 8);
        }
        s
    }
    fn availability(&self, active: bool, why: Option<String>) {
        let mut s = self.status.lock().unwrap();
        if why != s.unavailable {
            if let Some(reason) = &why {
                tracing::warn!(%reason,"file-write protection unavailable");
            }
        }
        s.active = active;
        s.unavailable = why;
    }
    pub(crate) fn start(
        self: &Arc<Self>,
        boot: String,
        emit: impl Fn(DetectionFinding) -> bool + Send + Sync + 'static,
    ) {
        let emit = Arc::new(emit);
        if self.policy.mode == Mode::Enforce || journal::exists(&self.state_path).unwrap_or(true) {
            let guard = Arc::clone(self);
            let emit = Arc::clone(&emit);
            if std::thread::Builder::new()
                .name("da-file-replay".into())
                .spawn(move || {
                    guard.replay(|d| emit(d));
                })
                .is_err()
            {
                self.status.lock().unwrap().storage_error = true;
            }
        }
        if self.policy.mode == Mode::Off {
            return;
        }
        let this = Arc::clone(self);
        if let Err(e) = std::thread::Builder::new()
            .name("da-file-write".into())
            .spawn(move || {
                if let Err(e) = this.run(&boot, |d| emit(d)) {
                    this.availability(false, Some(e.to_string()));
                }
            })
        {
            self.availability(false, Some(e.to_string()));
        }
    }
    fn save_receipts(&self, batch: &[FileWriteDecision]) -> Result<()> {
        if !self.history_readable {
            return Err("cannot replace unreadable file-write history".into());
        }
        let mut s = self.status.lock().unwrap();
        let mut recent = s.recent.clone();
        for d in batch {
            if !recent.iter().any(|r| r.id == d.id) {
                recent.push(d.clone());
            }
        }
        recent.sort_by_key(|r| r.observed_unix_ms);
        let trim = recent.len().saturating_sub(KEEP);
        recent.drain(..trim);
        if recent != s.recent {
            store_protected_json(&self.state_path, &recent, MAX_BYTES, self.uid)?;
            s.recent = recent;
        }
        Ok(())
    }

    fn replay(&self, emit: impl Fn(DetectionFinding) -> bool) {
        let mut journal = None;
        let mut previous_error = None;
        loop {
            let result = (|| -> Result<bool> {
                if journal.is_none() {
                    if !journal::exists(&self.state_path)? {
                        return Ok(false);
                    }
                    journal = Some(journal::Journal::open(&self.state_path, false)?);
                }
                let j = journal.as_mut().unwrap();
                let lost = j.lost()?;
                let gap = j.gap()?;
                {
                    let mut s = self.status.lock().unwrap();
                    s.lost = s.lost.max(lost);
                    if gap {
                        s.storage_error = true;
                    }
                }
                let batch = j.pending()?;
                if batch.is_empty() {
                    return Ok(false);
                }
                self.save_receipts(&batch)?;
                for d in &batch {
                    if !emit(finding(d)) {
                        return Err("file-write alert delivery pending".into());
                    }
                }
                j.acknowledge(&batch)?;
                Ok(true)
            })();
            match result {
                Ok(true) => {
                    previous_error = None;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    let message = e.to_string();
                    self.status.lock().unwrap().storage_error = true;
                    if previous_error.as_ref() != Some(&message) {
                        tracing::warn!(%message,"file-write evidence replay delayed");
                        previous_error = Some(message);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    fn run(&self, boot: &str, emit: impl Fn(DetectionFinding) -> bool) -> Result<()> {
        if !self.history_readable {
            return Err("cannot load protected file-write history".into());
        }
        let path = self
            .policy
            .path
            .as_deref()
            .ok_or("missing protected path")?;
        let parent_path = path.parent().ok_or("protected file has no parent")?;
        let parent_fd = pin(parent_path, true)?;
        let parent = parent_fd.metadata()?;
        let pinned = pin(path, false)?;
        let target = pinned.metadata()?;
        if !still_selected(parent_path, &parent) || !still_selected(path, &target) {
            return Err("file selection changed during attachment".into());
        }
        let mut a = Attachment::open(
            &self.policy,
            path,
            &self.socket,
            &self.state_path,
            boot,
            &pinned,
            &parent_fd,
        )?;
        self.availability(true, None);
        let mut lost = 0u64;
        loop {
            if let Some((scope, owner)) = &mut a.retention {
                match owner.read(&mut [0]) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) => {}
                    _ => {
                        self.availability(
                            false,
                            Some("independent file guard disconnected".into()),
                        );
                        match scope.retain(&a.handles) {
                            Ok(new_owner) => {
                                *owner = new_owner;
                                self.availability(true, None);
                            }
                            Err(e) => {
                                self.availability(
                                    false,
                                    Some(format!("cannot restore independent file guard: {e}")),
                                );
                                std::thread::sleep(Duration::from_secs(1));
                            }
                        }
                    }
                }
            }
            let mut batch = Vec::new();
            let mut malformed = 0u64;
            if a.retention.is_none() {
                for _ in 0..256 {
                    let Some(raw) = a.ring.next() else { break };
                    if let Some(d) = decode(&raw, boot, &self.policy) {
                        batch.push(d);
                    } else {
                        malformed += 1;
                    }
                }
                lost = lost.saturating_add(malformed);
                let kernel_lost = a.losses.get(&0, 0)?;
                let mut s = self.status.lock().unwrap();
                s.lost = s.lost.max(lost.saturating_add(kernel_lost));
            }
            if !batch.is_empty() {
                if self.save_receipts(&batch).is_err() {
                    self.status.lock().unwrap().storage_error = true;
                }
                for d in batch {
                    let _ = emit(finding(&d));
                }
            }
            if !still_selected(parent_path, &parent) {
                return Err(
                    "protected parent directory changed; review the path and restart the agent"
                        .into(),
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

#[allow(unsafe_code)]
fn observed_ms(source_ns: u64) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // bpf_ktime_get_ns and CLOCK_MONOTONIC have the same suspend semantics.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    let mono = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((now.saturating_sub(mono.saturating_sub(source_ns) as u128) / 1_000_000) as u64)
}

fn decode(r: &[u8], boot: &str, policy: &FileWritePolicy) -> Option<FileWriteDecision> {
    let path = policy.path.as_deref()?;
    if r.len() != 192 {
        return None;
    }
    let q = |i: usize| u64::from_ne_bytes(r[i..i + 8].try_into().unwrap());
    let w = |i: usize| u32::from_ne_bytes(r[i..i + 4].try_into().unwrap());
    let (pid, tid, mode) = (w(36), w(48), w(52));
    if pid == 0 || !matches!(mode, 1 | 2) {
        return None;
    }
    let executable = std::str::from_utf8(r[64..].split(|b| *b == 0).next()?)
        .ok()
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(str::to_owned);
    let operation = match w(60) {
        1 => FileWriteOperation::Write,
        2 => FileWriteOperation::Truncate,
        3 => FileWriteOperation::Rename,
        4 => FileWriteOperation::Unlink,
        5 => FileWriteOperation::MapSharedWrite,
        6 => FileWriteOperation::ProtectSharedWrite,
        _ => return None,
    };
    let dev = w(56);
    Some(FileWriteDecision {
        operation,
        id: format!("file_permission:{boot}:{}:{pid}:{tid}", q(0)),
        observed_unix_ms: observed_ms(q(0))?,
        blocked: mode == 2,
        service_unit: policy.service_unit.clone(),
        path: path.to_str()?.into(),
        reason: policy
            .reason
            .clone()
            .unwrap_or_else(|| "This service is restricted from changing the selected file".into()),
        device: nix::sys::stat::makedev((dev >> 20) as _, (dev & 0xfffff) as _),
        inode: q(24),
        pid,
        birth_ns: q(8),
        uid: w(40),
        gid: w(44),
        executable,
        image_device: w(32),
        image_inode: q(16),
    })
}

fn finding(d: &FileWriteDecision) -> DetectionFinding {
    let (rule_id, rule_name, severity, outcome) = if d.blocked {
        (
            "DA-FILE-WRITE-BLOCKED",
            "File write blocked",
            AlertSeverity::High,
            "The kernel returned EPERM",
        )
    } else {
        (
            "DA-FILE-WRITE-AUDIT",
            "Would block file write",
            AlertSeverity::Medium,
            "Audit permitted the requested operation",
        )
    };
    let object = if d.inode == 0 {
        "no existing inode at the selected entry".to_owned()
    } else {
        format!("device {}, inode {}", d.device, d.inode)
    };
    DetectionFinding {
        rule_id,
        rule_name,
        severity,
        description: "A service requested permission to change its selected file.",
        confidence: AlertConfidence::High,
        behavior_category: BehaviorCategory::Persistence,
        process: ProcessIdentity {
            pid: d.pid,
            start_time_monotonic_ns: (d.birth_ns != 0).then_some(d.birth_ns),
            generation_domain: ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1,
        },
        process_executable: d.executable.clone(),
        event_id: d.id.clone(),
        supporting_event_ids: vec![d.id.clone()],
        evidence_steps: vec![AlertEvidenceStep {
            event_id: d.id.clone(),
            kind: AlertEvidenceStepKind::FileWritePermission,
            relation: AlertEvidenceStepRelation::Trigger,
        }],
        source_process_fault: None,
        timestamp_unix_ms: d.observed_unix_ms,
        rationale: format!(
            "{outcome}. {} requested {} on {} ({object}). UID {}, GID {}. Policy reason: {}.",
            d.service_unit,
            d.operation.label(),
            d.path,
            d.uid,
            d.gid,
            d.reason
        ),
    }
}
