//! Bounded optional cgroup-scoped interpreter evidence. No response authority.
use super::interpreter_input_experiment::{
    InputActor, InputFile, InputHealth, InputOperation, InputSelection, InterpreterInputJoin,
    InterpreterInputRead, InterpreterPin, RuntimeProfile, decode_input_record,
};
use super::script_exec_experiment::{
    KernelScriptLaunch, ScriptExecRecord, ScriptLaunchJoin, decode_script_exec_record,
};
use super::{ExecFileIdentity, ResolvedExecEvent, ResolvedExecHealth};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::FExit;
use aya::{Btf, Ebpf};
use darkaegis_common::config::InterpreterEvidenceConfig;
use darkaegis_events::{
    Event, FilePath, InterpreterActivityEvent, InterpreterEvidence, InterpreterFileIdentity,
    InterpreterHandoff, InterpreterRuntimeProfile, ProcessExecEvent, ProcessGenerationDomain,
    ProcessPlatformMetadata,
};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::unix::AsyncFd;

struct Scope {
    path: PathBuf,
    file: File,
    device: u64,
    inode: u64,
}
impl Scope {
    fn open(path: &Path) -> Result<Self, String> {
        if fs::canonicalize(path).map_err(|e| e.to_string())? != path {
            return Err("scope path must not contain aliases".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)
            .map_err(|e| e.to_string())?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_dir()
            || m.uid() != 0
            || m.mode() & 0o022 != 0
            || rustix::fs::fstatfs(&file)
                .map_err(|e| e.to_string())?
                .f_type as u64
                != 0x63677270
            || fs::metadata(path.parent().ok_or("scope parent")?)
                .map_err(|e| e.to_string())?
                .dev()
                != m.dev()
        {
            return Err("requires an explicit protected non-root cgroup v2 directory".into());
        }
        Ok(Self {
            path: path.to_owned(),
            file,
            device: m.dev(),
            inode: m.ino(),
        })
    }
    fn current(&self) -> bool {
        let held = self.file.metadata();
        let current = fs::symlink_metadata(&self.path);
        matches!((held,current),(Ok(a),Ok(b)) if a.dev()==self.device && a.ino()==self.inode && b.is_dir() && b.dev()==self.device && b.ino()==self.inode && b.uid()==0 && b.mode()&0o022==0)
    }
}

const SYSTEM_SLICE: &str = "/sys/fs/cgroup/system.slice";

fn service_key(path: &Path, parent: u64) -> Option<[u8; 136]> {
    let name = path.file_name()?.as_encoded_bytes();
    // Reserve a byte beyond the terminator to distinguish a truncated kernel name.
    if path.parent()? != Path::new(SYSTEM_SLICE) || !name.ends_with(b".service") || name.len() > 126
    {
        return None;
    }
    let mut key = [0; 136];
    key[..8].copy_from_slice(&parent.to_ne_bytes());
    key[8..8 + name.len()].copy_from_slice(name);
    Some(key)
}

/// Live cgroup IDs for selected system services in launch-only observation.
pub struct InterpreterServiceScopes {
    parent: Scope,
    paths: Vec<PathBuf>,
    ids: BpfHashMap<MapData, u64, u32>,
}
impl InterpreterServiceScopes {
    fn attach(object: &mut Ebpf, paths: Vec<PathBuf>) -> Result<Self, String> {
        let parent = Scope::open(Path::new(SYSTEM_SLICE))?;
        let mut keys = BpfHashMap::<_, [u8; 136], u32>::try_from(
            object
                .map_mut("SERVICE_KEYS")
                .ok_or("missing service keys")?,
        )
        .map_err(|e| e.to_string())?;
        for (slot, path) in paths.iter().enumerate() {
            keys.insert(
                service_key(path, parent.inode).ok_or("invalid service scope")?,
                slot as u32 + 1,
                0,
            )
            .map_err(|e| e.to_string())?;
        }
        for (program, hook) in [
            ("da_service_removed", "cgroup_rmdir"),
            ("da_service_renamed", "cgroup_rename"),
            ("da_service_mkdir", "cgroup_mkdir"),
        ] {
            super::attach_raw_tracepoint(object, program, hook)?;
        }
        let mut ids = BpfHashMap::try_from(
            object
                .take_map("INTERPRETER_SCOPES")
                .ok_or("missing scopes")?,
        )
        .map_err(|e| e.to_string())?;
        // Install creation and removal observers before seeding any group which
        // was already running. A held descriptor disambiguates a concurrent exit.
        for (slot, path) in paths.iter().enumerate() {
            if Self::metadata(path, &parent)?.is_some() {
                let scope = match Scope::open(path) {
                    Ok(s) => s,
                    Err(_) if Self::metadata(path, &parent)?.is_none() => continue,
                    Err(e) => return Err(e),
                };
                ids.insert(scope.inode, slot as u32 + 1, 0)
                    .map_err(|e| e.to_string())?;
                if !scope.current() {
                    let _ = ids.remove(&scope.inode);
                }
            }
        }
        Ok(Self { parent, paths, ids })
    }
    fn metadata(path: &Path, parent: &Scope) -> Result<Option<u64>, String> {
        match fs::symlink_metadata(path) {
            Ok(m)
                if m.is_dir()
                    && m.uid() == 0
                    && m.mode() & 0o022 == 0
                    && m.dev() == parent.device =>
            {
                Ok(Some(m.ino()))
            }
            Ok(_) => Err("unprotected interpreter service scope".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    /// Independently verify the canonical exec's cgroup against the protected
    /// configured directory. A vanished group cannot authenticate a late exec.
    pub fn contains(&self, id: u64) -> bool {
        let Some(slot) = self.ids.get(&id, 0).ok().and_then(|v| v.checked_sub(1)) else {
            return false;
        };
        self.paths.get(slot as usize).is_some_and(|p| {
            self.parent.current() && Self::metadata(p, &self.parent) == Ok(Some(id))
        })
    }
    fn current(&self) -> bool {
        self.parent.current()
            && self
                .paths
                .iter()
                .all(|p| Self::metadata(p, &self.parent).is_ok())
    }
}

/// Minimized source counters. Paths, argv and runtime hashes stay out of health.
#[derive(Clone, Copy, Debug, Default)]
pub struct InterpreterCollectorHealth {
    /// Active exact processes held in bounded working state.
    pub active_processes: usize,
    /// Complete auxiliary observations supplied for canonical binding.
    pub candidates: u64,
    /// Direct invocation forms outside the qualified grammar/privacy boundary.
    pub unqualified_inputs: u64,
    /// Complete kernel launch evidence with an unavailable requested name.
    pub unavailable_paths: u64,
    /// Source field/map and attribution failures.
    pub source_failures: u64,
    /// Kernel ring losses.
    pub ring_drops: u64,
    /// Repeated reads coalesced by exact open handle.
    pub coalesced_reads: u64,
}

/// Fully qualified auxiliary proof, awaiting independent canonical exec binding.
#[derive(Clone, Debug)]
pub enum InterpreterCandidate {
    /// Kernel-confirmed successful interpreter launch with optional original name.
    Kernel {
        /// Complete ordered kernel delegation/success chain.
        launch: KernelScriptLaunch,
        /// Original requested outer-script name, if captured completely.
        requested_path: Option<FilePath>,
    },
    /// Pinned interpreter file-operand read, not executed statements.
    Input(InterpreterInputRead),
}
impl InterpreterCandidate {
    /// Exact identity key shared with same-hook canonical process proof.
    pub fn key(&self) -> (u32, u64, u64) {
        match self {
            Self::Kernel { launch, .. } => (
                launch.success.pid,
                launch.success.task_start_ns,
                launch.success.self_exec_id,
            ),
            Self::Input(p) => (p.actor.pid, p.actor.birth_ns, p.actor.epoch),
        }
    }
    /// Bind without nearest-time, pathname or PID-only fallback. Source times
    /// need not equal the independent canonical hook's timestamp.
    pub fn bind(
        self,
        exec: &ProcessExecEvent,
        boot: &str,
        event_id: String,
    ) -> Result<Event, String> {
        Event::ProcessExec(exec.clone())
            .validate()
            .map_err(|e| e.to_string())?;
        let (pid, birth, epoch) = self.key();
        let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
            return Err("interpreter_canonical_proof_missing".into());
        };
        let proof = meta
            .kernel_exec_proof
            .ok_or("interpreter_canonical_proof_missing")?;
        let main = proof
            .main_executable_file
            .ok_or("interpreter_canonical_image_missing")?;
        if exec.host.boot_session_id != boot
            || exec.process.generation_domain
                != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            || exec.process.pid != pid
            || exec.process.start_time_monotonic_ns != Some(birth)
            || proof.task_start_monotonic_ns != birth
            || proof.self_exec_id != epoch
        {
            return Err("interpreter_canonical_identity_mismatch".into());
        }
        let (interpreter, end, evidence) = match self {
            Self::Kernel {
                launch,
                requested_path,
            } => {
                if launch.entry.pid != pid
                    || launch.entry.tid != pid
                    || launch.entry.task_start_ns != birth
                    || launch.entry.self_exec_id.checked_add(1) != Some(epoch)
                    || launch.entry.old_image.inode == 0
                    || launch.entry.timestamp_ns <= birth
                    || (
                        launch.success.new_image.device_major,
                        launch.success.new_image.device_minor,
                        launch.success.new_image.inode,
                    ) != (main.device_major, main.device_minor, main.inode)
                    || launch.handoffs.iter().any(|h| {
                        h.pid != pid
                            || h.tid != pid
                            || h.task_start_ns != birth
                            || h.self_exec_id != launch.entry.self_exec_id
                            || h.old_image != launch.entry.old_image
                    })
                {
                    return Err("interpreter_auxiliary_identity_mismatch".into());
                }
                let final_handoff = launch
                    .handoffs
                    .last()
                    .ok_or("interpreter_handoff_missing")?;
                let interpreter = object(final_handoff.interpreter, final_handoff.interpreter_mode);
                let canonical_time = exec
                    .timestamp
                    .source_monotonic_ns
                    .ok_or("interpreter_canonical_clock_missing")?;
                if canonical_time <= final_handoff.timestamp_ns {
                    return Err("interpreter_canonical_handoff_order".into());
                }
                let handoffs = launch
                    .handoffs
                    .iter()
                    .map(|h| InterpreterHandoff {
                        script: object(h.script, h.script_mode),
                        interpreter: object(h.interpreter, h.interpreter_mode),
                        source_monotonic_ns: h.timestamp_ns,
                    })
                    .collect();
                (
                    interpreter,
                    launch.success.timestamp_ns,
                    InterpreterEvidence::KernelScriptLaunch {
                        requested_path,
                        handoffs,
                        entry_monotonic_ns: launch.entry.timestamp_ns,
                    },
                )
            }
            Self::Input(p) => {
                if exec
                    .timestamp
                    .source_monotonic_ns
                    .is_none_or(|t| t >= p.source_times_ns[1])
                {
                    return Err("interpreter_canonical_read_order".into());
                }
                (
                    input_object(p.actor.image),
                    p.source_times_ns[2],
                    InterpreterEvidence::InputRead {
                        operand: FilePath::from_unix_bytes(p.operand).map_err(|e| e.to_string())?,
                        profile: match p.profile {
                            RuntimeProfile::ShellDirectFile => {
                                InterpreterRuntimeProfile::ShellDirectFile
                            }
                            RuntimeProfile::CPythonDirectFile => {
                                InterpreterRuntimeProfile::CpythonDirectFile
                            }
                        },
                        interpreter_sha256: p
                            .interpreter_sha256
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect(),
                        input_file: input_object(p.file),
                        open_handle: p.handle,
                        exec_monotonic_ns: p.source_times_ns[0],
                        opened_monotonic_ns: p.source_times_ns[1],
                    },
                )
            }
        };
        if (main.device_major, main.device_minor, main.inode)
            != (
                interpreter.device_major,
                interpreter.device_minor,
                interpreter.inode,
            )
        {
            return Err("interpreter_canonical_image_mismatch".into());
        }
        let event = Event::InterpreterActivity(InterpreterActivityEvent {
            schema_version: 5,
            event_id,
            timestamp: darkaegis_events::EventTimestamp {
                observed_unix_ns: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_nanos()
                    .try_into()
                    .map_err(|_| "wall clock overflow")?,
                source_monotonic_ns: Some(end),
            },
            host: exec.host.clone(),
            process: exec.process,
            exec_event_id: exec.event_id.clone(),
            execution_epoch: epoch,
            interpreter,
            evidence,
        });
        event.validate().map_err(|e| e.to_string())?;
        Ok(event)
    }
}
fn object(f: ExecFileIdentity, mode: u32) -> InterpreterFileIdentity {
    InterpreterFileIdentity {
        device_major: f.device_major,
        device_minor: f.device_minor,
        inode: f.inode,
        mode,
    }
}
fn input_object(f: InputFile) -> InterpreterFileIdentity {
    InterpreterFileIdentity {
        device_major: f.major,
        device_minor: f.minor,
        inode: f.inode,
        mode: f.mode,
    }
}
fn hash(text: &str) -> Result<[u8; 32], String> {
    let mut result = [0u8; 32];
    if text.len() != 64 {
        return Err("runtime SHA length".into());
    }
    for (dst, part) in result.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *dst = u8::from_str_radix(std::str::from_utf8(part).map_err(|e| e.to_string())?, 16)
            .map_err(|e| e.to_string())?;
    }
    Ok(result)
}

struct Source {
    services: Option<Arc<InterpreterServiceScopes>>,
    control: Array<MapData, u32>,
    ring: AsyncFd<RingBuf<MapData>>,
    input: Array<MapData, u64>,
    image: Array<MapData, u64>,
    target: Array<MapData, u64>,
    _object: Ebpf,
}
impl Source {
    fn attach(
        config: &InterpreterEvidenceConfig,
        scopes: &[Scope],
        service_paths: Vec<PathBuf>,
        pins: &[Arc<InterpreterPin>],
    ) -> Result<Self, String> {
        if std::env::consts::ARCH != "x86_64" || libc::SYS_execve != 59 || libc::SYS_execveat != 322
        {
            return Err("unqualified interpreter source ABI".into());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&config.object_path)
            .map_err(|e| e.to_string())?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 16 * 1024 * 1024 {
            return Err("unprotected interpreter source object".into());
        }
        let mut bytes = vec![];
        (&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 != m.len() {
            return Err("interpreter source object changed".into());
        }
        let mut object = Ebpf::load(&bytes).map_err(|e| e.to_string())?;
        let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
        {
            let mut map = aya::maps::HashMap::<_, u64, u32>::try_from(
                object
                    .map_mut("INTERPRETER_SCOPES")
                    .ok_or("missing scope map")?,
            )
            .map_err(|e| e.to_string())?;
            for scope in scopes {
                map.insert(scope.inode, 0, 0).map_err(|e| e.to_string())?;
            }
        }
        let services = if service_paths.is_empty() {
            None
        } else {
            Some(Arc::new(InterpreterServiceScopes::attach(
                &mut object,
                service_paths,
            )?))
        };
        {
            let mut map = aya::maps::HashMap::<_, [u8; 24], u32>::try_from(
                object
                    .map_mut("INTERPRETER_RUNTIMES")
                    .ok_or("missing runtime map")?,
            )
            .map_err(|e| e.to_string())?;
            for pin in pins {
                let f = pin.image_identity();
                let mut key = [0u8; 24];
                key[..8].copy_from_slice(&f.inode.to_ne_bytes());
                key[8..12].copy_from_slice(&f.major.to_ne_bytes());
                key[12..16].copy_from_slice(&f.minor.to_ne_bytes());
                key[16..20].copy_from_slice(&f.mode.to_ne_bytes());
                map.insert(key, 1, 0).map_err(|e| e.to_string())?;
            }
        }
        if config.kernel_script_launches {
            for (program, hook) in [
                ("da_pre_exec_old_image", "sys_enter"),
                ("da_pre_exec_failed_return", "sys_exit"),
                ("da_pre_exec_new_image", "sched_process_exec"),
            ] {
                super::attach_raw_tracepoint(&mut object, program, hook)?;
            }
            super::attach_fentry(
                &mut object,
                "da_pre_exec_resolved_target",
                "security_bprm_check",
                &btf,
            )?;
            let p: &mut FExit = object
                .program_mut("da_script_handoff")
                .ok_or("missing handoff")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            p.load("load_script", &btf)
                .map_err(|e| format!("load_script: {e:?}"))?;
            p.attach().map_err(|e| e.to_string())?;
        }
        if config.explicit_input_reads {
            let p: &mut FExit = object
                .program_mut("da_input_open")
                .ok_or("missing open")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            match p.load("do_file_open", &btf) {
                Ok(()) => {}
                Err(aya::programs::ProgramError::Btf(aya::BtfError::UnknownBtfTypeName {
                    ..
                })) => p
                    .load("do_filp_open", &btf)
                    .map_err(|e| format!("do_filp_open: {e:?}"))?,
                Err(e) => return Err(format!("do_file_open: {e:?}")),
            };
            p.attach().map_err(|e| e.to_string())?;
            let p: &mut FExit = object
                .program_mut("da_input_read")
                .ok_or("missing read")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            p.load("vfs_read", &btf)
                .map_err(|e| format!("vfs_read: {e:?}"))?;
            p.attach().map_err(|e| e.to_string())?;
            super::attach_fentry(&mut object, "da_input_release", "__fput", &btf)?;
            super::attach_raw_tracepoint(&mut object, "da_input_exec", "sched_process_exec")?;
        }
        super::attach_raw_tracepoint(&mut object, "da_interpreter_exit", "sched_process_exit")?;
        let mut opt: Array<_, u32> = Array::try_from(
            object
                .take_map("INPUT_ARGUMENT_OPT_IN")
                .ok_or("missing scoped consent")?,
        )
        .map_err(|e| e.to_string())?;
        opt.set(0, u32::from(config.explicit_input_reads), 0)
            .map_err(|e| e.to_string())?;
        let control = Array::try_from(
            object
                .take_map("INTERPRETER_CONTROL")
                .ok_or("missing control")?,
        )
        .map_err(|e| e.to_string())?;
        let ring = RingBuf::try_from(
            object
                .take_map("PRE_EXEC_IMAGE_EVENTS")
                .ok_or("missing ring")?,
        )
        .map_err(|e| e.to_string())?;
        let mut counters = |name| {
            Array::<_, u64>::try_from(object.take_map(name).ok_or("missing health")?)
                .map_err(|e| e.to_string())
        };
        let input = counters("INPUT_HEALTH")?;
        let image = counters("PRE_EXEC_IMAGE_LOSS")?;
        let target = counters("PRE_EXEC_TARGET_LOSS")?;
        let mut source = Self {
            services,
            control,
            ring: AsyncFd::new(ring).map_err(|e| e.to_string())?,
            input,
            image,
            target,
            _object: object,
        };
        source.health()?;
        source.control.set(0, 1, 0).map_err(|e| e.to_string())?;
        Ok(source)
    }
    fn health(&self) -> Result<(InputHealth, ResolvedExecHealth), String> {
        let get = |a: &Array<MapData, u64>, i| a.get(&i, 0).map_err(|e| e.to_string());
        let input = InputHealth {
            failures: get(&self.input, 0)?,
            ring_drops: get(&self.input, 1)?,
            unbound_reads: get(&self.input, 2)?,
            coalesced_reads: get(&self.input, 3)?,
            nonleader_gaps: get(&self.input, 4)?,
        };
        let resolved = ResolvedExecHealth {
            source_read_failures: get(&self.image, 0)?.saturating_add(get(&self.target, 0)?),
            ring_drops: get(&self.image, 1)?.saturating_add(get(&self.target, 1)?),
            merge_order_failures: 0,
        };
        if !input.is_clean() || resolved.source_read_failures != 0 || resolved.ring_drops != 0 {
            return Err(format!(
                "interpreter_source_gap: input_failures={} input_ring_drops={} unbound_reads={} nonleader_gaps={} image_read_failures={} image_ring_drops={}",
                input.failures,
                input.ring_drops,
                input.unbound_reads,
                input.nonleader_gaps,
                resolved.source_read_failures,
                resolved.ring_drops
            ));
        }
        Ok((input, resolved))
    }
    async fn next(&mut self) -> Result<Vec<u8>, String> {
        loop {
            let mut ready = self.ring.readable_mut().await.map_err(|e| e.to_string())?;
            if let Some(bytes) = ready.get_inner_mut().next() {
                return Ok(bytes.to_vec());
            }
            ready.clear_ready();
        }
    }
}
impl Drop for Source {
    fn drop(&mut self) {
        let _ = self.control.set(0, 0, 0);
    }
}
struct Actor {
    birth: u64,
    script: ScriptLaunchJoin,
    script_attempt: bool,
    input: InterpreterInputJoin,
    input_epoch: Option<u64>,
    path: Option<(InputActor, InputFile, FilePath)>,
}

/// Optional source owner; all working maps and actor state have fixed bounds.
pub struct InterpreterCollector {
    source: Source,
    scopes: Vec<Scope>,
    pins: Vec<Arc<InterpreterPin>>,
    actors: HashMap<u32, Actor>,
    config: InterpreterEvidenceConfig,
    health: InterpreterCollectorHealth,
    checked: Instant,
}
/// Startup identity check. An observed digest is not an approval.
pub struct RuntimePinCheck {
    /// Explicit configured profile, never inferred from a filename.
    pub kind: &'static str,
    /// Selected image; authorized native/configuration review only.
    pub path: PathBuf,
    /// Independently configured approval.
    pub expected_sha256: String,
    /// Bytes from the same held object; absent when inspection refused.
    pub observed_sha256: Option<String>,
    /// Stable refusal code; None means the pin verified at attachment.
    pub error: Option<String>,
}
/// Keep runtime diagnostics even when source attachment itself is unavailable.
pub struct InterpreterAttachment {
    /// Available source, which may have only a subset of its requested pins.
    pub collector: Result<InterpreterCollector, String>,
    /// Individual requested direct-input runtime checks.
    pub runtime_checks: Vec<RuntimePinCheck>,
}
impl InterpreterCollector {
    /// Validate protected scope/runtime descriptors before activating any hook.
    pub fn attach(config: &InterpreterEvidenceConfig) -> Result<Self, String> {
        Self::attach_report(config).collector
    }
    /// Each trusted pin is independent. Missing approval does not authorize its
    /// image and does not discard another pin or kernel-handoff observation.
    pub fn attach_report(config: &InterpreterEvidenceConfig) -> InterpreterAttachment {
        let mut pins = vec![];
        let mut runtime_checks = vec![];
        if config.enabled && config.explicit_input_reads {
            for (kind, path, digest, profile) in [
                (
                    "shell",
                    &config.shell_executable,
                    &config.shell_sha256,
                    RuntimeProfile::ShellDirectFile,
                ),
                (
                    "python",
                    &config.python_executable,
                    &config.python_sha256,
                    RuntimeProfile::CPythonDirectFile,
                ),
            ] {
                if let (Some(path), Some(expected)) = (path, digest) {
                    let (pin, observed) = match hash(expected) {
                        Ok(digest) => InterpreterPin::open_report(path, digest, profile),
                        Err(_) => (Err("runtime_digest_invalid".into()), None),
                    };
                    let error = match pin {
                        Ok(pin) => {
                            pins.push(Arc::new(pin));
                            None
                        }
                        Err(error) => Some(error),
                    };
                    runtime_checks.push(RuntimePinCheck {
                        kind,
                        path: path.clone(),
                        expected_sha256: expected.clone(),
                        observed_sha256: observed,
                        error,
                    });
                }
            }
        }
        InterpreterAttachment {
            collector: Self::attach_with_pins(config, pins),
            runtime_checks,
        }
    }
    fn attach_with_pins(
        config: &InterpreterEvidenceConfig,
        pins: Vec<Arc<InterpreterPin>>,
    ) -> Result<Self, String> {
        if !config.enabled || config.cgroup_paths.is_empty() || config.cgroup_paths.len() > 8 {
            return Err("interpreter scopes are not enabled".into());
        }
        let (service_paths, fixed_paths): (Vec<_>, Vec<_>) =
            config.cgroup_paths.iter().cloned().partition(|p| {
                config.kernel_script_launches
                    && !config.explicit_input_reads
                    && service_key(p, 0).is_some()
            });
        let scopes = fixed_paths
            .iter()
            .map(|p| Scope::open(p))
            .collect::<Result<Vec<_>, _>>()?;
        if scopes.iter().enumerate().any(|(i, s)| {
            scopes[..i]
                .iter()
                .any(|old| old.device == s.device && old.inode == s.inode)
        }) {
            return Err("duplicate scope identities".into());
        }
        if !config.kernel_script_launches && pins.is_empty() {
            return Err("interpreter_no_verified_runtime".into());
        }
        let source = Source::attach(config, &scopes, service_paths, &pins)?;
        Ok(Self {
            source,
            scopes,
            pins,
            actors: HashMap::new(),
            config: config.clone(),
            health: InterpreterCollectorHealth::default(),
            checked: Instant::now(),
        })
    }
    /// Fixed scope IDs, for independent canonical cgroup filtering.
    pub fn scope_ids(&self) -> Vec<u64> {
        self.scopes.iter().map(|s| s.inode).collect()
    }
    /// Service scope identities updated synchronously by the kernel lifecycle hooks.
    pub fn service_scopes(&self) -> Option<Arc<InterpreterServiceScopes>> {
        self.source.services.clone()
    }
    /// Refresh source/scope health without disk writes or new attachments.
    pub fn refresh_health(&mut self) -> Result<InterpreterCollectorHealth, String> {
        if !self.scopes.iter().all(Scope::current)
            || self.source.services.as_ref().is_some_and(|s| !s.current())
        {
            return Err("interpreter_scope_changed".into());
        }
        if let Some(pin) = self.pins.iter().find(|pin| !pin.selection_current()) {
            return Err(match pin.profile() {
                RuntimeProfile::ShellDirectFile => "interpreter_runtime_changed:shell",
                RuntimeProfile::CPythonDirectFile => "interpreter_runtime_changed:python",
            }
            .into());
        }
        let (input, resolved) = self.source.health()?;
        self.health.active_processes = self.actors.len();
        self.health.coalesced_reads = input.coalesced_reads;
        self.health.source_failures = input
            .failures
            .saturating_add(input.unbound_reads)
            .saturating_add(input.nonleader_gaps)
            .saturating_add(resolved.source_read_failures);
        self.health.ring_drops = input.ring_drops.saturating_add(resolved.ring_drops);
        self.checked = Instant::now();
        Ok(self.health)
    }
    fn actor(&mut self, pid: u32, birth: u64) -> Result<&mut Actor, String> {
        if !self.actors.contains_key(&pid) {
            if self.actors.len() >= self.config.process_capacity {
                return Err("interpreter_capacity_exceeded".into());
            }
            self.actors.insert(
                pid,
                Actor {
                    birth,
                    script: ScriptLaunchJoin::new(1).map_err(str::to_owned)?,
                    script_attempt: false,
                    input: InterpreterInputJoin::new_shared(
                        self.pins.clone(),
                        self.config.explicit_input_reads,
                        64,
                    )
                    .map_err(str::to_owned)?,
                    input_epoch: None,
                    path: None,
                },
            );
        }
        let actor = self.actors.get_mut(&pid).ok_or("actor unavailable")?;
        if actor.birth != birth {
            return Err("interpreter_generation_discontinuity".into());
        }
        Ok(actor)
    }
    /// Return only complete qualified candidates. The caller independently binds
    /// canonical execs and treats any error as loss of this optional source.
    pub async fn next_candidate(&mut self) -> Result<InterpreterCandidate, String> {
        loop {
            if self.checked.elapsed() >= Duration::from_secs(1) {
                self.refresh_health()?;
            }
            let bytes = self.source.next().await?;
            let (input_health, resolved_health) = self.source.health()?;
            let mut candidate = None;
            if bytes.len() == 32 {
                let birth = u64_at(&bytes, 8)?;
                let pid = u32_at(&bytes, 24)?;
                if self.actors.get(&pid).is_some_and(|a| a.birth == birth) {
                    self.actors.remove(&pid);
                }
                continue;
            } else if bytes.len() == 608 {
                if u32_at(&bytes, 52)? == 4 {
                    let (actor, file, path) = script_path(&bytes)?;
                    let state = self.actor(actor.pid, actor.birth_ns)?;
                    if state.script_attempt && state.path.is_none() {
                        if let Some(path) = path {
                            state.path = Some((actor, file, path));
                        }
                    }
                } else {
                    let record = decode_input_record(&bytes).map_err(str::to_owned)?;
                    let actor = self.actor(record.actor.pid, record.actor.birth_ns)?;
                    let is_exec = matches!(&record.operation, InputOperation::Exec { .. });
                    if is_exec {
                        actor.input_epoch = Some(record.actor.epoch);
                    }
                    if let Some(proof) = actor.input.observe(record, input_health)? {
                        candidate = Some(InterpreterCandidate::Input(proof));
                    }
                    if is_exec
                        && matches!(actor.input.selection(),Some(selection) if !matches!(selection,InputSelection::File(_)))
                    {
                        self.health.unqualified_inputs =
                            self.health.unqualified_inputs.saturating_add(1);
                    }
                }
            } else {
                let event = decode_script_exec_record(&bytes).map_err(str::to_owned)?;
                let (pid, birth) = match event {
                    ScriptExecRecord::Handoff(h) => (h.pid, h.task_start_ns),
                    ScriptExecRecord::Lifecycle(e) => match e {
                        ResolvedExecEvent::Entry(e) => (e.pid, e.task_start_ns),
                        ResolvedExecEvent::Target(e) => (e.pid, e.task_start_ns),
                        ResolvedExecEvent::Success(e) => (e.pid, e.task_start_ns),
                        ResolvedExecEvent::Failure(e) => (e.pid, e.task_start_ns),
                        ResolvedExecEvent::Exit(e) => (e.pid, e.task_start_ns),
                    },
                };
                let pins = self.pins.clone();
                let consent = self.config.explicit_input_reads;
                let actor = self.actor(pid, birth)?;
                if matches!(
                    event,
                    ScriptExecRecord::Lifecycle(ResolvedExecEvent::Entry(_))
                ) {
                    actor.path = None;
                    actor.script_attempt = true;
                }
                if let ScriptExecRecord::Lifecycle(ResolvedExecEvent::Success(success)) = event {
                    if actor.input_epoch != Some(success.self_exec_id) {
                        actor.input = InterpreterInputJoin::new_shared(pins, consent, 64)
                            .map_err(str::to_owned)?;
                        actor.input_epoch = None;
                    }
                }
                // An attachment may begin midway through an existing exec. Without
                // its entry, retain no launch claim; the next complete attempt is fresh.
                if !actor.script_attempt {
                    continue;
                }
                if let Some(launch) = actor
                    .script
                    .observe(event, resolved_health)
                    .map_err(str::to_owned)?
                {
                    let requested_path = actor.path.take().and_then(|(path_actor, file, path)| {
                        (path_actor.pid == launch.entry.pid
                            && path_actor.birth_ns == launch.entry.task_start_ns
                            && path_actor.epoch == launch.entry.self_exec_id
                            && launch.handoffs.first().is_some_and(|h| {
                                input_object(file) == object(h.script, h.script_mode)
                            }))
                        .then_some(path)
                    });
                    candidate = Some(InterpreterCandidate::Kernel {
                        launch,
                        requested_path,
                    });
                }
                if matches!(
                    event,
                    ScriptExecRecord::Lifecycle(
                        ResolvedExecEvent::Success(_) | ResolvedExecEvent::Failure(_)
                    )
                ) {
                    actor.script_attempt = false;
                }
            }
            if let Some(candidate) = candidate {
                self.health.candidates = self.health.candidates.saturating_add(1);
                if matches!(
                    &candidate,
                    InterpreterCandidate::Kernel {
                        requested_path: None,
                        ..
                    }
                ) {
                    self.health.unavailable_paths = self.health.unavailable_paths.saturating_add(1);
                }
                return Ok(candidate);
            }
        }
    }
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, String> {
    Ok(u64::from_ne_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or("wire bounds")?
            .try_into()
            .map_err(|_| "wire u64")?,
    ))
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    Ok(u32::from_ne_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or("wire bounds")?
            .try_into()
            .map_err(|_| "wire u32")?,
    ))
}
fn script_path(bytes: &[u8]) -> Result<(InputActor, InputFile, Option<FilePath>), String> {
    if bytes.len() != 608
        || u32_at(bytes, 52)? != 4
        || u64_at(bytes, 56)? != 0
        || u32_at(bytes, 92)? != 0
    {
        return Err("interpreter_path_wire".into());
    }
    let length = u32_at(bytes, 84)? as usize;
    let flags = u32_at(bytes, 88)?;
    if !(2..=512).contains(&length)
        || flags > 1
        || bytes[96 + length..].iter().any(|b| *b != 0)
        || bytes[96 + length - 1] != 0
        || bytes[96..96 + length - 1].contains(&0)
    {
        return Err("interpreter_path_bounds".into());
    }
    let actor = InputActor {
        pid: u32_at(bytes, 32)?,
        birth_ns: u64_at(bytes, 8)?,
        epoch: u64_at(bytes, 16)?,
        image: InputFile {
            inode: u64_at(bytes, 24)?,
            major: u32_at(bytes, 40)?,
            minor: u32_at(bytes, 44)?,
            mode: u32_at(bytes, 48)?,
        },
    };
    let file = InputFile {
        inode: u64_at(bytes, 64)?,
        major: u32_at(bytes, 72)?,
        minor: u32_at(bytes, 76)?,
        mode: u32_at(bytes, 80)?,
    };
    if actor.pid == 0
        || u32_at(bytes, 36)? != actor.pid
        || actor.birth_ns == 0
        || actor.epoch == 0
        || u64_at(bytes, 0)? <= actor.birth_ns
        || file.inode == 0
        || file.mode & 0o170000 != 0o100000
    {
        return Err("interpreter_path_identity".into());
    }
    Ok((
        actor,
        file,
        if flags == 0 {
            Some(
                FilePath::from_unix_bytes(bytes[96..96 + length - 1].to_vec())
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        },
    ))
}

#[cfg(test)]
mod service_scope_tests {
    use super::{SYSTEM_SLICE, service_key};
    use std::path::Path;

    #[test]
    fn lifecycle_key_requires_the_exact_parent_and_complete_unit_name() {
        let parent = Path::new(SYSTEM_SLICE);
        let a = parent.join("apt-daily-upgrade.service");
        let key = service_key(&a, 17).unwrap();
        assert_ne!(Some(key), service_key(&a, 18));
        assert_ne!(
            Some(key),
            service_key(&parent.join("apt-daily-upgrade-extra.service"), 17)
        );
        assert!(service_key(&parent.join("sub.slice/apt-daily-upgrade.service"), 17).is_none());
        assert!(service_key(&parent.join("apt-daily-upgrade.scope"), 17).is_none());
        for (length, accepted) in [(126, true), (127, false)] {
            let name = format!("{}.service", "x".repeat(length - ".service".len()));
            assert_eq!(service_key(&parent.join(name), 17).is_some(), accepted);
        }
    }
}
