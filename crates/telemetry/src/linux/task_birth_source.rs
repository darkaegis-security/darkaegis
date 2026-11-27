//! Explicit GPL metadata-source ownership and checked shared-map handoff.
use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{Array, Map, MapData, ProgramArray},
    programs::{Iter, RawTracePoint},
};
use darkaegis_linux_fanotify::task_identity::{pin_task, read_kernel_task_identity};
use std::{
    fs,
    io::Read,
    os::{
        fd::AsFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

fn data(map: &Map) -> Result<&MapData, String> {
    match map {
        Map::LruHashMap(data) | Map::PerCpuArray(data) | Map::ProgramArray(data) => Ok(data),
        _ => Err("unexpected task-birth map type".to_owned()),
    }
}

/// Source object and its independently visible kernel failure counters.
pub struct LinuxTaskBirthSource {
    object: Ebpf,
    losses: TaskBirthHealthReader,
    attached: bool,
}
/// Independently readable kernel source counters; cloning retains only the
/// counter map, never another program attachment or event publisher.
#[derive(Clone)]
pub struct TaskBirthHealthReader {
    losses: Arc<Array<MapData, u64>>,
}
impl TaskBirthHealthReader {
    /// Read/map failures, tail-call misses, unavailable pidfs bindings, hooks,
    /// and unsupported compatibility-ABI memfd candidate observations.
    pub fn counters(&self) -> Result<[u64; 5], String> {
        let mut result = [0; 5];
        for (i, v) in result.iter_mut().enumerate() {
            *v = self.losses.get(&(i as u32), 0).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
}
/// Lifecycle records fail closed on kernel reads/maps or missing emitter hooks.
/// Historical pidfs binding gaps are reported separately: the source still
/// publishes exact birth/exec identity, and missing individual bindings remain
/// unavailable rather than granting a PID-only fallback.
pub fn lifecycle_source_clean(counters: [u64; 5]) -> bool {
    counters[0] == 0 && counters[1] == 0
}

/// Temporary private pins used only while loading the Rust event emitter.
pub struct TaskBirthMapPins {
    directory: PathBuf,
    maps: Vec<(String, u32)>,
}
impl TaskBirthMapPins {
    /// Require the loader to reuse the source's maps; no by-name guessing.
    pub fn configure<'a>(&'a self, loader: &mut EbpfLoader<'a>) {
        for (name, _) in &self.maps {
            loader.map_pin_path(name, self.directory.join(name));
        }
        loader.override_global("BIRTH_MODE_ENABLED", &1u8, true);
    }
    /// Check kernel map IDs after loading, before either source can publish.
    pub fn validate(&self, object: &Ebpf) -> Result<(), String> {
        for (name, id) in &self.maps {
            let map = object
                .map(name)
                .ok_or_else(|| format!("missing exact-source map {name}"))?;
            let info = data(map)?.info().map_err(|e| e.to_string())?;
            if info.id() != *id {
                return Err(format!("exact-source map {name} was not reused"));
            }
        }
        Ok(())
    }
    /// Explicitly release pins, reporting failures before startup succeeds.
    pub fn cleanup(&mut self) -> Result<(), String> {
        for (name, _) in &self.maps {
            match fs::remove_file(self.directory.join(name)) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
        match fs::remove_dir(&self.directory) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        };
        self.maps.clear();
        Ok(())
    }
}
impl Drop for TaskBirthMapPins {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}
// The legacy raw hook has only a task pointer. Only select it for the
// known legacy layout. A malformed advertised group_dead is a startup error.
fn needs_exit_witness(format: &str) -> Result<bool, String> {
    if format.lines().any(|line| {
        line.trim_start().starts_with("field:") && line.contains("group_dead")
    }) {
        super::parse_pre_exec_final_exit_tracepoint_layout(format)?;
        return Ok(false);
    }
    super::validate_tracepoint_fields(
        "sched_process_exit",
        format,
        &[("pid", 24, 4), ("prio", 28, 4)],
    )?;
    Ok(true)
}

impl LinuxTaskBirthSource {
    /// Normalize a source-bound lifecycle record using the selected immutable
    /// domain. Used by isolated integration qualification before rollout.
    pub fn normalize_wire(
        &self,
        wire: darkaegis_ebpf_types::ProcessEventWire,
    ) -> Result<darkaegis_events::Event, String> {
        if !darkaegis_linux_fanotify::exact_process_birth_enabled() {
            return Err("exact task source is not selected".to_owned());
        }
        super::LinuxEventNormalizer::for_current_host()?.normalize_process_event(wire.into())
    }
    /// Load and verify the exact live reader without attaching lifecycle hooks.
    pub fn load(path: &Path, capture_memfd: bool) -> Result<Self, String> {
        if !cfg!(target_arch = "x86_64") {
            return Err(
                "the exact task-birth syscall front end is qualified for native x86-64 only"
                    .to_owned(),
            );
        }
        #[cfg(target_arch = "x86_64")]
        if darkaegis_ebpf_types::BIRTH_X86_64_NR_MEMFD_CREATE != libc::SYS_memfd_create as u32 {
            return Err("memfd syscall ABI differs from the qualified source".to_owned());
        }
        let mut loader = EbpfLoader::new();
        let capture_memfd = u8::from(capture_memfd);
        loader.override_global("BIRTH_MEMFD_ENABLED", &capture_memfd, true);
        // Validate the pinned descriptor rather than checking a pathname and
        // reopening it. The host configuration may select an installed
        // object, but must not turn an unprivileged writable file into BPF.
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("cannot open task-birth object: {e}"))?;
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        let owner = rustix::process::geteuid().as_raw();
        if !metadata.is_file()
            || ![0, owner].contains(&metadata.uid())
            || metadata.mode() & 0o022 != 0
            || metadata.len() > 16 * 1024 * 1024
        {
            return Err("task-birth object must be a bounded regular file controlled by root or the agent owner".to_owned());
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 != metadata.len() {
            return Err("task-birth object changed during load".to_owned());
        }
        let mut object = loader
            .load(&bytes)
            .map_err(|e| format!("cannot load task-birth object: {e}"))?;
        for (name, key, value, count) in [
            ("PROCESS_STATES", 4, 24, 65536),
            ("BIRTH_CTX", 4, 80, 1),
            ("BIRTH_SYS_CTX", 4, 40, 1),
            ("BIRTH_PIDFDS", 8, 32, 65536),
            ("BIRTH_CALLS", 4, 4, 5),
        ] {
            let info = data(object.map(name).ok_or_else(|| format!("missing {name}"))?)?
                .info()
                .map_err(|e| e.to_string())?;
            if info.key_size() != key || info.value_size() != value || info.max_entries() != count {
                return Err(format!("invalid task-birth map ABI: {name}"));
            }
        }
        let iter: &mut Iter = object
            .program_mut("da_task_birth_read")
            .ok_or("missing exact reader")?
            .try_into()
            .map_err(|e: aya::programs::ProgramError| e.to_string())?;
        iter.load("task", &Btf::from_sys_fs().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let pid = std::process::id();
        let pin = pin_task(pid).map_err(|e| e.to_string())?;
        read_kernel_task_identity(
            iter.fd().map_err(|e| e.to_string())?.as_fd(),
            pin.as_fd(),
            pid,
        )
        .map_err(|e| format!("exact task source unavailable in this namespace: {e}"))?;
        let losses = Array::try_from(
            object
                .take_map("BIRTH_LOSS")
                .ok_or("missing birth counters")?,
        )
        .map_err(|e| e.to_string())?;
        if losses.len() != 5 {
            return Err("task-birth object predates the required syscall ABI guard".to_owned());
        }
        Ok(Self {
            object,
            losses: TaskBirthHealthReader {
                losses: Arc::new(losses),
            },
            attached: false,
        })
    }
    /// Loaded iterator FD for a lifetime-guarded query. No procfs fallback.
    pub fn reader_fd(&self) -> Result<std::os::fd::BorrowedFd<'_>, String> {
        Ok(self
            .object
            .program("da_task_birth_read")
            .ok_or("missing birth reader")?
            .fd()
            .map_err(|e| e.to_string())?
            .as_fd())
    }
    /// Loaded historical pidfd-binding map, retained with this source object.
    pub fn pidfd_map_fd(&self) -> Result<std::os::fd::BorrowedFd<'_>, String> {
        Ok(data(
            self.object
                .map("BIRTH_PIDFDS")
                .ok_or("missing pidfd birth map")?,
        )?
        .fd()
        .as_fd())
    }
    /// Select this source's exact live and historical readers before any
    /// normalizer or response target is initialized. Selection is immutable.
    pub fn select_live_reader(&self) -> Result<(), String> {
        darkaegis_linux_fanotify::install_exact_process_birth(
            self.reader_fd()?
                .try_clone_to_owned()
                .map_err(|e| e.to_string())?,
            self.pidfd_map_fd()?
                .try_clone_to_owned()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("cannot select exact process generation: {e}"))
    }
    /// Privately pin source-owned maps for the Rust emitter's loader.
    pub fn pin_maps(&self, root: &Path) -> Result<TaskBirthMapPins, String> {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let directory = root.join(format!("darkaegis_birth_{}_{unique}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|e| e.to_string())?;
        let mut pins = TaskBirthMapPins {
            directory,
            maps: Vec::new(),
        };
        for name in ["PROCESS_STATES", "BIRTH_CTX", "BIRTH_SYS_CTX"] {
            let map = self
                .object
                .map(name)
                .ok_or_else(|| format!("missing {name}"))?;
            let id = data(map)?.info().map_err(|e| e.to_string())?.id();
            map.pin(pins.directory.join(name))
                .map_err(|e| e.to_string())?;
            pins.maps.push((name.to_owned(), id));
        }
        Ok(pins)
    }
    /// Load three Rust tail targets, populate their program array, then attach
    /// the sole lifecycle publisher. Tail-call failure is counted, not retried
    /// through the legacy publisher. The caller keeps both objects alive.
    pub fn attach(&mut self, emitter: &mut Ebpf) -> Result<(), String> {
        if self.attached {
            return Err("task-birth source already attached".to_owned());
        }
        for name in ["PROCESS_STATES", "BIRTH_CTX", "BIRTH_SYS_CTX"] {
            let source = data(
                self.object
                    .map(name)
                    .ok_or_else(|| format!("missing source map {name}"))?,
            )?
            .info()
            .map_err(|e| e.to_string())?;
            let reused = data(
                emitter
                    .map(name)
                    .ok_or_else(|| format!("missing emitter map {name}"))?,
            )?
            .info()
            .map_err(|e| e.to_string())?;
            if source.id() != reused.id() {
                return Err(format!("unshared exact process map: {name}"));
            }
        }
        let format = super::read_tracepoint_format("sched", "sched_process_exit")?;
        let exit_program = if needs_exit_witness(&format)? {
            let bytes = fs::read("/sys/kernel/btf/vmlinux").map_err(|e| e.to_string())?;
            super::kernel_prototype::check(&bytes, "taskstats_exit", 2, "task_struct", 0)
                .map_err(|reason| format!("legacy sched_process_exit requires taskstats_exit: {reason}"))?;
            let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
            super::attach_fentry(&mut self.object, "da_exit_witness", "taskstats_exit", &btf)?;
            "da_task_exit_legacy"
        } else {
            "da_task_birth_exit"
        };
        let mut calls = ProgramArray::try_from(
            self.object
                .map_mut("BIRTH_CALLS")
                .ok_or("missing birth tail calls")?,
        )
        .map_err(|e| e.to_string())?;
        for (slot, name) in [
            "darkaegis_birth_fork",
            "darkaegis_birth_exec",
            "darkaegis_birth_exit",
            "darkaegis_birth_sys_enter",
            "darkaegis_birth_sys_exit",
        ]
        .into_iter()
        .enumerate()
        {
            let target: &mut RawTracePoint = emitter
                .program_mut(name)
                .ok_or_else(|| format!("missing tail target {name}"))?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            target
                .load()
                .map_err(|e| format!("cannot load {name}: {e}"))?;
            calls
                .set(slot as u32, target.fd().map_err(|e| e.to_string())?, 0)
                .map_err(|e| format!("cannot bind {name}: {e}"))?;
        }
        // All consumers and slots exist before any lifecycle publication.
        for (name, hook) in [
            ("da_task_birth_fork", "sched_process_fork"),
            ("da_task_birth_exec", "sched_process_exec"),
            (exit_program, "sched_process_exit"),
            ("da_task_birth_seed", "sys_enter"),
            ("da_task_birth_sys_exit", "sys_exit"),
        ] {
            let program: &mut RawTracePoint = self
                .object
                .program_mut(name)
                .ok_or_else(|| format!("missing {name}"))?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            program
                .load()
                .map_err(|e| format!("cannot load {name}: {e}"))?;
            program
                .attach(hook)
                .map_err(|e| format!("cannot attach {name}: {e}"))?;
        }
        self.attached = true;
        Ok(())
    }
    /// Read failures, tail-call misses, unavailable pidfs bindings, hook count.
    pub fn counters(&self) -> Result<[u64; 5], String> {
        self.losses.counters()
    }
    /// Retain a read-only counter handle for local agent health reporting.
    pub fn health_reader(&self) -> TaskBirthHealthReader {
        self.losses.clone()
    }
}
