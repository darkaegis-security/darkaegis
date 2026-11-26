//! Optional metadata-only witness for one owned fanotify read. No authority.
use super::task_birth_source::LinuxTaskBirthSource;
use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{Array, HashMap, Map, MapData},
    programs::{FEntry, FExit, RawTracePoint},
};
use darkaegis_linux_fanotify::notification_identity::{
    NotificationBatch, NotificationIdentitySource, NotificationWitness,
};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

type Requests = HashMap<MapData, u64, [u64; 2]>;
type Statuses = HashMap<MapData, u64, [u64; 4]>;
type Proofs = HashMap<MapData, [u64; 2], [u64; 6]>;
type Active = HashMap<MapData, u64, [u64; 5]>;
struct Maps {
    requests: Requests,
    statuses: Statuses,
    proofs: Proofs,
    active: Active,
}
struct Pin {
    directory: PathBuf,
}
impl Drop for Pin {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.directory.join("BIRTH_PIDFDS"));
        let _ = fs::remove_dir(&self.directory);
    }
}

/// Attached source, bounded maps and process-lifetime kernel counters.
pub struct LinuxNotificationIdentitySource {
    _object: Mutex<Ebpf>,
    maps: Mutex<Maps>,
    counts: Array<MapData, u64>,
    nonce: AtomicU64,
}
impl LinuxNotificationIdentitySource {
    /// Load only in the selected exact source domain, sharing its actual birth
    /// map ID. Caller owns all programs; no installed/native service is changed.
    pub fn load(
        path: &Path,
        birth: &LinuxTaskBirthSource,
        bpffs: &Path,
    ) -> Result<Arc<Self>, String> {
        if !cfg!(target_arch = "x86_64") || !darkaegis_linux_fanotify::exact_process_birth_enabled()
        {
            return Err("notification actor source requires native x86-64 exact birth".into());
        }
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| e.to_string())?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_file()
            || ![0, rustix::process::geteuid().as_raw()].contains(&m.uid())
            || m.mode() & 0o022 != 0
            || m.len() > 16 * 1024 * 1024
        {
            return Err("notification actor object must be bounded and owner controlled".into());
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 != m.len() {
            return Err("notification actor object changed during load".into());
        }
        let directory = bpffs.join(format!(
            "darkaegis_file_actor_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_nanos()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|e| e.to_string())?;
        let pin = Pin { directory };
        let cache = MapData::from_fd(
            birth
                .pidfd_map_fd()?
                .try_clone_to_owned()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        cache
            .pin(pin.directory.join("BIRTH_PIDFDS"))
            .map_err(|e| e.to_string())?;
        let cache_id = cache.info().map_err(|e| e.to_string())?.id();
        let owner = std::process::id();
        let mut loader = EbpfLoader::new();
        loader.map_pin_path("BIRTH_PIDFDS", pin.directory.join("BIRTH_PIDFDS"));
        loader.override_global("OWNER_TGID", &owner, true);
        let mut object = loader
            .load(&bytes)
            .map_err(|e| format!("notification actor object: {e}"))?;
        drop(loader);
        let Map::LruHashMap(shared) = object.map("BIRTH_PIDFDS").ok_or("missing birth cache")?
        else {
            return Err("invalid birth cache type".into());
        };
        if shared.info().map_err(|e| e.to_string())?.id() != cache_id {
            return Err("notification actor cache was not shared".into());
        }
        drop(pin);
        for (name, key, value, count) in [
            ("ACTOR_REQUESTS", 8, 16, 32),
            ("ACTOR_STATUS", 8, 32, 32),
            ("ACTOR_ACTIVE", 8, 40, 32),
            ("ACTOR_PROOFS", 16, 48, 4096),
        ] {
            let Map::HashMap(map) = object.map(name).ok_or("missing actor map")? else {
                return Err("invalid actor map type".into());
            };
            let info = map.info().map_err(|e| e.to_string())?;
            if info.key_size() != key || info.value_size() != value || info.max_entries() != count {
                return Err("invalid actor map ABI".into());
            }
        }
        let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
        // Validate original kernel bytes. Re-serializing Aya's parsed BTF can
        // change offsets on a valid distribution BTF and is not this contract.
        let raw_btf = fs::read("/sys/kernel/btf/vmlinux").map_err(|e| e.to_string())?;
        super::notification_identity_contract::validate(&raw_btf)?;
        drop(raw_btf);
        for (name, target) in [
            ("da_actor_fanotify_enter", "fanotify_read"),
            ("da_actor_notification", "fsnotify_destroy_event"),
        ] {
            let p: &mut FEntry = object
                .program_mut(name)
                .ok_or("missing actor entry")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            p.load(target, &btf)
                .map_err(|e| format!("{name} load: {e}"))?;
            p.attach().map_err(|e| e.to_string())?;
        }
        let p: &mut FExit = object
            .program_mut("da_actor_fanotify_exit")
            .ok_or("missing actor exit")?
            .try_into()
            .map_err(|e: aya::programs::ProgramError| e.to_string())?;
        p.load("fanotify_read", &btf)
            .map_err(|e| format!("actor read exit: {e}"))?;
        p.attach().map_err(|e| e.to_string())?;
        let p: &mut RawTracePoint = object
            .program_mut("da_actor_read_enter")
            .ok_or("missing actor syscall")?
            .try_into()
            .map_err(|e: aya::programs::ProgramError| e.to_string())?;
        p.load().map_err(|e| e.to_string())?;
        p.attach("sys_enter").map_err(|e| e.to_string())?;
        let requests = Requests::try_from(object.take_map("ACTOR_REQUESTS").ok_or("request map")?)
            .map_err(|e| e.to_string())?;
        let statuses = Statuses::try_from(object.take_map("ACTOR_STATUS").ok_or("status map")?)
            .map_err(|e| e.to_string())?;
        let proofs = Proofs::try_from(object.take_map("ACTOR_PROOFS").ok_or("proof map")?)
            .map_err(|e| e.to_string())?;
        let active = Active::try_from(object.take_map("ACTOR_ACTIVE").ok_or("active map")?)
            .map_err(|e| e.to_string())?;
        let counts = Array::try_from(object.take_map("ACTOR_COUNTS").ok_or("counter map")?)
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            _object: Mutex::new(object),
            maps: Mutex::new(Maps {
                requests,
                statuses,
                proofs,
                active,
            }),
            counts,
            nonce: AtomicU64::new(1),
        }))
    }
    /// Kernel read/identity/capacity outcomes, with no paths or native handles.
    pub fn counters(&self) -> Result<[u64; 8], String> {
        let mut result = [0; 8];
        for (i, v) in result.iter_mut().enumerate() {
            *v = self.counts.get(&(i as u32), 0).map_err(|e| e.to_string())?;
        }
        Ok(result)
    }
}
impl NotificationIdentitySource for LinuxNotificationIdentitySource {
    fn begin(&self, fd: i32, reader: u64) -> Result<u64, String> {
        if fd < 0 || reader >> 32 != u64::from(std::process::id()) || reader as u32 == 0 {
            return Err("invalid owned read identity".into());
        }
        let nonce = self
            .nonce
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .map_err(|_| "notification nonce exhausted")?;
        let mut maps = self
            .maps
            .lock()
            .map_err(|_| "notification map lock unavailable")?;
        maps.requests
            .insert(reader, [nonce, fd as u64], 1)
            .map_err(|e| format!("notification request unavailable: {e}"))?;
        Ok(nonce)
    }
    fn finish(
        &self,
        reader: u64,
        nonce: u64,
        returned: Option<usize>,
    ) -> Result<NotificationBatch, String> {
        let mut maps = self
            .maps
            .lock()
            .map_err(|_| "notification map lock unavailable")?;
        if maps
            .requests
            .get(&reader, 0)
            .ok()
            .is_none_or(|r| r[0] != nonce)
        {
            return Err("notification request no longer matches this read".into());
        }
        let status = maps.statuses.get(&reader, 0).ok();
        let cleanup = status
            .filter(|s| s[0] == nonce)
            .map_or(128, |s| s[2].min(128));
        let result = (|| {
            let state = status.ok_or("notification completion unavailable")?;
            let n = returned.unwrap_or(0);
            if state[0] != nonce
                || state[2] > 128
                || state[3] != 0
                || n > 4096
                || (returned.is_some() && state[1] != n as u64)
                || (returned.is_none() && state[1] as i64 >= 0)
            {
                return Err("notification completion mismatch".into());
            }
            let mut witnesses = Vec::new();
            for index in 0..state[2] {
                let v = maps
                    .proofs
                    .get(&[nonce, index], 0)
                    .map_err(|_| "notification witness unavailable")?;
                witnesses.push(NotificationWitness {
                    observed_ns: v[0],
                    birth_ns: v[1],
                    pidfs_ino: v[2],
                    reader: v[3],
                    mask: v[4],
                    pid: v[5],
                });
            }
            Ok(NotificationBatch {
                nonce,
                returned: n,
                witnesses,
            })
        })();
        for index in 0..cleanup {
            let _ = maps.proofs.remove(&[nonce, index]);
        }
        let _ = maps.requests.remove(&reader);
        let _ = maps.statuses.remove(&reader);
        let _ = maps.active.remove(&reader);
        result
    }
}
