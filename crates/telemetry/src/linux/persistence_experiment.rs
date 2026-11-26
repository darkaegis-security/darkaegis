//! Feature-gated successful-mutation source qualification. No policy authority.
use aya::maps::{Array, MapData, RingBuf};
use aya::programs::{FEntry, FExit};
use aya::{Btf, Ebpf};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::unix::AsyncFd;

const LEGACY_RECORD_BYTES: usize = 728;
const RECORD_BYTES: usize = 760;
/// Kernel-observed filesystem object, without a pathname or content claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectId {
    /// Filesystem inode number.
    pub inode: u64,
    /// Filesystem device major.
    pub major: u32,
    /// Filesystem device minor.
    pub minor: u32,
}
/// Credentials of the current thread at one separately timed hook observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    /// Kernel real user ID in the selected initial user namespace.
    pub uid: u32,
    /// Kernel real group ID in the selected initial user namespace.
    pub gid: u32,
    /// Kernel effective user ID.
    pub effective_uid: u32,
    /// Kernel effective group ID.
    pub effective_gid: u32,
}
/// Completed supported mutation. A record alone confers no response authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationRecord {
    /// Monotonic nanoseconds at the entry observation.
    pub entry_ns: u64,
    /// Monotonic nanoseconds at the successful-return observation.
    pub completed_ns: u64,
    /// Exact kernel thread-group leader birth, never procfs tick approximation.
    pub process_birth_ns: u64,
    /// Exact birth of the calling thread.
    pub thread_birth_ns: u64,
    /// Leader's kernel execution generation at both observations.
    pub exec_epoch: u64,
    /// Exact selected cgroup-v2 object ID.
    pub cgroup_id: u64,
    /// Observed mount namespace inode.
    pub mount_namespace: u64,
    /// Observed PID-for-children namespace inode; changed namespaces are refused.
    pub pid_namespace: u64,
    /// Observed credential user namespace inode.
    pub user_namespace: u64,
    /// Current installed main-image object at both observations.
    pub image: ObjectId,
    /// Host thread-group identifier.
    pub pid: u32,
    /// Host calling-thread identifier.
    pub tid: u32,
    /// Credentials captured at entry, independently of return credentials.
    pub entry_credentials: Credentials,
    /// Credentials captured at successful return.
    pub completion_credentials: Credentials,
    /// Actual modified or installed regular-file object.
    pub file: ObjectId,
    /// Selected destination directory object.
    pub parent: ObjectId,
    /// Rename's source directory object; zero for writes.
    pub previous_parent: ObjectId,
    /// Positive write byte count, or zero for successful rename/truncate/unlink.
    pub result: i64,
    /// ABI operation: write=1, writev=2, iter_write=3, rename=4, truncate=5, unlink=6.
    pub operation: u32,
    /// One-based selected target index, not a global policy identifier.
    pub scope: u32,
    /// Rename flags (ordinary=0, no-replace=1); zero for writes.
    pub flags: u32,
    /// Entry-observed regular-file type and permission bits.
    pub mode: u32,
    /// Raw Unix destination basename, bounded to 255 bytes.
    pub name: Vec<u8>,
    /// Raw Unix source basename for rename; empty for writes.
    pub previous_name: Vec<u8>,
    /// Requested truncate length; zero for other operations. Never file contents.
    #[serde(default)]
    pub requested_size: i64,
    /// Inode size sampled at truncate entry, not a claim of exclusive access.
    #[serde(default)]
    pub entry_size: i64,
    /// Size sampled on successful truncate return; must match the request.
    #[serde(default)]
    pub return_size: i64,
    /// Link count sampled at unlink entry; does not establish remaining contents.
    #[serde(default)]
    pub entry_links: u32,
    /// Unlink completion bits: negative dentry=1, unhashed dentry=2.
    #[serde(default)]
    pub unlink_state: u32,
}
fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(data[offset..offset + 4].try_into().expect("bounded ABI"))
}
fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes(data[offset..offset + 8].try_into().expect("bounded ABI"))
}
fn object_at(data: &[u8], offset: usize) -> ObjectId {
    ObjectId {
        inode: u64_at(data, offset),
        major: u32_at(data, offset + 8),
        minor: u32_at(data, offset + 12),
    }
}
fn credentials(data: &[u8], offset: usize) -> Credentials {
    Credentials {
        uid: u32_at(data, offset),
        gid: u32_at(data, offset + 4),
        effective_uid: u32_at(data, offset + 8),
        effective_gid: u32_at(data, offset + 12),
    }
}
fn basename(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 255
        && bytes != b"."
        && bytes != b".."
        && !bytes.iter().any(|b| *b == 0 || *b == b'/')
}
fn valid_object(object: ObjectId) -> bool {
    object.inode > 0 && object.major <= 0xfff && object.minor <= 0xfffff
}

/// Decode only a complete ABI record; source provenance still comes from the held attachment.
pub fn decode(data: &[u8]) -> Result<MutationRecord, String> {
    if data.len() != RECORD_BYTES && data.len() != LEGACY_RECORD_BYTES {
        return Err("mutation record size".into());
    }
    let operation = u32_at(data, 172);
    let name_length = u32_at(data, 188) as usize;
    let old_length = u32_at(data, 192) as usize;
    let extended = data.len() == RECORD_BYTES;
    if u32_at(data, 168) != (if extended { 2 } else { 1 })
        || !(1..=if extended { 6 } else { 4 }).contains(&operation)
        || u32_at(data, 196) != 0
        || name_length > 255
        || old_length > 255
    {
        return Err("mutation record version/operation/bounds".into());
    }
    let record = MutationRecord {
        entry_ns: u64_at(data, 0),
        completed_ns: u64_at(data, 8),
        process_birth_ns: u64_at(data, 16),
        thread_birth_ns: u64_at(data, 24),
        exec_epoch: u64_at(data, 32),
        cgroup_id: u64_at(data, 40),
        mount_namespace: u64_at(data, 48),
        pid_namespace: u64_at(data, 56),
        user_namespace: u64_at(data, 64),
        image: object_at(data, 72),
        pid: u32_at(data, 88),
        tid: u32_at(data, 92),
        entry_credentials: credentials(data, 96),
        completion_credentials: credentials(data, 200),
        file: object_at(data, 112),
        parent: object_at(data, 128),
        previous_parent: object_at(data, 144),
        result: u64_at(data, 160) as i64,
        operation,
        scope: u32_at(data, 176),
        flags: u32_at(data, 180),
        mode: u32_at(data, 184),
        name: data[216..216 + name_length].to_vec(),
        previous_name: data[472..472 + old_length].to_vec(),
        requested_size: if extended {
            u64_at(data, 728) as i64
        } else {
            0
        },
        entry_size: if extended {
            u64_at(data, 736) as i64
        } else {
            0
        },
        return_size: if extended {
            u64_at(data, 744) as i64
        } else {
            0
        },
        entry_links: if extended { u32_at(data, 752) } else { 0 },
        unlink_state: if extended { u32_at(data, 756) } else { 0 },
    };
    if data[216 + name_length..472].iter().any(|b| *b != 0)
        || data[472 + old_length..728].iter().any(|b| *b != 0)
    {
        return Err("mutation record trailing name bytes".into());
    }
    record.validate()?;
    Ok(record)
}
impl MutationRecord {
    pub(super) fn validate(&self) -> Result<(), String> {
        let record = self;
        let operation = record.operation;
        if !(1..=6).contains(&operation)
            || record.pid == 0
            || record.tid == 0
            || record.pid > i32::MAX as u32
            || record.tid > i32::MAX as u32
            || record.process_birth_ns == 0
            || record.thread_birth_ns < record.process_birth_ns
            || (record.pid == record.tid && record.thread_birth_ns != record.process_birth_ns)
            || record.exec_epoch == 0
            || record.entry_ns < record.thread_birth_ns
            || record.completed_ns < record.entry_ns
            || record.cgroup_id == 0
            || [
                record.mount_namespace,
                record.pid_namespace,
                record.user_namespace,
            ]
            .contains(&0)
            || !(1..=16).contains(&record.scope)
            || ![record.image, record.file, record.parent]
                .iter()
                .copied()
                .all(valid_object)
            || record.mode & 0o170000 != 0o100000
            || !basename(&record.name)
            || (operation == 4
                && (record.result != 0
                    || record.flags > 1
                    || !valid_object(record.previous_parent)
                    || !basename(&record.previous_name)))
            || (operation != 5
                && (record.requested_size != 0
                    || record.entry_size != 0
                    || record.return_size != 0))
            || (operation == 5
                && (record.requested_size < 0
                    || record.entry_size < 0
                    || record.entry_size == record.requested_size
                    || record.return_size != record.requested_size))
            || (operation != 6 && (record.entry_links != 0 || record.unlink_state != 0))
            || (operation == 6
                && (record.entry_links == 0 || !(1..=3).contains(&record.unlink_state)))
            || (operation != 4
                && ((if operation < 4 {
                    record.result <= 0
                } else {
                    record.result != 0
                }) || record.flags != 0
                    || !record.previous_name.is_empty()
                    || record.previous_parent
                        != ObjectId {
                            inode: 0,
                            major: 0,
                            minor: 0,
                        }))
        {
            return Err("mutation record identity/result invariants".into());
        }
        Ok(())
    }
    /// Exact compatibility check, never evidence provenance or response authority.
    /// Callers must separately retain the original native record and source health.
    pub fn matches_exec(
        &self,
        exec: &darkaegis_events::ProcessExecEvent,
        boot: &str,
    ) -> Result<(), String> {
        use darkaegis_events::{Event, ProcessGenerationDomain, ProcessPlatformMetadata};
        self.validate()?;
        Event::ProcessExec(exec.clone())
            .validate()
            .map_err(|e| e.to_string())?;
        let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
            return Err("mutation_canonical_proof_missing".into());
        };
        let proof = meta
            .kernel_exec_proof
            .ok_or("mutation_canonical_proof_missing")?;
        let image = proof
            .main_executable_file
            .ok_or("mutation_canonical_image_missing")?;
        if exec.host.boot_session_id != boot
            || exec.process.generation_domain
                != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            || exec.process.pid != self.pid
            || exec.process.start_time_monotonic_ns != Some(self.process_birth_ns)
            || proof.task_start_monotonic_ns != self.process_birth_ns
            || proof.self_exec_id != self.exec_epoch
            || meta.cgroup_id != Some(self.cgroup_id)
            || (image.device_major, image.device_minor, image.inode)
                != (self.image.major, self.image.minor, self.image.inode)
        {
            return Err("mutation_canonical_identity_mismatch".into());
        }
        if exec
            .timestamp
            .source_monotonic_ns
            .is_none_or(|time| time >= self.entry_ns)
        {
            return Err("mutation_canonical_operation_order".into());
        }
        Ok(())
    }
}

/// Lifetime counters; any read/map or ring loss invalidates this attachment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct MutationHealth {
    /// Unreadable required kernel state or failed pending-map insertion.
    pub failures: u64,
    /// Completed records lost to ring capacity.
    pub ring_drops: u64,
    /// Selected operations returning an error or no written bytes.
    pub failed_or_zero: u64,
    /// Selected tasks outside the required namespace domain.
    pub namespace_refusals: u64,
    /// Entry/return actor or location disagreement; no record emitted.
    pub changed_actor_or_location: u64,
    /// Unsupported rename flags or rename onto the same object.
    pub unsupported_or_noop_rename: u64,
    /// Complete records successfully submitted to the ring.
    pub emitted: u64,
}
struct Pin {
    path: PathBuf,
    held: File,
    device: u64,
    inode: u64,
    protected_cgroup: bool,
}
impl Pin {
    fn open(path: &Path, cgroup: bool) -> Result<Self, String> {
        if !path.is_absolute()
            || path.parent().is_none()
            || fs::canonicalize(path).map_err(|e| e.to_string())? != path
        {
            return Err(
                "scope must be an exact absolute non-root directory without aliases".into(),
            );
        }
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| e.to_string())?;
        let m = held.metadata().map_err(|e| e.to_string())?;
        if !m.is_dir()
            || (cgroup
                && (m.uid() != 0
                    || m.mode() & 0o022 != 0
                    || rustix::fs::fstatfs(&held)
                        .map_err(|e| e.to_string())?
                        .f_type as u64
                        != 0x63677270
                    || fs::metadata(path.parent().ok_or("scope parent")?)
                        .map_err(|e| e.to_string())?
                        .dev()
                        != m.dev()))
        {
            return Err("invalid directory/cgroup scope".into());
        }
        Ok(Self {
            path: path.into(),
            held,
            device: m.dev(),
            inode: m.ino(),
            protected_cgroup: cgroup,
        })
    }
    fn object(&self) -> ObjectId {
        ObjectId {
            inode: self.inode,
            major: libc::major(self.device),
            minor: libc::minor(self.device),
        }
    }
    fn current(&self) -> bool {
        matches!((self.held.metadata(),fs::symlink_metadata(&self.path),fs::canonicalize(&self.path)),(Ok(a),Ok(b),Ok(path))
            if path==self.path && b.is_dir() && (a.dev(),a.ino(),b.dev(),b.ino())==(self.device,self.inode,self.device,self.inode)
                && (!self.protected_cgroup || (a.uid()==0 && a.mode()&0o022==0 && b.uid()==0 && b.mode()&0o022==0)))
    }
}
struct Target {
    directory: Pin,
    name: Option<Vec<u8>>,
}
impl Target {
    fn current(&self) -> bool {
        if !self.directory.current() {
            return false;
        }
        let Some(name) = &self.name else {
            return true;
        };
        let path = self
            .directory
            .path
            .join(std::ffi::OsString::from_vec(name.clone()));
        match fs::symlink_metadata(path) {
            Ok(metadata) => metadata.is_file(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        }
    }
}

/// Held selections independent of transient cgroup attachments. Original FDs
/// prevent path/inode reuse from broadening automatic recovery to new locations.
pub struct PinnedMutationTargets {
    targets: Vec<Target>,
}
impl PinnedMutationTargets {
    /// Pin exact filesystem selections with the original source validation.
    pub fn open(directories: &[PathBuf], files: &[PathBuf]) -> Result<Self, String> {
        if directories.len() + files.len() == 0 || directories.len() + files.len() > 16 {
            return Err("bounded mutation selections required".into());
        }
        Ok(Self {
            targets: open_targets(directories, files)?,
        })
    }
    /// Original directory/parent objects must remain current.
    pub fn current(&self) -> bool {
        self.targets.iter().all(Target::current)
    }
    /// A fresh attachment must use the originally pinned selections.
    pub fn matches(&self, guard: &MutationSourceGuard) -> bool {
        self.current()
            && self.targets.len() == guard.targets.len()
            && self.targets.iter().zip(&guard.targets).all(|(a, b)| {
                a.directory.path == b.directory.path
                    && a.directory.object() == b.directory.object()
                    && a.name == b.name
            })
    }
}
fn open_targets(directories: &[PathBuf], files: &[PathBuf]) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    for directory in directories {
        targets.push(Target {
            directory: Pin::open(directory, false)?,
            name: None,
        });
    }
    for path in files {
        let name = path
            .file_name()
            .ok_or("selected file name")?
            .as_bytes()
            .to_vec();
        if !basename(&name) {
            return Err("selected file name bound".into());
        }
        targets.push(Target {
            directory: Pin::open(path.parent().ok_or("selected file parent")?, false)?,
            name: Some(name),
        });
    }
    if targets.iter().enumerate().any(|(i, s)| {
        targets[..i].iter().any(|p| {
            p.directory.object() == s.directory.object()
                && (p.name == s.name || p.name.is_none() || s.name.is_none())
        })
    }) {
        return Err("duplicate/overlapping source scopes".into());
    }
    if !targets.iter().all(Target::current) {
        return Err(
            "selected file must be regular or absent; choose resolved targets instead of symlinks"
                .into(),
        );
    }
    Ok(targets)
}
/// Validate existing cgroups; absence alone is retryable. Errors/aliases are not absence.
pub fn mutation_cgroups_ready(paths: &[PathBuf]) -> Result<bool, String> {
    if paths.is_empty() || paths.len() > 8 {
        return Err("bounded mutation cgroups required".into());
    }
    let mut missing = false;
    for path in paths {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing = true,
            Err(error) => return Err(error.to_string()),
            Ok(_) => {
                if let Err(reason) = Pin::open(path, true) {
                    if matches!(fs::symlink_metadata(path),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
                    {
                        missing = true;
                    } else {
                        return Err(reason);
                    }
                }
            }
        }
    }
    Ok(!missing)
}

/// Independent BTF prototype check; reject unsupported argument/return layouts
/// before loading hooks. Extended operations check every argument they read.
mod prototype {
    #[derive(Clone)]
    struct Type {
        kind: u32,
        name: String,
        id: u32,
        extra: Vec<u32>,
    }
    fn word(data: &[u8], at: usize) -> Result<u32, String> {
        data.get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| "truncated BTF".into())
    }
    pub(super) fn check(
        data: &[u8],
        name: &str,
        arguments: usize,
        first: &str,
        return_bytes: u32,
    ) -> Result<(), String> {
        if data.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err("unsupported BTF format".into());
        }
        let header = word(data, 4)? as usize;
        let begin = header + word(data, 8)? as usize;
        let end = begin + word(data, 12)? as usize;
        let strings_begin = header + word(data, 16)? as usize;
        let strings_end = strings_begin + word(data, 20)? as usize;
        if header < 24
            || begin < header
            || begin > end
            || end > data.len()
            || strings_begin < end
            || strings_end > data.len()
        {
            return Err("invalid BTF section bounds".into());
        }
        let strings = data
            .get(strings_begin..strings_end)
            .ok_or("BTF string range")?;
        let text = |offset: u32| -> Result<String, String> {
            let tail = strings.get(offset as usize..).ok_or("BTF name offset")?;
            let len = tail
                .iter()
                .position(|b| *b == 0)
                .ok_or("unterminated BTF name")?;
            String::from_utf8(tail[..len].to_vec()).map_err(|_| "non-UTF8 BTF identifier".into())
        };
        let mut types = vec![Type {
            kind: 0,
            name: String::new(),
            id: 0,
            extra: vec![],
        }];
        let mut at = begin;
        while at < end {
            let info = word(data, at + 4)?;
            let kind = (info >> 24) & 31;
            let count = (info & 0xffff) as usize;
            let bytes = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                0 | 2 | 7..=12 | 16 | 18 => 0,
                _ => return Err("unknown BTF type".into()),
            };
            let next = at + 12 + bytes;
            if next > end {
                return Err("BTF type range".into());
            }
            let extra = (0..bytes / 4)
                .map(|n| word(data, at + 12 + n * 4))
                .collect::<Result<Vec<_>, _>>()?;
            types.push(Type {
                kind,
                name: text(word(data, at)?)?,
                id: word(data, at + 8)?,
                extra,
            });
            at = next;
        }
        let resolve = |mut id: u32| -> Result<&Type, String> {
            for _ in 0..64 {
                let value = types.get(id as usize).ok_or("BTF type ID")?;
                if matches!(value.kind, 8..=11 | 18) {
                    id = value.id
                } else {
                    return Ok(value);
                }
            }
            Err("cyclic BTF type".into())
        };
        let matches: Vec<_> = types
            .iter()
            .filter(|t| t.kind == 12 && t.name == name)
            .collect();
        if matches.len() != 1 {
            return Err(format!("missing/ambiguous hook {name}"));
        }
        let signature = resolve(matches[0].id)?;
        if arguments == 0 || signature.kind != 13 || signature.extra.len() != arguments * 2 {
            return Err(format!("unqualified {name} parameter count"));
        }
        for parameter in signature.extra.chunks_exact(2) {
            let value = resolve(parameter[1])?;
            if value.kind != 2 && !(value.kind == 1 && (1..=8).contains(&value.id)) {
                return Err(format!("unqualified {name} argument slot"));
            }
        }
        let ret = resolve(signature.id)?;
        if ret.kind != 1
            || ret.id != return_bytes
            || ret
                .extra
                .first()
                .is_none_or(|encoding| *encoding != (1 << 24 | return_bytes * 8))
        {
            return Err(format!("unqualified {name} return"));
        }
        let pointer = resolve(signature.extra[1])?;
        let pointee = resolve(pointer.id)?;
        if pointer.kind != 2 || pointee.kind != 4 || pointee.name != first {
            return Err(format!("unqualified {name} first argument"));
        }
        let pointer_to = |slot: usize, name: &str| -> Result<bool, String> {
            let p = resolve(signature.extra[slot * 2 + 1])?;
            if p.kind != 2 {
                return Ok(false);
            }
            let t = resolve(p.id)?;
            Ok(t.kind == 4 && t.name == name)
        };
        let integer = |slot: usize, bytes: u32, signed: bool| -> Result<bool, String> {
            let t = resolve(signature.extra[slot * 2 + 1])?;
            Ok(t.kind == 1
                && t.id == bytes
                && t.extra.first() == Some(&((if signed { 1 << 24 } else { 0 }) | bytes * 8)))
        };
        let slots_match = match name {
            "do_truncate" => {
                arguments == 5
                    && pointer_to(1, "dentry")?
                    && integer(2, 8, true)?
                    && integer(3, 4, false)?
                    && pointer_to(4, "file")?
            }
            "vfs_unlink" => {
                arguments == 4
                    && pointer_to(1, "inode")?
                    && pointer_to(2, "dentry")?
                    && resolve(signature.extra[7])?.kind == 2
            }
            _ => true,
        };
        if !slots_match {
            return Err(format!("unqualified {name} observed argument types"));
        }
        Ok(())
    }
    pub(super) fn check_extra(data: &[u8], name: &str) -> Result<(), String> {
        let count = match name {
            "do_truncate" => 5,
            "vfs_unlink" => 4,
            _ => return Err("unknown extended mutation hook".into()),
        };
        // Older compatible kernels use user_namespace; modern kernels use
        // mnt_idmap. Both layouts are independently qualified, never guessed.
        check(data, name, count, "mnt_idmap", 4)
            .or_else(|_| check(data, name, count, "user_namespace", 4))
    }
}

/// Held optional observer, selected scope descriptors and original ring stream.
/// Existence does not grant response authority or canonical execution binding.
pub struct MutationSource {
    control: Array<MapData, [u8; 32]>,
    ring: AsyncFd<RingBuf<MapData>>,
    guard: Arc<MutationSourceGuard>,
    failed: Option<String>,
    _object: Ebpf,
}
/// Shared original attachment lifetime and live kernel/scope checks.
/// This remains useful to dispatch guards while the producer awaits its ring.
pub struct MutationSourceGuard {
    health: Array<MapData, u64>,
    scopes: Vec<Pin>,
    targets: Vec<Target>,
    namespaces: [u64; 3],
    alive: AtomicBool,
    extra_operations: ExtraMutationOperations,
}
impl MutationSourceGuard {
    /// Recheck lifetime and selected objects before returning counters.
    pub fn health(&self) -> Result<MutationHealth, String> {
        if !self.alive.load(Ordering::Acquire) {
            return Err("mutation_source_stopped".into());
        }
        if !self.scopes.iter().all(Pin::current) || !self.targets.iter().all(Target::current) {
            return Err("mutation_scope_changed".into());
        }
        self.counters()
    }
    /// Raw cumulative counters, still readable after revocation. Counter data
    /// alone never establishes a live attachment or fresh scope identity.
    pub fn counters(&self) -> Result<MutationHealth, String> {
        let counters = (0..7)
            .map(|i| self.health.get(&i, 0).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(MutationHealth {
            failures: counters[0],
            ring_drops: counters[1],
            failed_or_zero: counters[2],
            namespace_refusals: counters[3],
            changed_actor_or_location: counters[4],
            unsupported_or_noop_rename: counters[5],
            emitted: counters[6],
        })
    }
    /// Read current kernel loss counters, held directory/cgroup identity and lifetime.
    pub fn current(&self) -> Result<(), String> {
        let result = self.health().and_then(|h| {
            if h.failures != 0 || h.ring_drops != 0 {
                Err("mutation_source_lost".into())
            } else {
                Ok(())
            }
        });
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    /// Permanently revoke this attachment; existing evidence stays investigable.
    pub fn invalidate(&self) {
        self.alive.store(false, Ordering::Release);
    }
    /// Current cgroup identity independent of source lifetime; gap classification only.
    pub fn cgroups_current(&self) -> bool {
        self.scopes.iter().all(Pin::current)
    }
    /// Exact selected cgroup object IDs; never service authorization by themselves.
    pub fn scope_ids(&self) -> Vec<u64> {
        self.scopes.iter().map(|s| s.inode).collect()
    }
    /// Resolve the original immutable selection mapping, without inventing a new
    /// filesystem observation. Fresh lifetime/scope/loss checks are separate.
    pub fn selection(&self, record: &MutationRecord) -> Result<(PathBuf, bool), String> {
        record.validate()?;
        if (record.operation == 5 && !self.extra_operations.truncate)
            || (record.operation == 6 && !self.extra_operations.unlink)
        {
            return Err("mutation operation was not selected".into());
        }
        let target = self
            .targets
            .get(record.scope as usize - 1)
            .ok_or("unknown source scope")?;
        if record.parent != target.directory.object()
            || target.name.as_ref().is_some_and(|n| *n != record.name)
            || !self.scopes.iter().any(|s| s.inode == record.cgroup_id)
            || [
                record.mount_namespace,
                record.pid_namespace,
                record.user_namespace,
            ] != self.namespaces
        {
            return Err("mutation source scope mismatch".into());
        }
        Ok((
            match &target.name {
                Some(name) => target
                    .directory
                    .path
                    .join(std::ffi::OsString::from_vec(name.clone())),
                None => target.directory.path.clone(),
            },
            target.name.is_some(),
        ))
    }
}
/// Additional observation capabilities. These confer no response permission.
/// Product collectors use the default; extended operations require explicit opt-in.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraMutationOperations {
    /// Successful non-no-op regular-file size changes.
    #[serde(default)]
    pub truncate: bool,
    /// Successful removal of a selected regular-file directory entry.
    #[serde(default)]
    pub unlink: bool,
}
impl MutationSource {
    /// Attach every required capability before enabling selected observations.
    pub fn attach(
        object: &Path,
        cgroups: &[PathBuf],
        directories: &[PathBuf],
        files: &[PathBuf],
    ) -> Result<Self, String> {
        Self::attach_with_operations(
            object,
            cgroups,
            directories,
            files,
            ExtraMutationOperations::default(),
        )
    }
    /// Attach explicitly selected extended observers after independent BTF checks.
    pub fn attach_with_operations(
        object: &Path,
        cgroups: &[PathBuf],
        directories: &[PathBuf],
        files: &[PathBuf],
        extra_operations: ExtraMutationOperations,
    ) -> Result<Self, String> {
        if cgroups.is_empty()
            || cgroups.len() > 8
            || directories.len() + files.len() == 0
            || directories.len() + files.len() > 16
            || !cfg!(target_endian = "little")
            || !cfg!(target_arch = "x86_64")
        {
            return Err(
                "mutation source requires explicit bounded scopes and qualified x86_64 little-endian ABI".into(),
            );
        }
        let scopes = cgroups
            .iter()
            .map(|p| Pin::open(p, true))
            .collect::<Result<Vec<_>, _>>()?;
        let targets = open_targets(directories, files)?;
        if scopes
            .iter()
            .enumerate()
            .any(|(i, s)| scopes[..i].iter().any(|p| p.object() == s.object()))
        {
            return Err("duplicate/overlapping source scopes".into());
        }
        let btf_bytes = fs::read("/sys/kernel/btf/vmlinux").map_err(|e| e.to_string())?;
        for (name, arguments, first, size) in [
            ("vfs_write", 4, "file", 8),
            ("vfs_writev", 5, "file", 8),
            ("vfs_iter_write", 4, "file", 8),
            ("vfs_rename", 1, "renamedata", 4),
        ] {
            prototype::check(&btf_bytes, name, arguments, first, size)?;
        }
        if extra_operations.truncate {
            prototype::check_extra(&btf_bytes, "do_truncate")?;
        }
        if extra_operations.unlink {
            prototype::check_extra(&btf_bytes, "vfs_unlink")?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(object)
            .map_err(|e| e.to_string())?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 16 * 1024 * 1024 {
            return Err("unprotected mutation object".into());
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 != m.len() {
            return Err("mutation object changed".into());
        }
        let mut object = Ebpf::load(&bytes).map_err(|e| e.to_string())?;
        let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
        {
            let mut map = aya::maps::HashMap::<_, u64, u32>::try_from(
                object.map_mut("MUTATION_CGROUPS").ok_or("scope map")?,
            )
            .map_err(|e| e.to_string())?;
            for scope in &scopes {
                map.insert(scope.inode, 1, 0).map_err(|e| e.to_string())?;
            }
        }
        {
            let mut map = aya::maps::HashMap::<_, [u8; 280], u32>::try_from(
                object.map_mut("MUTATION_TARGETS").ok_or("target map")?,
            )
            .map_err(|e| e.to_string())?;
            for (index, target) in targets.iter().enumerate() {
                let id = target.directory.object();
                let mut key = [0; 280];
                key[..8].copy_from_slice(&id.inode.to_ne_bytes());
                key[8..12].copy_from_slice(&id.major.to_ne_bytes());
                key[12..16].copy_from_slice(&id.minor.to_ne_bytes());
                if let Some(name) = &target.name {
                    key[16..20].copy_from_slice(&(name.len() as u32).to_ne_bytes());
                    key[24..24 + name.len()].copy_from_slice(name);
                }
                map.insert(key, (index + 1) as u32, 0)
                    .map_err(|e| e.to_string())?;
            }
        }
        let mut hooks = vec![
            ("write", "vfs_write"),
            ("writev", "vfs_writev"),
            ("iter", "vfs_iter_write"),
            ("rename", "vfs_rename"),
        ];
        if extra_operations.truncate {
            hooks.push(("truncate", "do_truncate"));
        }
        if extra_operations.unlink {
            hooks.push(("unlink", "vfs_unlink"));
        }
        for (stem, hook) in hooks {
            let entry: &mut FEntry = object
                .program_mut(&format!("da_mutation_{stem}_enter"))
                .ok_or("entry program")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            entry
                .load(hook, &btf)
                .map_err(|e| format!("{hook} entry: {e:?}"))?;
            entry.attach().map_err(|e| e.to_string())?;
            let exit: &mut FExit = object
                .program_mut(&format!("da_mutation_{stem}_exit"))
                .ok_or("exit program")?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| e.to_string())?;
            exit.load(hook, &btf)
                .map_err(|e| format!("{hook} exit: {e:?}"))?;
            exit.attach().map_err(|e| e.to_string())?;
        }
        super::attach_raw_tracepoint(&mut object, "da_mutation_exit", "sched_process_exit")?;
        let namespaces = ["mnt", "pid", "user"].map(|n| {
            fs::metadata(format!("/proc/self/ns/{n}"))
                .map(|m| m.ino())
                .map_err(|e| e.to_string())
        });
        let [mnt, pid, user] = namespaces;
        let namespaces = [mnt?, pid?, user?];
        let mut control = Array::try_from(object.take_map("MUTATION_CONFIG").ok_or("control map")?)
            .map_err(|e| e.to_string())?;
        let ring = AsyncFd::new(
            RingBuf::try_from(object.take_map("MUTATION_EVENTS").ok_or("event ring")?)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let health = Array::try_from(object.take_map("MUTATION_HEALTH").ok_or("health map")?)
            .map_err(|e| e.to_string())?;
        let mut configuration = [0u8; 32];
        for (i, n) in namespaces.iter().enumerate() {
            configuration[i * 8..i * 8 + 8].copy_from_slice(&n.to_ne_bytes());
        }
        configuration[24..28].copy_from_slice(&1u32.to_ne_bytes());
        configuration[28..32].copy_from_slice(
            &((extra_operations.truncate as u32) | ((extra_operations.unlink as u32) << 1))
                .to_ne_bytes(),
        );
        control
            .set(0, configuration, 0)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            control,
            ring,
            guard: Arc::new(MutationSourceGuard {
                health,
                scopes,
                targets,
                namespaces,
                alive: AtomicBool::new(true),
                extra_operations,
            }),
            failed: None,
            _object: object,
        })
    }
    /// Recheck held scope identity and retrieve lifetime coverage/loss counters.
    pub fn health(&self) -> Result<MutationHealth, String> {
        if let Some(reason) = &self.failed {
            return Err(reason.clone());
        }
        self.guard.health()
    }
    /// Share fresh proof checks with the native agent; never substitute cached health.
    pub fn guard(&self) -> Arc<MutationSourceGuard> {
        Arc::clone(&self.guard)
    }
    /// Read an original kernel record and a label derived from its pinned scope.
    /// The path label is never used to invent a later file-object observation.
    pub async fn next(&mut self) -> Result<(MutationRecord, PathBuf), String> {
        let result = self.read_next().await;
        if let Err(reason) = &result {
            // A caller cannot recover authority merely by retrying this stream.
            self.failed = Some(reason.clone());
            self.guard.invalidate();
            let _ = self.control.set(0, [0u8; 32], 0);
        }
        result
    }
    async fn read_next(&mut self) -> Result<(MutationRecord, PathBuf), String> {
        loop {
            let h = self.health()?;
            if h.failures != 0 || h.ring_drops != 0 {
                return Err("mutation_source_lost".into());
            }
            if let Some(bytes) = self.ring.get_mut().next() {
                let record = decode(&bytes)?;
                let (selection, file) = self.guard.selection(&record)?;
                let path = if file {
                    selection
                } else {
                    selection.join(std::ffi::OsString::from_vec(record.name.clone()))
                };
                return Ok((record, path));
            }
            let mut ready = self.ring.readable_mut().await.map_err(|e| e.to_string())?;
            ready.clear_ready();
        }
    }
}
impl Drop for MutationSource {
    fn drop(&mut self) {
        self.guard.invalidate();
        let _ = self.control.set(0, [0u8; 32], 0);
    }
}
