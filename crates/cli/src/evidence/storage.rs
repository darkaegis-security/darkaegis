//! Private export register. Record intent before creating files so interrupted
//! writes can be removed during the next visit, even after a crash.
use super::Result;
use crate::{follow_up::Store, process_response::now_ms};
use darkaegis_evidence::{Sealed, Snapshot};
use rustix::fs::{self, AtFlags, FlockOperation, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Write, os::unix::fs::MetadataExt, path::PathBuf};

const ERR: &str =
    "Cannot use the account-private evidence directory. Check ownership, mode and free space.";
const INVALID: &str = "Evidence log is invalid. No files were changed.";

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub id: String,
    pub created_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub exporter: String,
    #[serde(default)]
    pub login_uid: Option<u32>,
    pub rows: usize,
    pub gaps: usize,
    pub sha256: String,
    pub preview_sha256: String,
    pub state: String,
    pub removed_unix_ms: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Log {
    version: u8,
    entries: Vec<Entry>,
}
impl Log {
    fn read(store: &Store, dir: &File) -> Result<Self> {
        let Some(bytes) = store.read_bytes(dir)? else {
            return Ok(Self {
                version: 1,
                entries: vec![],
            });
        };
        let log: Self = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        let mut ids = std::collections::HashSet::new();
        let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        if log.version != 1
            || log.entries.iter().any(|e| {
                !hex(&e.id, 32)
                    || !ids.insert(&e.id)
                    || !hex(&e.sha256, 64)
                    || !hex(&e.preview_sha256, 64)
                    || !matches!(
                        e.state.as_str(),
                        "preparing" | "saved" | "expired" | "removed" | "interrupted"
                    )
                    || e.created_unix_ms >= e.expires_unix_ms
                    || e.exporter != super::exporter()
            })
        {
            return Err(INVALID.into());
        }
        Ok(log)
    }
    fn commit(&self, store: &Store, dir: &File) -> Result<()> {
        let bytes = serde_json::to_vec(self).map_err(|_| INVALID)?;
        // Leave room to record a terminal state for every live package.
        let spare = self
            .entries
            .iter()
            .filter(|e| e.removed_unix_ms.is_none())
            .count()
            * 32;
        if bytes.len() + spare > 1024 * 1024 {
            return Err("Evidence register full. Archive the account register securely before exporting again.".into());
        }
        store.write_bytes(dir, &bytes)
    }
}
fn subdir(parent: &File, name: &str) -> Result<File> {
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(ERR.into()),
    }
    let fd = File::from(
        fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ERR)?,
    );
    let m = fd.metadata().map_err(|_| ERR)?;
    if m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(ERR.into());
    }
    Ok(fd)
}
fn unlink(dir: &File, name: &str) -> Result<()> {
    match fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => dir.sync_all().map_err(|_| ERR.to_owned()),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(_) => Err(ERR.into()),
    }
}
fn create(dir: &File, name: &str, data: &[u8]) -> Result<()> {
    let fd = fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| ERR)?;
    let mut file = File::from(fd);
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .and_then(|()| dir.sync_all())
        .map_err(|_| ERR.to_string())
}

struct Registry {
    store: Store,
    dir: File,
    files: File,
    keys: File,
    path: PathBuf,
    log: Log,
}
impl Registry {
    fn open(create: bool) -> Result<Option<Self>> {
        let (store, path) = Store::evidence_log()?;
        let Some(dir) = store.directory(create)? else {
            return Ok(None);
        };
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "Local records are busy. Try again.")?;
        let log = Log::read(&store, &dir)?;
        if !create && log.entries.is_empty() {
            return Ok(None);
        }
        let files = subdir(&dir, "packages")?;
        let keys = subdir(&dir, "keys")?;
        let mut registry = Self {
            store,
            dir,
            files,
            keys,
            path,
            log,
        };
        registry.prune(None)?;
        Ok(Some(registry))
    }
    fn prune(&mut self, remove: Option<&str>) -> Result<()> {
        let now = now_ms();
        let mut dirty = false;
        let mut found = false;
        for entry in &mut self.log.entries {
            let requested = remove == Some(&entry.id);
            found |= requested;
            if !matches!(entry.state.as_str(), "preparing" | "saved") {
                continue;
            }
            let state = if entry.state == "preparing" {
                "interrupted"
            } else if now >= entry.expires_unix_ms {
                "expired"
            } else if requested {
                "removed"
            } else {
                continue;
            };
            unlink(&self.keys, &format!("{}.key", entry.id))?;
            unlink(&self.files, &format!("{}.dae", entry.id))?;
            entry.state = state.to_owned();
            entry.removed_unix_ms = Some(now);
            dirty = true;
        }
        if dirty {
            self.log.commit(&self.store, &self.dir)?;
        }
        if remove.is_some() && !found {
            return Err("Unknown local package ID.".into());
        }
        Ok(())
    }
    fn save(&mut self, entry: Entry, sealed: Sealed) -> Result<Saved> {
        let filename = format!("{}.dae", sealed.id);
        let keyname = format!("{}.key", sealed.id);
        if self.log.entries.iter().any(|e| e.id == entry.id)
            || !matches!(
                fs::statat(&self.files, filename.as_str(), AtFlags::SYMLINK_NOFOLLOW),
                Err(rustix::io::Errno::NOENT)
            )
            || !matches!(
                fs::statat(&self.keys, keyname.as_str(), AtFlags::SYMLINK_NOFOLLOW),
                Err(rustix::io::Errno::NOENT)
            )
        {
            return Err(ERR.into());
        }
        if self
            .log
            .entries
            .iter()
            .filter(|e| e.state == "saved")
            .count()
            >= 128
        {
            return Err("Remove a saved package before exceeding 128 local copies.".into());
        }
        self.log.entries.push(entry);
        self.log.commit(&self.store, &self.dir)?;
        let save = (|| -> Result<()> {
            create(&self.files, &filename, &sealed.file)?;
            create(&self.keys, &keyname, sealed.key_file.as_bytes())?;
            self.log.entries.last_mut().ok_or(INVALID)?.state = "saved".into();
            self.log.commit(&self.store, &self.dir)?;
            Ok(())
        })();
        if let Err(error) = save {
            if let Some(last) = self.log.entries.last_mut() {
                last.state = "preparing".into();
            }
            self.prune(None)?;
            return Err(error);
        }
        Ok(Saved {
            receipt: self.log.entries.last().ok_or(INVALID)?.clone(),
            file: self.path.join("packages").join(filename),
            key: self.path.join("keys").join(keyname),
        })
    }
}
#[derive(Serialize)]
pub(crate) struct Saved {
    pub receipt: Entry,
    pub file: PathBuf,
    pub key: PathBuf,
}
pub(crate) fn save(snapshot: Snapshot, expected: &str) -> Result<Saved> {
    let now = now_ms();
    if snapshot.exporter != super::exporter() || !(1..=90).contains(&snapshot.retention_days) {
        return Err(INVALID.into());
    }
    let rows = snapshot.records.len();
    let gaps = snapshot.gaps.len();
    let sealed = darkaegis_evidence::seal(snapshot, expected, now)?;
    let entry = Entry {
        id: sealed.id.clone(),
        created_unix_ms: now,
        expires_unix_ms: sealed.expires_unix_ms.ok_or(INVALID)?,
        exporter: super::exporter(),
        login_uid: super::login_uid(),
        rows,
        gaps,
        sha256: sealed.sha256.clone(),
        preview_sha256: expected.into(),
        state: "preparing".into(),
        removed_unix_ms: None,
    };
    Registry::open(true)?.ok_or(ERR)?.save(entry, sealed)
}
// Consult the account register only for inputs in its managed directories.
// Independent copies must remain reviewable offline after managed expiry.
pub(super) fn expire_managed_inputs(file: &std::path::Path, key: &std::path::Path) -> Result<()> {
    if let Ok((_, base)) = Store::evidence_log() {
        for (path, subdir) in [(file, "packages"), (key, "keys")] {
            if let Some(dir) = path.parent() {
                let managed = base.join(subdir);
                if dir == managed || dir.canonicalize().ok().is_some_and(|p| p == managed) {
                    Registry::open(false)?;
                    break;
                }
            }
        }
    }
    Ok(())
}
pub(super) fn list(remove: Option<&str>) -> Result<Vec<Entry>> {
    let Some(mut r) = Registry::open(false)? else {
        if remove.is_some() {
            return Err("Unknown local package ID.".into());
        }
        return Ok(vec![]);
    };
    if remove.is_some() {
        r.prune(remove)?;
    }
    let mut entries = r.log.entries;
    entries.reverse();
    Ok(entries)
}
