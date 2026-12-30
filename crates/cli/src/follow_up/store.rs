//! Account-private bookmarks and watches. A read does not create a directory. All
//! operations after opening the private directory are descriptor relative.
use super::{Bookmark, digest};
use rustix::fs::{self, AtFlags, FlockOperation, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

const CAPACITY: usize = 128;
const MAX_BYTES: u64 = 1024 * 1024;
const PRIVATE: &str = "Local storage must be private and owned by the current account.";
const INVALID: &str =
    "Invalid or unsupported private record file. Existing records were left intact.";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileData {
    version: u32,
    bookmarks: Vec<Bookmark>,
}

pub(crate) struct Store {
    parent: PathBuf,
    name: String,
}

impl Store {
    pub fn local(socket: &Path) -> Result<Self, String> {
        let parent = if rustix::process::geteuid().is_root() {
            PathBuf::from("/var/lib")
        } else {
            PathBuf::from(std::env::var_os("HOME").ok_or("Set HOME for local records.")?)
        };
        if !parent.is_absolute() {
            return Err(PRIVATE.into());
        }
        let path =
            std::path::absolute(socket).map_err(|_| "Unable to resolve the agent socket path.")?;
        Ok(Self {
            parent,
            name: format!("follow-up-{}.json", digest(path.as_os_str().as_bytes())),
        })
    }

    pub(crate) fn directory(&self, create: bool) -> Result<Option<File>, String> {
        let uid = rustix::process::geteuid().as_raw();
        let parent =
            File::from(fs::open(&self.parent, DIRECTORY, Mode::empty()).map_err(|_| PRIVATE)?);
        let meta = parent.metadata().map_err(|_| PRIVATE)?;
        if meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err(PRIVATE.into());
        }
        let name = if uid == 0 {
            "darkaegis-dactl"
        } else {
            ".dactl"
        };
        if create {
            match fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(_) => return Err("Cannot create private data directory.".into()),
            }
        }
        let directory = match fs::openat(&parent, name, DIRECTORY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(_) => return Err(PRIVATE.into()),
        };
        let metadata = directory.metadata().map_err(|_| PRIVATE)?;
        if metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(PRIVATE.into());
        }
        Ok(Some(directory))
    }

    pub(crate) fn read_bytes(&self, dir: &File) -> Result<Option<Vec<u8>>, String> {
        let file = match fs::openat(
            dir,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(PRIVATE.into()),
        };
        let m = file.metadata().map_err(|_| PRIVATE)?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != rustix::process::geteuid().as_raw()
            || m.mode() & 0o077 != 0
        {
            return Err(PRIVATE.into());
        }
        if m.len() > MAX_BYTES {
            return Err(INVALID.into());
        }
        let mut bytes = vec![];
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| INVALID)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(INVALID.into());
        }
        Ok(Some(bytes))
    }

    fn read(&self, dir: &File) -> Result<Vec<Bookmark>, String> {
        let Some(bytes) = self.read_bytes(dir)? else {
            return Ok(vec![]);
        };
        let mut data: FileData = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        let mut ids = std::collections::HashSet::new();
        if data.version != 1
            || data.bookmarks.len() > CAPACITY
            || data
                .bookmarks
                .iter()
                .any(|b| !b.valid() || !ids.insert(b.alert_id.as_str()))
        {
            return Err(INVALID.into());
        }
        data.bookmarks
            .sort_by_key(|b| std::cmp::Reverse(b.updated_ms));
        Ok(data.bookmarks)
    }

    pub(crate) fn evidence_log() -> Result<(Self, PathBuf), String> {
        let mut store = Self::local(Path::new("/"))?;
        store.name = "evidence-log.json".into();
        let path = store.parent.join(if rustix::process::geteuid().is_root() {
            "darkaegis-dactl"
        } else {
            ".dactl"
        });
        Ok((store, path))
    }

    pub fn list(&self) -> Result<Vec<Bookmark>, String> {
        match self.directory(false)? {
            None => Ok(vec![]),
            Some(dir) => self.read(&dir),
        }
    }

    pub fn find(&self, id: &str) -> Result<Bookmark, String> {
        self.list()?
            .into_iter()
            .find(|b| b.alert_id == id)
            .ok_or_else(|| "No local bookmark for this alert.".into())
    }

    /// Compare the original record under the directory lock. Updating a note
    /// cannot revert a concurrent receipt link or resurrect a removed bookmark.
    pub fn replace(
        &self,
        original: Option<&Bookmark>,
        value: Option<&Bookmark>,
    ) -> Result<(), String> {
        let id = &value.or(original).ok_or(INVALID)?.alert_id;
        if original.is_some_and(|b| b.alert_id != *id) || value.is_some_and(|b| !b.valid()) {
            return Err(INVALID.into());
        }
        let dir = self.directory(true)?.ok_or(PRIVATE)?;
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "Local bookmarks are busy. Try again.")?;
        let mut rows = self.read(&dir)?;
        if rows.iter().find(|b| b.alert_id == *id) != original {
            return Err("This bookmark changed. Reload before saving.".into());
        }
        rows.retain(|b| b.alert_id != *id);
        if let Some(b) = value {
            if rows.len() >= CAPACITY {
                return Err(
                    "128 local bookmarks are saved. Remove a completed bookmark first.".into(),
                );
            }
            rows.insert(0, b.clone());
        }
        let bytes = serde_json::to_vec(&FileData {
            version: 1,
            bookmarks: rows,
        })
        .map_err(|_| INVALID)?;
        self.write_bytes(&dir, &bytes)
    }

    // Separate file and schema. No watch can overwrite a bookmark.
    fn watches(socket: &Path) -> Result<Self, String> {
        let mut store = Self::local(socket)?;
        store.name = store.name.replacen("follow-up-", "watches-", 1);
        Ok(store)
    }

    pub(crate) fn read_watches(socket: &Path) -> Result<Option<Vec<u8>>, String> {
        let store = Self::watches(socket)?;
        let Some(dir) = store.directory(false)? else {
            return Ok(None);
        };
        store.read_bytes(&dir)
    }

    pub(crate) fn edit_watches(
        socket: &Path,
        edit: impl FnOnce(Option<Vec<u8>>) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let store = Self::watches(socket)?;
        let dir = store.directory(true)?.ok_or(PRIVATE)?;
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "Local records are busy. Try again.")?;
        let data = edit(store.read_bytes(&dir)?)?;
        store.write_bytes(&dir, &data)
    }

    pub(crate) fn write_bytes(&self, dir: &File, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err("Local storage limit reached.".into());
        }
        let pending = format!(".{}.pending", self.name);
        // The private directory lock excludes all other writers. Discard an
        // interrupted, unpublished write before creating the replacement.
        match fs::unlinkat(dir, pending.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err("Cannot prepare the private record file.".into()),
        }
        let mut file = File::from(
            fs::openat(
                dir,
                pending.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|_| "Cannot create the private record file.")?,
        );
        if file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .is_err()
            || fs::renameat(dir, pending.as_str(), dir, self.name.as_str()).is_err()
        {
            let _ = fs::unlinkat(dir, pending.as_str(), AtFlags::empty());
            return Err("Could not save local records. Prior records remain intact.".into());
        }
        dir.sync_all().map_err(|_| {
            "Record updated, but directory sync failed. Check after restart.".to_owned()
        })
    }
}
