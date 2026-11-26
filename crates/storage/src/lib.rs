//! Bounded, owner-protected local persistence primitives.

#[cfg(feature = "sqlite-alerts")]
pub mod event_history;
#[cfg(feature = "sqlite-alerts")]
pub mod sqlite_alerts;

#[cfg(feature = "fault-evidence-admission")]
pub mod fault_evidence;

use std::error::Error;
use std::ffi::OsStr;
use std::fmt::{self, Display};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{Mode, OFlags, open};
use serde::Serialize;
use serde::de::DeserializeOwned;

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Failure to load or atomically replace protected local JSON state.
#[derive(Debug)]
pub struct LocalStateError {
    message: String,
    source: Option<io::Error>,
}

impl LocalStateError {
    fn message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    fn io(message: impl Into<String>, source: io::Error) -> Self {
        Self {
            message: message.into(),
            source: Some(source),
        }
    }
}

impl Display for LocalStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)?;
        if let Some(source) = &self.source {
            write!(formatter, ": {source}")?;
        }
        Ok(())
    }
}

impl Error for LocalStateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

/// Loads an optional size-limited JSON state document without following a
/// final-component symbolic link.
///
/// Existing state must be a regular file owned by `expected_owner_uid` with no
/// group or other permission bits. Absence returns `Ok(None)`; malformed,
/// oversized, weakly protected, and unreadable state fails closed.
pub fn load_protected_json<T>(
    path: &Path,
    maximum_bytes: usize,
    expected_owner_uid: u32,
) -> Result<Option<T>, LocalStateError>
where
    T: DeserializeOwned,
{
    let parent = path.parent().ok_or_else(|| {
        LocalStateError::message(format!(
            "local state path {} has no containing directory",
            path.display()
        ))
    })?;
    validate_state_directory(parent, expected_owner_uid)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_state_metadata(path, &metadata, maximum_bytes, expected_owner_uid)?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LocalStateError::io(
                format!("failed to inspect local state {}", path.display()),
                error,
            ));
        }
    }

    // The pathname can change after symlink_metadata. Keep the actual open
    // non-following and nonblocking, then validate the opened descriptor.
    let file = open_state_file(path).map_err(|error| {
        LocalStateError::io(
            format!("failed to open protected local state {}", path.display()),
            error,
        )
    })?;
    let metadata = file.metadata().map_err(|error| {
        LocalStateError::io(
            format!("failed to inspect open local state {}", path.display()),
            error,
        )
    })?;
    validate_state_metadata(path, &metadata, maximum_bytes, expected_owner_uid)?;

    let read_limit = u64::try_from(maximum_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut encoded = Vec::with_capacity(
        usize::try_from(metadata.len())
            .unwrap_or(maximum_bytes)
            .min(maximum_bytes),
    );
    file.take(read_limit)
        .read_to_end(&mut encoded)
        .map_err(|error| {
            LocalStateError::io(
                format!("failed to read local state {}", path.display()),
                error,
            )
        })?;
    if encoded.len() > maximum_bytes {
        return Err(LocalStateError::message(format!(
            "local state {} exceeds its {}-byte limit",
            path.display(),
            maximum_bytes
        )));
    }
    serde_json::from_slice(&encoded).map(Some).map_err(|error| {
        LocalStateError::message(format!(
            "failed to decode local state {}: {error}",
            path.display()
        ))
    })
}

fn open_state_file(path: &Path) -> io::Result<File> {
    let opened = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(opened))
}

/// Atomically replaces one protected JSON state document in an owner-controlled
/// directory and synchronizes both the file and containing directory.
///
/// The encoded document is rejected before any replacement when it exceeds
/// `maximum_bytes`. The destination is always mode `0600` and must remain owned
/// by `expected_owner_uid`.
pub fn store_protected_json<T>(
    path: &Path,
    value: &T,
    maximum_bytes: usize,
    expected_owner_uid: u32,
) -> Result<usize, LocalStateError>
where
    T: Serialize,
{
    let parent = path.parent().ok_or_else(|| {
        LocalStateError::message(format!(
            "local state path {} has no containing directory",
            path.display()
        ))
    })?;
    validate_state_directory(parent, expected_owner_uid)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_state_metadata(path, &metadata, maximum_bytes, expected_owner_uid)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(LocalStateError::io(
                format!("failed to inspect local state {}", path.display()),
                error,
            ));
        }
    }

    let encoded = serde_json::to_vec(value).map_err(|error| {
        LocalStateError::message(format!(
            "failed to encode local state {}: {error}",
            path.display()
        ))
    })?;
    if encoded.len() > maximum_bytes {
        return Err(LocalStateError::message(format!(
            "encoded local state {} exceeds its {}-byte limit",
            path.display(),
            maximum_bytes
        )));
    }

    let (temporary_path, mut temporary_file) = create_temporary_file(parent, path.file_name())?;
    let mut temporary_guard = TemporaryStateFile::new(temporary_path);
    temporary_file.write_all(&encoded).map_err(|error| {
        LocalStateError::io(
            format!(
                "failed to write temporary local state {}",
                temporary_guard.path.display()
            ),
            error,
        )
    })?;
    temporary_file.sync_all().map_err(|error| {
        LocalStateError::io(
            format!(
                "failed to synchronize temporary local state {}",
                temporary_guard.path.display()
            ),
            error,
        )
    })?;
    drop(temporary_file);
    fs::rename(&temporary_guard.path, path).map_err(|error| {
        LocalStateError::io(
            format!("failed to replace local state {}", path.display()),
            error,
        )
    })?;
    temporary_guard.committed = true;

    let directory = File::open(parent).map_err(|error| {
        LocalStateError::io(
            format!("failed to open local-state directory {}", parent.display()),
            error,
        )
    })?;
    directory.sync_all().map_err(|error| {
        LocalStateError::io(
            format!(
                "failed to synchronize local-state directory {}",
                parent.display()
            ),
            error,
        )
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        LocalStateError::io(
            format!("failed to inspect committed local state {}", path.display()),
            error,
        )
    })?;
    validate_state_metadata(path, &metadata, maximum_bytes, expected_owner_uid)?;
    Ok(encoded.len())
}

fn validate_state_directory(path: &Path, expected_owner_uid: u32) -> Result<(), LocalStateError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        LocalStateError::io(
            format!("failed to inspect local-state directory {}", path.display()),
            error,
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(LocalStateError::message(format!(
            "local-state parent {} is not a directory",
            path.display()
        )));
    }
    if metadata.uid() != expected_owner_uid {
        return Err(LocalStateError::message(format!(
            "local-state directory {} is owned by UID {}, expected {}",
            path.display(),
            metadata.uid(),
            expected_owner_uid
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(LocalStateError::message(format!(
            "local-state directory {} must not be group- or other-writable",
            path.display()
        )));
    }
    Ok(())
}

fn validate_state_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    maximum_bytes: usize,
    expected_owner_uid: u32,
) -> Result<(), LocalStateError> {
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(LocalStateError::message(format!(
            "local state {} is not a regular non-symbolic-link file",
            path.display()
        )));
    }
    if metadata.uid() != expected_owner_uid {
        return Err(LocalStateError::message(format!(
            "local state {} is owned by UID {}, expected {}",
            path.display(),
            metadata.uid(),
            expected_owner_uid
        )));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(LocalStateError::message(format!(
            "local state {} must not grant group or other permissions",
            path.display()
        )));
    }
    if metadata.len() > u64::try_from(maximum_bytes).unwrap_or(u64::MAX) {
        return Err(LocalStateError::message(format!(
            "local state {} exceeds its {}-byte limit",
            path.display(),
            maximum_bytes
        )));
    }
    Ok(())
}

fn create_temporary_file(
    parent: &Path,
    destination_name: Option<&OsStr>,
) -> Result<(PathBuf, File), LocalStateError> {
    let destination_name = destination_name.and_then(OsStr::to_str).unwrap_or("state");
    for _attempt in 0..16 {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".{destination_name}.tmp.{}.{}",
            std::process::id(),
            sequence
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|error| {
                    LocalStateError::io(
                        format!("failed to protect temporary local state {}", path.display()),
                        error,
                    )
                })?;
                return Ok((path, file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(LocalStateError::io(
                    format!(
                        "failed to create temporary local state in {}",
                        parent.display()
                    ),
                    error,
                ));
            }
        }
    }
    Err(LocalStateError::message(format!(
        "failed to allocate a unique temporary local-state file in {}",
        parent.display()
    )))
}

struct TemporaryStateFile {
    path: PathBuf,
    committed: bool,
}

impl TemporaryStateFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }
}

impl Drop for TemporaryStateFile {
    fn drop(&mut self) {
        if !self.committed {
            let _remove_result = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    use serde::{Deserialize, Serialize};

    use super::{TEMP_FILE_SEQUENCE, load_protected_json, open_state_file, store_protected_json};

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct State {
        schema_version: u32,
        value: String,
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "darkaegis-storage-test-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("test directory should be created");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("test directory permissions should be set");
            Self(path)
        }

        fn owner_uid(&self) -> u32 {
            fs::metadata(&self.0)
                .expect("test directory metadata should exist")
                .uid()
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _remove_result = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn protected_json_round_trip_is_mode_0600_and_atomically_replaceable() {
        let directory = TestDirectory::new();
        let path = directory.0.join("state.json");
        let first = State {
            schema_version: 1,
            value: "first".to_owned(),
        };
        store_protected_json(&path, &first, 4_096, directory.owner_uid())
            .expect("initial state should be stored");
        assert_eq!(
            fs::metadata(&path)
                .expect("state metadata should exist")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let second = State {
            schema_version: 1,
            value: "second".to_owned(),
        };
        store_protected_json(&path, &second, 4_096, directory.owner_uid())
            .expect("replacement state should be stored");
        let loaded = load_protected_json::<State>(&path, 4_096, directory.owner_uid())
            .expect("state should load");
        assert_eq!(loaded, Some(second));
        assert_eq!(
            fs::read_dir(&directory.0)
                .expect("test directory should remain readable")
                .count(),
            1
        );
    }

    #[test]
    fn protected_json_rejects_weak_permissions_and_symbolic_links() {
        let directory = TestDirectory::new();
        let path = directory.0.join("state.json");
        fs::write(&path, br#"{"schema_version":1,"value":"x"}"#)
            .expect("fixture should be written");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("fixture permissions should be set");
        let weak = load_protected_json::<State>(&path, 4_096, directory.owner_uid())
            .expect_err("weak state permissions must fail closed");
        assert!(weak.to_string().contains("group or other"));

        fs::remove_file(&path).expect("fixture should be removable");
        let target = directory.0.join("target.json");
        fs::write(&target, br#"{"schema_version":1,"value":"x"}"#)
            .expect("target should be written");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
            .expect("target permissions should be set");
        symlink(&target, &path).expect("symbolic link should be created");
        assert!(
            open_state_file(&path).is_err(),
            "the descriptor open must refuse a symlink even after a stale path check"
        );
        let linked = load_protected_json::<State>(&path, 4_096, directory.owner_uid())
            .expect_err("symbolic-link state must fail closed");
        assert!(linked.to_string().contains("regular non-symbolic-link"));
    }
}
