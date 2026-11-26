//! Selected original mutation candidates and exact canonical normalization.
use super::persistence_experiment::{
    MutationHealth, MutationRecord, MutationSource, MutationSourceGuard,
};
use darkaegis_common::config::PersistenceEvidenceConfig;
use darkaegis_events::*;
use std::{
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Native source candidate. Decoding/normalizing an equivalent value never
/// establishes original-source ownership or grants response permission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationCandidate {
    /// Original complete ring record, held privately by the agent runtime.
    pub record: MutationRecord,
    /// Pinned source selection label, not a later pathname lookup.
    pub selection: PathBuf,
    /// One exact filename instead of a directory's immediate children.
    pub file_selection: bool,
}
fn object(value: super::persistence_experiment::ObjectId) -> MutationObjectIdentity {
    MutationObjectIdentity {
        device_major: value.major,
        device_minor: value.minor,
        inode: value.inode,
    }
}
fn credentials(value: super::persistence_experiment::Credentials) -> MutationCredentials {
    MutationCredentials {
        uid: value.uid,
        gid: value.gid,
        effective_uid: value.effective_uid,
        effective_gid: value.effective_gid,
    }
}
impl MutationCandidate {
    /// Exact lookup key, never a PID-only or nearby-time lookup.
    pub fn key(&self) -> (u32, u64, u64) {
        (
            self.record.pid,
            self.record.process_birth_ns,
            self.record.exec_epoch,
        )
    }
    /// Normalize an original observation, retaining explicit missing-exec state.
    /// Source proof retention and fresh guard checks remain separate obligations.
    pub fn bind(
        &self,
        exec: Option<&ProcessExecEvent>,
        boot: &str,
        event_id: String,
    ) -> Result<FileMutationEvent, String> {
        let record = &self.record;
        record.validate()?;
        let execution = if let Some(exec) = exec {
            record.matches_exec(exec, boot)?;
            MutationExecutionBinding::Exact {
                event_id: exec.event_id.clone(),
            }
        } else {
            MutationExecutionBinding::Unavailable
        };
        let selection = FilePath::from_unix_bytes(self.selection.as_os_str().as_bytes().to_vec())
            .map_err(|e| e.to_string())?;
        let mut path = self.selection.as_os_str().as_bytes().to_vec();
        if !self.file_selection {
            path.push(b'/');
            path.extend_from_slice(&record.name);
        } else if self
            .selection
            .file_name()
            .is_none_or(|n| n.as_bytes() != record.name)
        {
            return Err("mutation selection/name mismatch".into());
        }
        let mutation = match record.operation {
            1 => FileMutationOperation::Write {
                bytes_written: u64::try_from(record.result).map_err(|_| "unsuccessful write")?,
            },
            2 => FileMutationOperation::Writev {
                bytes_written: u64::try_from(record.result).map_err(|_| "unsuccessful write")?,
            },
            3 => FileMutationOperation::IterWrite {
                bytes_written: u64::try_from(record.result).map_err(|_| "unsuccessful write")?,
            },
            4 if record.result == 0 => FileMutationOperation::Rename {
                flags: record.flags,
                previous: MutationPreviousEntry {
                    directory: object(record.previous_parent),
                    name: FilePath::from_unix_bytes(record.previous_name.clone())
                        .map_err(|e| e.to_string())?,
                },
            },
            5 => FileMutationOperation::Truncate {
                entry_size: u64::try_from(record.entry_size).map_err(|_| "negative entry size")?,
                resulting_size: u64::try_from(record.return_size)
                    .map_err(|_| "negative return size")?,
            },
            6 => FileMutationOperation::Unlink {
                entry_links: record.entry_links,
                completion_state: record.unlink_state,
            },
            _ => return Err("unqualified mutation operation/result".into()),
        };
        let now = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_nanos(),
        )
        .map_err(|_| "wall clock overflow")?;
        let event = FileMutationEvent {
            schema_version: EXACT_PROCESS_IDENTITY_SCHEMA_VERSION,
            event_id,
            timestamp: EventTimestamp {
                observed_unix_ns: now,
                source_monotonic_ns: Some(record.completed_ns),
            },
            host: exec
                .map(|e| e.host.clone())
                .unwrap_or_else(|| HostIdentity {
                    host_id: None,
                    boot_session_id: boot.into(),
                    operating_system: OperatingSystem::Linux,
                }),
            process: ProcessIdentity {
                pid: record.pid,
                start_time_monotonic_ns: Some(record.process_birth_ns),
                generation_domain: ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1,
            },
            thread_id: record.tid,
            thread_birth_monotonic_ns: record.thread_birth_ns,
            execution_epoch: record.exec_epoch,
            executable_file: object(record.image),
            cgroup_id: record.cgroup_id,
            namespaces: MutationNamespaces {
                mount: record.mount_namespace,
                pid_for_children: record.pid_namespace,
                user: record.user_namespace,
            },
            execution,
            selection,
            selection_kind: if self.file_selection {
                MutationSelectionKind::File
            } else {
                MutationSelectionKind::Directory
            },
            path: FilePath::from_unix_bytes(path).map_err(|e| e.to_string())?,
            directory: object(record.parent),
            file: object(record.file),
            mode: record.mode,
            entry_monotonic_ns: record.entry_ns,
            entry_credentials: credentials(record.entry_credentials),
            completion_credentials: credentials(record.completion_credentials),
            mutation,
        };
        Event::FileMutation(event.clone())
            .validate()
            .map_err(|e| e.to_string())?;
        Ok(event)
    }
}

/// Optional native collector; never a permission hook and never an export dependency.
pub struct PersistenceCollector {
    source: MutationSource,
}
impl PersistenceCollector {
    /// Attach a separately opted-in, explicit selection with all capability checks.
    pub fn attach(config: &PersistenceEvidenceConfig) -> Result<Self, String> {
        if !config.enabled {
            return Err("persistence_source_disabled".into());
        }
        Ok(Self {
            source: MutationSource::attach_with_operations(
                &config.object_path,
                &config.cgroup_paths,
                &config.directories,
                &config.files,
                super::persistence_experiment::ExtraMutationOperations {
                    truncate: config.collect_truncate,
                    unlink: config.collect_unlink,
                },
            )?,
        })
    }
    /// Shared live lifetime/loss/scope guard for intent and dispatch checks.
    pub fn guard(&self) -> Arc<MutationSourceGuard> {
        self.source.guard()
    }
    /// Current source counters and pinned scope checks.
    pub fn health(&self) -> Result<MutationHealth, String> {
        self.source.health()
    }
    /// Receive the original native candidate, with the source's own selection mapping.
    pub async fn next_candidate(&mut self) -> Result<MutationCandidate, String> {
        let (record, _) = self.source.next().await?;
        let (selection, file_selection) = self.source.guard().selection(&record)?;
        Ok(MutationCandidate {
            record,
            selection,
            file_selection,
        })
    }
}

/// Startup lease for unchanged configured locations/object across cgroup recovery.
/// This is not observation or response proof; only a fresh attached guard is.
pub struct PersistenceSelectionLease {
    targets: super::persistence_experiment::PinnedMutationTargets,
    object: std::fs::File,
    object_path: PathBuf,
    object_stamp: (u64, u64, u64, i64, i64, i64, i64),
    namespaces: [u64; 3],
}
fn object_stamp(m: &std::fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn current_namespaces() -> Result<[u64; 3], String> {
    use std::os::unix::fs::MetadataExt;
    let read = |name: &str| {
        std::fs::metadata(format!("/proc/self/ns/{name}"))
            .map(|m| m.ino())
            .map_err(|e| e.to_string())
    };
    Ok([read("mnt")?, read("pid")?, read("user")?])
}
impl PersistenceSelectionLease {
    /// Freeze protected object identity and filesystem selections before any wait.
    pub fn open(config: &PersistenceEvidenceConfig) -> Result<Self, String> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if !config.enabled {
            return Err("persistence_source_disabled".into());
        }
        let object = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&config.object_path)
            .map_err(|e| e.to_string())?;
        let m = object.metadata().map_err(|e| e.to_string())?;
        if !m.is_file()
            || m.uid() != 0
            || m.mode() & 0o022 != 0
            || m.len() > 16 * 1024 * 1024
            || std::fs::canonicalize(&config.object_path).map_err(|e| e.to_string())?
                != config.object_path
        {
            return Err("unprotected mutation object".into());
        }
        Ok(Self {
            targets: super::persistence_experiment::PinnedMutationTargets::open(
                &config.directories,
                &config.files,
            )?,
            object,
            object_path: config.object_path.clone(),
            object_stamp: object_stamp(&m),
            namespaces: current_namespaces()?,
        })
    }
    /// Any changed selected parent, source object or namespace requires explicit restart.
    pub fn current(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.targets.current()
            && current_namespaces().is_ok_and(|n| n == self.namespaces)
            && self.object.metadata().is_ok_and(|m| {
                object_stamp(&m) == self.object_stamp && m.uid() == 0 && m.mode() & 0o022 == 0
            })
            && std::fs::symlink_metadata(&self.object_path)
                .is_ok_and(|m| m.is_file() && object_stamp(&m) == self.object_stamp)
            && std::fs::canonicalize(&self.object_path).is_ok_and(|p| p == self.object_path)
    }
    /// Check the fresh source still refers to the originally configured selections.
    pub fn matches(&self, guard: &MutationSourceGuard) -> bool {
        self.current() && self.targets.matches(guard)
    }
}
