//! Completed selected file mutations. Observations alone grant no authority.
use super::interpreter_activity::{decimal, timestamp_wire};
use super::*;

/// Exact kernel filesystem object; no content, durability or pathname claim.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationObjectIdentity {
    /// Kernel filesystem device major.
    pub device_major: u32,
    /// Kernel filesystem device minor.
    pub device_minor: u32,
    /// Exact inode as decimal text.
    #[serde(with = "decimal")]
    pub inode: u64,
}
impl MutationObjectIdentity {
    fn valid(self) -> bool {
        self.inode > 0 && self.device_major <= 0xfff && self.device_minor <= 0xfffff
    }
}

/// Current-thread credentials at one hook observation, in the source namespace.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationCredentials {
    /// Real Linux user ID.
    pub uid: u32,
    /// Real Linux group ID.
    pub gid: u32,
    /// Effective Linux user ID.
    pub effective_uid: u32,
    /// Effective Linux group ID.
    pub effective_gid: u32,
}

/// Namespace domain at both operation observations; names are never inferred.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationNamespaces {
    /// Mount namespace inode.
    #[serde(with = "decimal")]
    pub mount: u64,
    /// PID-for-children namespace inode, conservatively checked against the owner.
    #[serde(with = "decimal")]
    pub pid_for_children: u64,
    /// Credential user namespace inode.
    #[serde(with = "decimal")]
    pub user: u64,
}

/// Explicit administrator selection represented by a held directory descriptor.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MutationSelectionKind {
    /// Immediate regular-file children of one selected directory, never recursive.
    Directory,
    /// One basename within a pinned parent directory, including atomic replacement.
    File,
}

/// Rename source entry; the source's full path was not captured and is not invented.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationPreviousEntry {
    /// Original directory object.
    pub directory: MutationObjectIdentity,
    /// Original raw Unix basename, explicitly relative.
    pub name: FilePath,
}

/// Supported VFS completion contracts; none proves immutable bytes or activation.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileMutationOperation {
    /// Positive vfs_write return, including pwrite callers.
    Write {
        /// Actual positive return count, not requested bytes or file size.
        #[serde(with = "decimal")]
        bytes_written: u64,
    },
    /// Positive vfs_writev return, including pwritev callers.
    Writev {
        /// Actual positive return count.
        #[serde(with = "decimal")]
        bytes_written: u64,
    },
    /// Observed iter-write; not yet positively qualified for automatic response.
    IterWrite {
        /// Actual positive return count.
        #[serde(with = "decimal")]
        bytes_written: u64,
    },
    /// A successful selected size change; samples do not establish exclusive access.
    Truncate {
        /// Inode size sampled at entry, in bytes.
        #[serde(with = "decimal")]
        entry_size: u64,
        /// Requested and successful-return observed length, in bytes.
        #[serde(with = "decimal")]
        resulting_size: u64,
    },
    /// Successful removal of this regular-file directory entry, not data erasure.
    Unlink {
        /// Link count sampled before removal; other links/open handles can survive.
        entry_links: u32,
        /// Completion state bits: negative dentry=1, unhashed dentry=2.
        completion_state: u32,
    },
    /// A successful ordinary or no-replace installation of this regular-file object.
    Rename {
        /// Zero for ordinary/replace, one for no-replace; other forms are excluded.
        flags: u32,
        /// Captured source object/name, without a fabricated source pathname.
        previous: MutationPreviousEntry,
    },
}
impl FileMutationOperation {
    /// Whether this operation has positive real-kernel qualification receipts.
    /// This does not establish original source ownership or policy eligibility.
    /// Size-change/removal permission is separate from write/rename permission.
    pub fn is_file_tampering(&self) -> bool {
        matches!(self, Self::Truncate { .. } | Self::Unlink { .. })
    }
    /// Supported completed-operation contract; policy permission and native proof remain separate.
    pub fn response_operation_qualified(&self) -> bool {
        !matches!(self, Self::IterWrite { .. })
    }
}

/// Independent canonical execution association, separate from native attribution.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum MutationExecutionBinding {
    /// Same boot, exact birth/epoch/image/cgroup and ordered independent exec.
    Exact {
        /// Original independently published canonical exec identifier.
        event_id: String,
    },
    /// Useful raw observation retained without guessing execution ancestry.
    Unavailable,
}

/// Metadata-only completed mutation in an explicitly selected filesystem scope.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileMutationEvent {
    /// Exact process-domain schema; currently 5.
    pub schema_version: u32,
    /// Unique source identifier with original boot, completion clock and actor.
    pub event_id: String,
    /// Delivery wall time and kernel completion monotonic time.
    #[serde(with = "timestamp_wire")]
    pub timestamp: EventTimestamp,
    /// Original host and boot domain.
    pub host: HostIdentity,
    /// Exact kernel thread-group birth.
    pub process: ProcessIdentity,
    /// Calling host thread ID.
    pub thread_id: u32,
    /// Exact calling-thread birth as decimal text.
    #[serde(with = "decimal")]
    pub thread_birth_monotonic_ns: u64,
    /// Kernel execution epoch at both observations.
    #[serde(with = "decimal")]
    pub execution_epoch: u64,
    /// Installed main-image object at both observations; no basename trust.
    pub executable_file: MutationObjectIdentity,
    /// Exact cgroup-v2 object at both observations.
    #[serde(with = "decimal")]
    pub cgroup_id: u64,
    /// Source-owner namespace domain at both observations.
    pub namespaces: MutationNamespaces,
    /// Independent execution association; missing association never erases evidence.
    pub execution: MutationExecutionBinding,
    /// The configured selection label, separate from the resolved object's identity.
    pub selection: FilePath,
    /// A directory's immediate children or one exact filename.
    pub selection_kind: MutationSelectionKind,
    /// Selected-directory label joined to the actual raw kernel basename.
    /// It is not a captured syscall operand or uninterrupted pathname proof.
    pub path: FilePath,
    /// Actual selected parent directory object.
    pub directory: MutationObjectIdentity,
    /// Actual modified/installed file object.
    pub file: MutationObjectIdentity,
    /// Entry-observed regular-file type and permission bits.
    pub mode: u32,
    /// Entry hook clock, distinct from completion.
    #[serde(with = "decimal")]
    pub entry_monotonic_ns: u64,
    /// Separately timed entry credentials.
    pub entry_credentials: MutationCredentials,
    /// Separately timed completion credentials, not a claimed privilege transition.
    pub completion_credentials: MutationCredentials,
    /// Successful supported operation and its return contract.
    pub mutation: FileMutationOperation,
}
impl FileMutationEvent {
    /// Concise readable operation, destination and captured calling-thread identity.
    pub fn summary(&self) -> String {
        let operation = match self.mutation {
            FileMutationOperation::Write { .. } | FileMutationOperation::Writev { .. } => {
                "File write completed"
            }
            FileMutationOperation::IterWrite { .. } => "Iter-write observed",
            FileMutationOperation::Rename { .. } => "Rename completed",
            FileMutationOperation::Truncate { .. } => "File size changed",
            FileMutationOperation::Unlink { .. } => "File entry removed",
        };
        let c = self.completion_credentials;
        let effective = if c.uid != c.effective_uid || c.gid != c.effective_gid {
            format!(
                " · effective UID {} GID {}",
                c.effective_uid, c.effective_gid
            )
        } else {
            String::new()
        };
        let detail = match self.mutation {
            FileMutationOperation::Truncate {
                entry_size,
                resulting_size,
            } => format!(" · {entry_size} → {resulting_size} bytes"),
            FileMutationOperation::Unlink { entry_links, .. } => {
                format!(" · {entry_links} links observed before removal")
            }
            _ => String::new(),
        };
        format!(
            "{operation} · {}{detail} · UID {} GID {}{effective}",
            self.path.escaped_display(),
            c.uid,
            c.gid
        )
    }
    /// Exact canonical exec citation when independently associated.
    pub fn exec_event_id(&self) -> Option<&str> {
        match &self.execution {
            MutationExecutionBinding::Exact { event_id } => Some(event_id),
            _ => None,
        }
    }
    /// Clear investigation boundary, independent of a later policy decision.
    pub fn limitation(&self) -> &'static str {
        if self.exec_event_id().is_none() {
            "Independent execution proof unavailable; automatic response cannot use this observation."
        } else if matches!(self.mutation, FileMutationOperation::Unlink { .. }) {
            "Entry removal completed before any response. Other hard links or open handles may retain the data; erasure and malicious intent are not established."
        } else {
            "The change completed before any response. Activation, durable contents and malicious intent are not established."
        }
    }
    pub(super) fn validate(&self) -> Result<(), EventValidationError> {
        let fail = |s| EventValidationError::new("file_mutation", s);
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        validate_process_identity("process", &self.process)?;
        let birth = self.process.start_time_monotonic_ns.unwrap_or(0);
        let end = self.timestamp.source_monotonic_ns.unwrap_or(0);
        if self.schema_version != EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
            || self.host.operating_system != OperatingSystem::Linux
            || self.process.generation_domain
                != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            || !valid_boot_session_id(&self.host.boot_session_id)
            || self.timestamp.observed_unix_ns == 0
            || birth == 0
            || self.thread_id == 0
            || self.thread_id > i32::MAX as u32
            || self.thread_birth_monotonic_ns < birth
            || (self.thread_id == self.process.pid && self.thread_birth_monotonic_ns != birth)
            || self.entry_monotonic_ns < self.thread_birth_monotonic_ns
            || end < self.entry_monotonic_ns
            || self.execution_epoch == 0
            || self.cgroup_id == 0
            || [
                self.namespaces.mount,
                self.namespaces.pid_for_children,
                self.namespaces.user,
            ]
            .contains(&0)
            || ![self.executable_file, self.directory, self.file]
                .into_iter()
                .all(MutationObjectIdentity::valid)
            || self.mode & 0o170000 != 0o100000
            || self.mode & !0xffff != 0
        {
            return Err(fail(
                "requires exact Linux actor, namespace, object and successful-operation clocks",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        if let Some(id) = &self.host.host_id {
            validate_event_identifier("host.host_id", id)?;
        }
        let parts = self.event_id.split(':').collect::<Vec<_>>();
        if parts.len() != 6
            || parts[0] != "mutation"
            || parts[1] != self.host.boot_session_id
            || parts[2] != end.to_string()
            || parts[3] != self.process.pid.to_string()
            || parts[4].parse::<u32>().ok().filter(|p| *p > 0).is_none()
            || parts[5].parse::<u64>().ok().filter(|p| *p > 0).is_none()
        {
            return Err(fail(
                "source identifier must match boot, completion and actor",
            ));
        }
        if let Some(id) = self.exec_event_id() {
            validate_event_identifier("execution.event_id", id)?;
            let parts = id.split(':').collect::<Vec<_>>();
            if parts.len() != 5
                || parts[0] != "exec"
                || parts[1] != self.host.boot_session_id
                || parts[3] != self.process.pid.to_string()
                || parts[2]
                    .parse::<u64>()
                    .ok()
                    .is_none_or(|t| t <= birth || t >= self.entry_monotonic_ns)
            {
                return Err(fail(
                    "independent exec citation must match actor, boot and operation order",
                ));
            }
        }
        let selection = absolute(&self.selection)?;
        let path = absolute(&self.path)?;
        let split = path
            .iter()
            .rposition(|b| *b == b'/')
            .ok_or_else(|| fail("file basename missing"))?;
        let (parent, name) = (&path[..split], &path[split + 1..]);
        if name.is_empty()
            || name.len() > 255
            || match self.selection_kind {
                MutationSelectionKind::File => path != selection,
                MutationSelectionKind::Directory => parent != selection,
            }
        {
            return Err(fail(
                "destination must be the exact selected file or immediate directory child",
            ));
        }
        match &self.mutation {
            FileMutationOperation::Write { bytes_written }
            | FileMutationOperation::Writev { bytes_written }
            | FileMutationOperation::IterWrite { bytes_written } => {
                if *bytes_written == 0 || *bytes_written > i64::MAX as u64 {
                    return Err(fail("write requires actual positive signed return count"));
                }
            }
            FileMutationOperation::Truncate {
                entry_size,
                resulting_size,
            } => {
                if *entry_size > i64::MAX as u64
                    || *resulting_size > i64::MAX as u64
                    || entry_size == resulting_size
                {
                    return Err(fail(
                        "size change requires distinct nonnegative signed sizes",
                    ));
                }
            }
            FileMutationOperation::Unlink {
                entry_links,
                completion_state,
            } => {
                if *entry_links == 0 || !(1..=3).contains(completion_state) {
                    return Err(fail(
                        "entry removal requires original links and qualified completion state",
                    ));
                }
            }
            FileMutationOperation::Rename { flags, previous } => {
                previous.name.validate()?;
                if *flags > 1
                    || !previous.directory.valid()
                    || !matches!(&previous.name,FilePath::UnixBytes{kind:FilePathKind::Relative,value}
                    if !value.is_empty() && value.len()<=255 && value!=b"." && value!=b".." && !value.contains(&b'/'))
                {
                    return Err(fail(
                        "rename requires supported flags and original directory/basename",
                    ));
                }
            }
        }
        Ok(())
    }
}
fn absolute(p: &FilePath) -> Result<&[u8], EventValidationError> {
    p.validate()?;
    match p {
        FilePath::UnixBytes {
            kind: FilePathKind::Absolute,
            value,
        } if value.len() > 1
            && value
                .split(|b| *b == b'/')
                .skip(1)
                .all(|s| !s.is_empty() && s != b"." && s != b"..") =>
        {
            Ok(value)
        }
        _ => Err(EventValidationError::new(
            "file_mutation",
            "selected labels must be normalized absolute Unix paths",
        )),
    }
}
