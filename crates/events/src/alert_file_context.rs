//! Retained notification context. No operation-time execution or trust claim.
use crate::*;

/// Maximum retained ancestors in a filesystem finding.
pub const MAX_ALERT_FILE_ANCESTORS: usize = 4;

/// A canonical execution observed for the notification's exact process generation.
/// It does not prove which image or credentials performed the file operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertObservedExecution {
    /// Exact process generation, never a PID-only lookup.
    pub process: ProcessIdentity,
    /// Canonical execution citation.
    pub event_id: String,
    /// Execution observation and optional kernel clock.
    pub timestamp: EventTimestamp,
    /// Parent recorded by this execution, when known.
    pub parent: Option<ProcessIdentity>,
    /// Observed command label; it does not establish executable trust.
    pub command: String,
    /// UID/GID at execution, not credentials at the subsequent file operation.
    pub execution_user: UserIdentity,
    /// Main-image path with an independent canonical image citation.
    pub image: Option<AlertObservedImage>,
}

/// A path retained only from the same latest-execution image observation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertObservedImage {
    /// Canonical image citation.
    pub event_id: String,
    /// Lossless, untruncated image path.
    pub path: FilePath,
}

/// Explicit boundary of the bounded ancestry observation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertFileAncestryStatus {
    /// Exact Linux PID 1 with no parent was observed.
    RootObserved,
    /// Required process or execution was not retained.
    Unavailable,
    /// The latest parent exec cannot be ordered before the child's exec.
    OrderingUnavailable,
    /// The retained ancestor limit was reached.
    LimitReached,
    /// A repeated generation would form a cycle.
    CycleRefused,
}

/// Versioned filesystem evidence retained with a full alert across source expiry.
/// Notification-time observations confer no operation-time action authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertFileContext {
    /// Context schema, independently versioned from legacy alerts.
    pub schema_version: u32,
    /// Primary canonical file notification.
    pub trigger_event_id: String,
    /// Source boot; a generation cannot migrate between boots.
    pub boot_session_id: String,
    /// Exact notification actor generation, possibly with unavailable birth.
    pub process: ProcessIdentity,
    /// Original lossless destination path.
    pub path: FilePath,
    /// Original notification operation.
    pub operation: FileOperation,
    /// Device and inode as decimal strings to preserve browser integer precision.
    pub device_id: Option<String>,
    /// Inode observed through the event descriptor, when available.
    pub inode: Option<String>,
    /// Latest retained same-generation execution, with explicit observational meaning.
    pub observed_execution: Option<AlertObservedExecution>,
    /// Nearest first; each parent exec must precede its child's exec on the source clock.
    pub ancestry: Vec<AlertObservedExecution>,
    /// Why traversal ended; missingness is never a benign verdict.
    pub ancestry_status: AlertFileAncestryStatus,
}

impl AlertFileContext {
    /// Retain an original completed rename without inventing a file notification.
    /// Schema two is independently source-consented and not readable by schema-one consumers.
    pub fn from_completed_rename(event: &FileMutationEvent) -> Option<Self> {
        if Event::FileMutation(event.clone()).validate().is_err()
            || !matches!(event.mutation, FileMutationOperation::Rename { .. })
        {
            return None;
        }
        let major = u64::from(event.file.device_major);
        let minor = u64::from(event.file.device_minor);
        let device = ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
        Some(Self {
            schema_version: 2,
            trigger_event_id: event.event_id.clone(),
            boot_session_id: event.host.boot_session_id.clone(),
            process: event.process,
            path: event.path.clone(),
            operation: FileOperation::Renamed,
            device_id: Some(device.to_string()),
            inode: Some(event.file.inode.to_string()),
            observed_execution: None,
            ancestry: vec![],
            ancestry_status: AlertFileAncestryStatus::Unavailable,
        })
    }

    /// Capture portable target data without reading files or process state.
    pub fn from_notification(event: &FileActivityEvent) -> Self {
        let (device_id, inode) = match &event.platform {
            Some(FileActivityPlatformMetadata::Linux(m)) => (
                m.device_id.map(|v| v.to_string()),
                m.inode.map(|v| v.to_string()),
            ),
            _ => (None, None),
        };
        Self {
            schema_version: 1,
            trigger_event_id: event.event_id.clone(),
            boot_session_id: event.host.boot_session_id.clone(),
            process: event.process,
            path: event.path.clone(),
            operation: event.operation,
            device_id,
            inode,
            observed_execution: None,
            ancestry: Vec::new(),
            ancestry_status: AlertFileAncestryStatus::Unavailable,
        }
    }

    /// Strictly bounded, cited observations. This validates shape, not package authenticity.
    pub fn validate(&self) -> Result<(), AlertValidationError> {
        let bad = || {
            AlertValidationError::new(
                "file_context",
                "invalid or inconsistent notification context",
            )
        };
        let notification = self.schema_version == 1
            && matches!(
                self.operation,
                FileOperation::Created | FileOperation::ContentModified | FileOperation::Executed
            );
        let rename = self.schema_version == 2
            && self.operation == FileOperation::Renamed
            && self.trigger_event_id.starts_with("mutation:")
            && self.process.generation_domain
                == ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            && self.process.start_time_monotonic_ns.is_some_and(|n| n > 0)
            && self.device_id.is_some()
            && self
                .inode
                .as_deref()
                .is_some_and(|n| n.parse::<u64>().is_ok_and(|n| n > 0));
        if !(notification || rename)
            || self.process.pid == 0
            || self.process.start_time_monotonic_ns == Some(0)
            || self.path.validate().is_err()
            || self.ancestry.len() > MAX_ALERT_FILE_ANCESTORS
        {
            return Err(bad());
        }
        if rename {
            let parts = self.trigger_event_id.split(':').collect::<Vec<_>>();
            if parts.len() != 6
                || parts[1] != self.boot_session_id
                || parts[3] != self.process.pid.to_string()
                || parts[2]
                    .parse::<u64>()
                    .ok()
                    .is_none_or(|t| t < self.process.start_time_monotonic_ns.unwrap_or(u64::MAX))
                || parts[4].parse::<u32>().ok().is_none_or(|n| n == 0)
                || parts[5].parse::<u64>().ok().is_none_or(|n| n == 0)
            {
                return Err(bad());
            }
        }
        validate_alert_event_identifier("file_context.trigger_event_id", &self.trigger_event_id)?;
        validate_alert_event_identifier("file_context.boot_session_id", &self.boot_session_id)?;
        for value in [&self.device_id, &self.inode].into_iter().flatten() {
            if value.parse::<u64>().ok().map(|v| v.to_string()).as_ref() != Some(value) {
                return Err(bad());
            }
        }
        if self.observed_execution.is_none() && !self.ancestry.is_empty() {
            return Err(bad());
        }

        let mut previous: Option<&AlertObservedExecution> = None;
        let mut seen = Vec::new();
        let mut image_bytes = 0;
        for execution in self.observed_execution.iter().chain(&self.ancestry) {
            if execution
                .process
                .start_time_monotonic_ns
                .is_none_or(|v| v == 0)
                || execution.process.pid == 0
                || execution.timestamp.observed_unix_ns == 0
                || seen.contains(&execution.process)
                || execution
                    .timestamp
                    .source_monotonic_ns
                    .zip(execution.process.start_time_monotonic_ns)
                    .is_some_and(|(exec, start)| exec < start)
            {
                return Err(bad());
            }
            validate_alert_event_identifier(
                "file_context.execution.event_id",
                &execution.event_id,
            )?;
            validate_text("file_context.execution.command", &execution.command, 256)?;
            for value in std::iter::once(&execution.execution_user.user_id)
                .chain(execution.execution_user.primary_group_id.iter())
            {
                if value.len() > 32
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(bad());
                }
            }
            if let Some(child) = previous {
                if child.parent != Some(execution.process)
                    || child
                        .timestamp
                        .source_monotonic_ns
                        .zip(execution.timestamp.source_monotonic_ns)
                        .is_none_or(|(child, parent)| parent >= child)
                {
                    return Err(bad());
                }
            } else if execution.process != self.process {
                return Err(bad());
            }
            if let Some(image) = &execution.image {
                validate_alert_event_identifier(
                    "file_context.execution.image.event_id",
                    &image.event_id,
                )?;
                if image.path.validate().is_err() {
                    return Err(bad());
                }
                image_bytes += match &image.path {
                    FilePath::UnixBytes { value, .. } => value.len(),
                    FilePath::WindowsUtf16 { value, .. } => value.len() * 2,
                };
                if image_bytes > 2048 {
                    return Err(bad());
                }
            }
            seen.push(execution.process);
            previous = Some(execution);
        }
        if self.ancestry_status == AlertFileAncestryStatus::RootObserved
            && previous.is_none_or(|p| p.process.pid != 1 || p.parent.is_some())
        {
            return Err(bad());
        }
        Ok(())
    }
}
