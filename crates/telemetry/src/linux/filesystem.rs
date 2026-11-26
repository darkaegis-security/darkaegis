//! Linux fanotify records normalized into canonical filesystem events.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use darkaegis_events::{
    EVENT_SCHEMA_VERSION, Event, EventTimestamp, ExecutableProcessLaunchImports,
    ExecutableSizeClass, FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION, FileActivityEvent,
    FileActivityPlatformMetadata, FileObjectType, FileOperation, FilePath, HostIdentity,
    LinuxFileActivityMetadata, LinuxKernelExecProof, OperatingSystem, ProcessExecEvent,
    ProcessIdentity, ProcessPlatformMetadata,
};
use darkaegis_linux_fanotify::{
    AttributeEvent, CloseWriteEvent, CreateEvent, FanotifyAttributeWatcher,
    FanotifyCloseWriteWatcher, FanotifyCreateWatcher, FanotifyEvent, FanotifyOpenExecWatcher,
    OpenExecEvent, ProcessAttribution, ProcessIdentityPin,
    process_generation_precision_ns as process_clock_tick_ns,
};
use tokio::io::unix::AsyncFd;

use super::{CurrentExecEvent, ExecSourceCollectorHealth};
use super::{LinuxEventNormalizer, LinuxProcessEventSource, current_unix_time_ns};

const LINUX_MODE_TYPE_MASK: u32 = 0o170_000;
const LINUX_MODE_REGULAR: u32 = 0o100_000;
const LINUX_MODE_DIRECTORY: u32 = 0o040_000;
const LINUX_MODE_SYMLINK: u32 = 0o120_000;
const LINUX_EXECUTABLE_BITS: u32 = 0o111;
const MAX_SCOPE_ROOTS: usize = 128;
const MAX_ADDITIONAL_POLICY_ROOTS: usize = 64;
const MAX_PENDING_EXEC_CORRELATIONS: usize = 4_096;
// Retaining one PIDFD per candidate makes this a separate, smaller budget.
const MAX_IDENTITY_PINNED_CANDIDATES: usize = 64;
const EXEC_CORRELATION_WINDOW: Duration = Duration::from_secs(2);
const MAX_WITNESS_WINDOW_FILES: usize = 64;
const MAX_WITNESS_WINDOW_SUCCESSES: usize = 256;
const SUCCESS_WITNESS_CLOCK_TOLERANCE_NS: u64 = 10_000_000;

/// High-value Linux close-write category selected by path policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxFilesystemEventCategory {
    /// General system configuration under `/etc` not owned by a narrower rule.
    SystemConfiguration,
    /// Systemd service-unit configuration.
    ServiceUnit,
    /// Cron and anacron task configuration.
    ScheduledTask,
    /// SSH client or server configuration other than authorization files.
    SshConfiguration,
    /// A user's SSH authorized-key file.
    AuthorizedKeys,
    /// Sudo policy configuration.
    Sudoers,
    /// Login or interactive shell startup configuration.
    ShellStartup,
    /// Executable locations normally administered with elevated privilege.
    PrivilegedBinary,
    /// An administrator-supplied path root.
    AdditionalPath,
}

/// Category-aware close-write policy applied before daemon handoff.
///
/// Narrow rules take precedence over general `/etc` collection. Consequently,
/// disabling `service_units` excludes those paths even while general system
/// configuration remains enabled. Explicit additional roots override category
/// exclusions because the administrator selected those paths directly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxFilesystemCapturePolicy {
    /// Collect general `/etc` writes not covered by a narrower category.
    pub system_configuration: bool,
    /// Collect systemd service-unit writes.
    pub service_units: bool,
    /// Collect cron and anacron configuration writes.
    pub scheduled_tasks: bool,
    /// Collect SSH configuration writes except authorized-key files.
    pub ssh_configuration: bool,
    /// Collect writes to user authorized-key files.
    pub authorized_keys: bool,
    /// Collect sudoers policy writes.
    pub sudoers: bool,
    /// Collect common shell startup-file writes.
    pub shell_startup: bool,
    /// Collect writes under privileged executable roots.
    pub privileged_binaries: bool,
    /// Additional exact path roots explicitly selected by the administrator.
    pub additional_roots: Vec<PathBuf>,
}

impl Default for LinuxFilesystemCapturePolicy {
    fn default() -> Self {
        Self {
            system_configuration: true,
            service_units: true,
            scheduled_tasks: true,
            ssh_configuration: true,
            authorized_keys: true,
            sudoers: true,
            shell_startup: true,
            privileged_binaries: true,
            additional_roots: Vec::new(),
        }
    }
}

impl LinuxFilesystemCapturePolicy {
    /// Returns the selected category for an observed path, if any.
    pub fn category_for_path(&self, path: &Path) -> Option<LinuxFilesystemEventCategory> {
        if self
            .additional_roots
            .iter()
            .any(|root| path.starts_with(root))
        {
            return Some(LinuxFilesystemEventCategory::AdditionalPath);
        }
        if is_service_unit_path(path) {
            return self
                .service_units
                .then_some(LinuxFilesystemEventCategory::ServiceUnit);
        }
        if is_scheduled_task_path(path) {
            return self
                .scheduled_tasks
                .then_some(LinuxFilesystemEventCategory::ScheduledTask);
        }
        if is_authorized_keys_path(path) {
            return self
                .authorized_keys
                .then_some(LinuxFilesystemEventCategory::AuthorizedKeys);
        }
        if is_ssh_configuration_path(path) {
            return self
                .ssh_configuration
                .then_some(LinuxFilesystemEventCategory::SshConfiguration);
        }
        if is_sudoers_path(path) {
            return self
                .sudoers
                .then_some(LinuxFilesystemEventCategory::Sudoers);
        }
        if is_shell_startup_path(path) {
            return self
                .shell_startup
                .then_some(LinuxFilesystemEventCategory::ShellStartup);
        }
        if is_privileged_binary_path(path) {
            return self
                .privileged_binaries
                .then_some(LinuxFilesystemEventCategory::PrivilegedBinary);
        }
        if path.starts_with("/etc") {
            return self
                .system_configuration
                .then_some(LinuxFilesystemEventCategory::SystemConfiguration);
        }
        None
    }

    fn validate(&mut self) -> Result<(), String> {
        if self.additional_roots.len() > MAX_ADDITIONAL_POLICY_ROOTS {
            return Err(format!(
                "filesystem policy accepts at most {MAX_ADDITIONAL_POLICY_ROOTS} additional roots"
            ));
        }
        for root in &self.additional_roots {
            validate_non_root_absolute_path(root)?;
        }
        self.additional_roots.sort();
        self.additional_roots.dedup();
        if !self.any_enabled() {
            return Err("filesystem close-write policy has no enabled category or path".to_owned());
        }
        Ok(())
    }

    fn any_enabled(&self) -> bool {
        self.system_configuration
            || self.service_units
            || self.scheduled_tasks
            || self.ssh_configuration
            || self.authorized_keys
            || self.sudoers
            || self.shell_startup
            || self.privileged_binaries
            || !self.additional_roots.is_empty()
    }

    fn mount_anchors(&self) -> Vec<PathBuf> {
        let mut requested = Vec::new();
        if self.system_configuration
            || self.service_units
            || self.scheduled_tasks
            || self.ssh_configuration
            || self.sudoers
            || self.shell_startup
        {
            requested.push(PathBuf::from("/etc"));
        }
        if self.service_units || self.privileged_binaries {
            requested.push(PathBuf::from("/usr"));
        }
        if self.service_units {
            requested.push(PathBuf::from("/run"));
            // A parent mount mark does not cross a separately mounted unit
            // directory. Include the selected unit roots themselves as well.
            requested.extend(
                [
                    "/etc/systemd/system",
                    "/run/systemd/system",
                    "/usr/lib/systemd/system",
                    "/lib/systemd/system",
                ]
                .into_iter()
                .map(PathBuf::from),
            );
        }
        if self.scheduled_tasks {
            requested.push(PathBuf::from("/var"));
        }
        if self.ssh_configuration || self.authorized_keys || self.shell_startup {
            requested.push(PathBuf::from("/root"));
            requested.push(PathBuf::from("/home"));
        }
        if self.privileged_binaries {
            requested.push(PathBuf::from("/bin"));
            requested.push(PathBuf::from("/sbin"));
            requested.push(PathBuf::from("/usr/local"));
        }
        requested.extend(self.additional_roots.iter().cloned());

        let mut anchors = requested
            .into_iter()
            .filter_map(nearest_existing_ancestor)
            .collect::<Vec<_>>();
        anchors.sort();
        anchors.dedup();
        anchors
    }
}

/// Cumulative loss notifications emitted by the fanotify collection boundary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FilesystemCollectorHealth {
    /// Kernel queue-overflow notifications observed by this source.
    ///
    /// One notification means one or more records were lost; it is not a count
    /// of the discarded operations because fanotify does not supply that count.
    pub kernel_queue_overflows: u64,
    /// Event descriptors whose exact paths or metadata could not be resolved.
    pub path_resolution_losses: u64,
    /// Selected events that could not be tied to a PIDFD-validated process generation.
    pub attribution_losses: u64,
    /// Selected losses with no valid kernel-reported PID.
    pub attribution_missing_pid: u64,
    /// Selected losses without the required event pidfd.
    pub attribution_missing_pidfd: u64,
    /// Selected losses whose stable generation could not be verified.
    pub attribution_generation_unavailable: u64,
    /// Valid records discarded before handoff because their paths were outside scope.
    pub events_filtered: u64,
}

/// One validated canonical event plus the latest filesystem collector health.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedFilesystemEvent {
    event: Event,
    health: FilesystemCollectorHealth,
}

impl NormalizedFilesystemEvent {
    /// Consumes the boundary record and returns its event and loss counters.
    pub fn into_parts(self) -> (Event, FilesystemCollectorHealth) {
        (self.event, self.health)
    }
}

/// Standalone Linux close-write source whose public boundary is canonical.
///
/// It can either watch immediate children for narrow validation or mark the
/// mounts containing selected roots and filter resolved paths before handoff.
/// It remains separate from the daemon until the remaining Phase 8 operations
/// and resource bounds are implemented and validated.
pub struct LinuxFilesystemEventSource {
    watcher: AsyncFd<FanotifyCloseWriteWatcher>,
    normalizer: LinuxEventNormalizer,
    pending: VecDeque<NormalizedFilesystemEvent>,
    health: FilesystemCollectorHealth,
    next_sequence: u64,
    filter: FilesystemEventFilter,
}

enum FilesystemEventFilter {
    All,
    Roots(Vec<PathBuf>),
    Policy(LinuxFilesystemCapturePolicy),
}

impl FilesystemEventFilter {
    fn matches(&self, path: &[u8]) -> bool {
        let path = Path::new(OsStr::from_bytes(path));
        match self {
            Self::All => true,
            Self::Roots(roots) => roots.iter().any(|root| path.starts_with(root)),
            Self::Policy(policy) => policy.category_for_path(path).is_some(),
        }
    }
}

impl LinuxFilesystemEventSource {
    /// Attaches a PIDFD-reporting close-write watcher to one absolute directory.
    pub fn attach_close_write_directory(path: &Path) -> Result<Self, String> {
        let watcher = FanotifyCloseWriteWatcher::watch_directory(path)
            .map_err(|error| format!("failed to watch {}: {error}", path.display()))?;
        Self::new(watcher, FilesystemEventFilter::All)
    }

    /// Marks the mounts containing the selected roots and filters by path.
    ///
    /// Mount marking provides recursive coverage without a race while adding
    /// directory watches. Events outside `scope_roots` are counted and dropped
    /// before they can enter a daemon handoff queue.
    pub fn attach_scoped_close_write(scope_roots: Vec<PathBuf>) -> Result<Self, String> {
        let scope_roots = validate_scope_roots(scope_roots)?;
        let watcher = FanotifyCloseWriteWatcher::watch_mounts(&scope_roots)
            .map_err(|error| format!("failed to mark selected filesystem mounts: {error}"))?;
        Self::new(watcher, FilesystemEventFilter::Roots(scope_roots))
    }

    /// Applies category-aware path policy over recursively marked mounts.
    pub fn attach_policy(mut policy: LinuxFilesystemCapturePolicy) -> Result<Self, String> {
        policy.validate()?;
        let anchors = policy.mount_anchors();
        let watcher = FanotifyCloseWriteWatcher::watch_mounts(&anchors)
            .map_err(|error| format!("failed to mark policy filesystem mounts: {error}"))?;
        Self::new(watcher, FilesystemEventFilter::Policy(policy))
    }

    fn new(
        watcher: FanotifyCloseWriteWatcher,
        filter: FilesystemEventFilter,
    ) -> Result<Self, String> {
        let watcher = AsyncFd::new(watcher)
            .map_err(|error| format!("failed to poll fanotify descriptor: {error}"))?;
        Ok(Self {
            watcher,
            normalizer: LinuxEventNormalizer::for_current_host()?,
            pending: VecDeque::new(),
            health: FilesystemCollectorHealth::default(),
            next_sequence: 0,
            filter,
        })
    }

    /// Waits until one fully attributed canonical filesystem event is available.
    ///
    /// Loss notifications update [`Self::health`] and are skipped rather than
    /// converted into partial events. Malformed kernel records remain fatal.
    pub async fn next_event(&mut self) -> Result<NormalizedFilesystemEvent, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }

            let mut readiness = self
                .watcher
                .readable()
                .await
                .map_err(|error| format!("fanotify readiness failed: {error}"))?;
            let batch = match readiness.try_io(|watcher| watcher.get_ref().read_events()) {
                Ok(Ok(batch)) => batch,
                Ok(Err(error)) => return Err(format!("fanotify read failed: {error}")),
                Err(_) => continue,
            };
            self.normalize_batch(batch)?;
        }
    }

    /// Returns the current loss counters even if no later event carries them.
    pub const fn health(&self) -> FilesystemCollectorHealth {
        self.health
    }

    fn normalize_batch(&mut self, batch: Vec<FanotifyEvent>) -> Result<(), String> {
        for event in batch {
            match event {
                FanotifyEvent::FilteredCreation => {
                    return Err("unexpected filtered creation outside creation source".into());
                }
                FanotifyEvent::Accessed(_) => {
                    return Err("unexpected access record in another filesystem collector".into());
                }
                FanotifyEvent::CloseWrite(event) => {
                    let raw = RawCloseWriteEvent::from(event);
                    if !self.filter.matches(&raw.path) {
                        self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                        continue;
                    }
                    self.next_sequence = self
                        .next_sequence
                        .checked_add(1)
                        .ok_or_else(|| "filesystem event sequence exhausted".to_owned())?;
                    let event = self
                        .normalizer
                        .normalize_close_write(raw, self.next_sequence)?;
                    self.pending.push_back(NormalizedFilesystemEvent {
                        event,
                        health: self.health,
                    });
                }
                FanotifyEvent::Create(_) => {
                    return Err("close-write watcher returned a create event".to_owned());
                }
                FanotifyEvent::AttributeChanged(_) => {
                    return Err("close-write watcher returned an attribute event".to_owned());
                }
                FanotifyEvent::OpenExec(_) => {
                    return Err("close-write watcher returned an executable-open event".to_owned());
                }
                FanotifyEvent::QueueOverflow => {
                    self.health.kernel_queue_overflows =
                        self.health.kernel_queue_overflows.saturating_add(1);
                }
                FanotifyEvent::PathResolutionLost { .. } => {
                    self.health.path_resolution_losses =
                        self.health.path_resolution_losses.saturating_add(1);
                }
                FanotifyEvent::AttributionLost { path, reason, .. } => {
                    account_attribution_loss(
                        &mut self.health,
                        self.filter.matches(path.as_os_str().as_bytes()),
                        reason,
                    );
                }
            }
        }
        Ok(())
    }
}

/// Linux source for selected regular-file creation events.
///
/// It supports immediate-child validation and recursively marked filesystem
/// scope. Target file handles prove object identity before path and mode
/// filtering. Executable-file collection remains standalone; systemd unit
/// creation can be selected by the integrated daemon's existing service-unit
/// policy.
pub struct LinuxExecutableCreationSource {
    watcher: AsyncFd<FanotifyCreateWatcher>,
    normalizer: LinuxEventNormalizer,
    pending: VecDeque<NormalizedFilesystemEvent>,
    health: FilesystemCollectorHealth,
    next_sequence: u64,
    selection: CreationSelection,
}

enum CreationSelection {
    Executable { scope_root: Option<PathBuf> },
    SystemdServiceUnit,
}

impl LinuxExecutableCreationSource {
    /// Attaches a PIDFD and target-FID creation watcher to one directory.
    pub fn attach_directory(path: &Path) -> Result<Self, String> {
        let watcher = FanotifyCreateWatcher::watch_directory(path)
            .map_err(|error| format!("failed to watch {}: {error}", path.display()))?;
        Self::new(watcher, CreationSelection::Executable { scope_root: None })
    }

    /// Marks the containing filesystem and retains only events below `root`.
    pub fn attach_scoped_filesystem(root: &Path) -> Result<Self, String> {
        validate_non_root_absolute_path(root)?;
        let root = root
            .canonicalize()
            .map_err(|error| format!("failed to canonicalize {}: {error}", root.display()))?;
        if !root.is_dir() {
            return Err("executable-creation scope root must be a directory".to_owned());
        }
        let watcher = FanotifyCreateWatcher::watch_filesystem(&root).map_err(|error| {
            format!(
                "failed to mark filesystem containing {}: {error}",
                root.display()
            )
        })?;
        Self::new(
            watcher,
            CreationSelection::Executable {
                scope_root: Some(root),
            },
        )
    }

    /// Attaches a PIDFD and target-FID watcher for direct systemd service-unit
    /// file creation beneath one exact unit directory.
    pub fn attach_service_unit_directory(path: &Path) -> Result<Self, String> {
        let watcher = FanotifyCreateWatcher::watch_directory_with_suffix(path, b".service")
            .map_err(|error| format!("failed to watch {}: {error}", path.display()))?;
        Self::new(watcher, CreationSelection::SystemdServiceUnit)
    }

    fn new(watcher: FanotifyCreateWatcher, selection: CreationSelection) -> Result<Self, String> {
        let watcher = AsyncFd::new(watcher)
            .map_err(|error| format!("failed to poll fanotify create descriptor: {error}"))?;
        Ok(Self {
            watcher,
            normalizer: LinuxEventNormalizer::for_current_host()?,
            pending: VecDeque::new(),
            health: FilesystemCollectorHealth::default(),
            next_sequence: 0,
            selection,
        })
    }

    /// Waits for one fully attributed creation event selected by this source.
    pub async fn next_event(&mut self) -> Result<NormalizedFilesystemEvent, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }

            let mut readiness = self
                .watcher
                .readable()
                .await
                .map_err(|error| format!("fanotify create readiness failed: {error}"))?;
            let batch = match readiness.try_io(|watcher| watcher.get_ref().read_events()) {
                Ok(Ok(batch)) => batch,
                Ok(Err(error)) => return Err(format!("fanotify create read failed: {error}")),
                Err(_) => continue,
            };
            self.normalize_batch(batch)?;
        }
    }

    /// Returns cumulative loss and filtering counters.
    pub const fn health(&self) -> FilesystemCollectorHealth {
        self.health
    }

    fn normalize_batch(&mut self, batch: Vec<FanotifyEvent>) -> Result<(), String> {
        for event in batch {
            match event {
                FanotifyEvent::FilteredCreation => {
                    self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                }
                FanotifyEvent::Accessed(_) => {
                    return Err("unexpected access record in another filesystem collector".into());
                }
                FanotifyEvent::Create(event) => {
                    let raw = RawCreateEvent::from(event);
                    if !self.selected_creation(&raw) {
                        self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                        continue;
                    }
                    self.next_sequence = self
                        .next_sequence
                        .checked_add(1)
                        .ok_or_else(|| "filesystem create-event sequence exhausted".to_owned())?;
                    let event = self.normalizer.normalize_create(raw, self.next_sequence)?;
                    self.pending.push_back(NormalizedFilesystemEvent {
                        event,
                        health: self.health,
                    });
                }
                FanotifyEvent::CloseWrite(_) => {
                    return Err("create watcher returned a close-write event".to_owned());
                }
                FanotifyEvent::AttributeChanged(_) => {
                    return Err("create watcher returned an attribute event".to_owned());
                }
                FanotifyEvent::OpenExec(_) => {
                    return Err("create watcher returned an executable-open event".to_owned());
                }
                FanotifyEvent::QueueOverflow => {
                    self.health.kernel_queue_overflows =
                        self.health.kernel_queue_overflows.saturating_add(1);
                }
                FanotifyEvent::PathResolutionLost { .. } => {
                    self.health.path_resolution_losses =
                        self.health.path_resolution_losses.saturating_add(1);
                }
                FanotifyEvent::AttributionLost { path, reason, .. } => {
                    let selected = self.selected_path(path.as_os_str().as_bytes());
                    account_attribution_loss(&mut self.health, selected, reason);
                }
            }
        }
        Ok(())
    }

    fn selected_creation(&self, raw: &RawCreateEvent) -> bool {
        if raw.mode & LINUX_MODE_TYPE_MASK != LINUX_MODE_REGULAR {
            return false;
        }
        match &self.selection {
            CreationSelection::Executable { scope_root } => {
                matches_optional_scope(scope_root.as_deref(), &raw.path)
                    && raw.mode & LINUX_EXECUTABLE_BITS != 0
            }
            CreationSelection::SystemdServiceUnit => {
                let path = Path::new(OsStr::from_bytes(&raw.path));
                is_service_unit_file_path(path)
            }
        }
    }

    fn selected_path(&self, path: &[u8]) -> bool {
        match &self.selection {
            CreationSelection::Executable { scope_root } => {
                matches_optional_scope(scope_root.as_deref(), path)
            }
            CreationSelection::SystemdServiceUnit => {
                let path = Path::new(OsStr::from_bytes(path));
                is_service_unit_file_path(path)
            }
        }
    }
}

/// Standalone source for metadata changes that leave a regular file executable.
///
/// Fanotify supplies the final mode only. This source therefore emits a
/// canonical metadata-change event but does not claim the prior mode was
/// non-executable; proving that transition requires cached object state.
pub struct LinuxExecutableAttributeSource {
    watcher: AsyncFd<FanotifyAttributeWatcher>,
    normalizer: LinuxEventNormalizer,
    pending: VecDeque<NormalizedFilesystemEvent>,
    health: FilesystemCollectorHealth,
    next_sequence: u64,
    scope_root: PathBuf,
}

impl LinuxExecutableAttributeSource {
    /// Marks the containing filesystem and retains executable files below `root`.
    pub fn attach_scoped_filesystem(root: &Path) -> Result<Self, String> {
        validate_non_root_absolute_path(root)?;
        let root = root
            .canonicalize()
            .map_err(|error| format!("failed to canonicalize {}: {error}", root.display()))?;
        if !root.is_dir() {
            return Err("executable-attribute scope root must be a directory".to_owned());
        }
        let watcher = FanotifyAttributeWatcher::watch_filesystem(&root).map_err(|error| {
            format!(
                "failed to mark filesystem containing {}: {error}",
                root.display()
            )
        })?;
        let watcher = AsyncFd::new(watcher)
            .map_err(|error| format!("failed to poll fanotify attribute descriptor: {error}"))?;
        Ok(Self {
            watcher,
            normalizer: LinuxEventNormalizer::for_current_host()?,
            pending: VecDeque::new(),
            health: FilesystemCollectorHealth::default(),
            next_sequence: 0,
            scope_root: root,
        })
    }

    /// Waits for one attributed metadata change on an executable regular file.
    pub async fn next_event(&mut self) -> Result<NormalizedFilesystemEvent, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }

            let mut readiness = self
                .watcher
                .readable()
                .await
                .map_err(|error| format!("fanotify attribute readiness failed: {error}"))?;
            let batch = match readiness.try_io(|watcher| watcher.get_ref().read_events()) {
                Ok(Ok(batch)) => batch,
                Ok(Err(error)) => return Err(format!("fanotify attribute read failed: {error}")),
                Err(_) => continue,
            };
            self.normalize_batch(batch)?;
        }
    }

    /// Returns cumulative loss and filtering counters.
    pub const fn health(&self) -> FilesystemCollectorHealth {
        self.health
    }

    fn normalize_batch(&mut self, batch: Vec<FanotifyEvent>) -> Result<(), String> {
        for event in batch {
            match event {
                FanotifyEvent::FilteredCreation => {
                    return Err("unexpected filtered creation outside creation source".into());
                }
                FanotifyEvent::Accessed(_) => {
                    return Err("unexpected access record in another filesystem collector".into());
                }
                FanotifyEvent::AttributeChanged(event) => {
                    let raw = RawAttributeEvent::from(event);
                    if !matches_optional_scope(Some(&self.scope_root), &raw.path)
                        || raw.mode & LINUX_MODE_TYPE_MASK != LINUX_MODE_REGULAR
                        || raw.mode & LINUX_EXECUTABLE_BITS == 0
                    {
                        self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                        continue;
                    }
                    self.next_sequence = self.next_sequence.checked_add(1).ok_or_else(|| {
                        "filesystem attribute-event sequence exhausted".to_owned()
                    })?;
                    let event = self
                        .normalizer
                        .normalize_attribute(raw, self.next_sequence)?;
                    self.pending.push_back(NormalizedFilesystemEvent {
                        event,
                        health: self.health,
                    });
                }
                FanotifyEvent::CloseWrite(_) | FanotifyEvent::Create(_) => {
                    return Err("attribute watcher returned an unrelated event".to_owned());
                }
                FanotifyEvent::OpenExec(_) => {
                    return Err("attribute watcher returned an executable-open event".to_owned());
                }
                FanotifyEvent::QueueOverflow => {
                    self.health.kernel_queue_overflows =
                        self.health.kernel_queue_overflows.saturating_add(1);
                }
                FanotifyEvent::PathResolutionLost { .. } => {
                    self.health.path_resolution_losses =
                        self.health.path_resolution_losses.saturating_add(1);
                }
                FanotifyEvent::AttributionLost { path, reason, .. } => {
                    account_attribution_loss(
                        &mut self.health,
                        matches_optional_scope(Some(&self.scope_root), path.as_os_str().as_bytes()),
                        reason,
                    );
                }
            }
        }
        Ok(())
    }
}

/// Health for successful temporary-path execution correlation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TemporaryExecutionCollectorHealth {
    /// Fanotify collection, attribution, and pre-correlation filtering health.
    pub filesystem: FilesystemCollectorHealth,
    /// Process records rejected by the eBPF ring buffer.
    pub process_events_dropped: u64,
    /// Selected executable opens that expired without a matching successful exec.
    pub unconfirmed_candidates: u64,
    /// Selected candidates discarded because the bounded correlation queue filled.
    pub correlation_losses: u64,
}

/// One validated successful temporary execution plus current collector health.
#[derive(Clone, Debug)]
pub struct NormalizedTemporaryExecutionEvent {
    event: Event,
    health: TemporaryExecutionCollectorHealth,
    success_proof: Option<LinuxKernelExecProof>,
    origin_pin: Option<Arc<ProcessIdentityPin>>,
}

impl NormalizedTemporaryExecutionEvent {
    /// Exact identity retained from the successful process-exec hook, if available.
    /// This is not evidence of the earlier `FAN_OPEN_EXEC` operation time.
    pub const fn success_proof(&self) -> Option<LinuxKernelExecProof> {
        self.success_proof
    }

    /// Compares this correlated file event with an independent successful-exec
    /// observation. This checks one pair only: a caller must separately refuse
    /// duplicate, ambiguous, late, and lossy cross-source correlations.
    pub fn matches_success_witness(&self, witness: &super::CurrentExecEvent) -> bool {
        let Event::FileActivity(file) = &self.event else {
            return false;
        };
        let Some(proof) = self.success_proof else {
            return false;
        };
        let Some(FileActivityPlatformMetadata::Linux(metadata)) = &file.platform else {
            return false;
        };
        let (Some(device), Some(inode), Some(source_time)) = (
            metadata.device_id,
            metadata.inode,
            file.timestamp.source_monotonic_ns,
        ) else {
            return false;
        };
        file.operation == FileOperation::Executed
            && file.process.pid == witness.pid
            && witness.pid == witness.tid
            && proof.task_start_monotonic_ns == witness.task_start_ns
            && proof.self_exec_id == witness.self_exec_id
            && proof.main_executable_file.is_none_or(|main| {
                main.inode == witness.inode
                    && main.device_major == witness.device_major
                    && main.device_minor == witness.device_minor
            })
            && inode == witness.inode
            && libc::major(device) == witness.device_major
            && libc::minor(device) == witness.device_minor
            && source_time.abs_diff(witness.timestamp_ns) <= SUCCESS_WITNESS_CLOCK_TOLERANCE_NS
            && self.health.process_events_dropped == 0
            && self.health.correlation_losses == 0
            && self.health.filesystem.kernel_queue_overflows == 0
            && self.health.filesystem.path_resolution_losses == 0
            && self.health.filesystem.attribution_losses == 0
    }

    /// Consumes the record and returns its canonical event and health snapshot.
    pub fn into_parts(self) -> (Event, TemporaryExecutionCollectorHealth) {
        (self.event, self.health)
    }
}

/// Matches a *complete, closed* collection window to separate success-hook
/// observations without assigning the fanotify open an operation timestamp.
///
/// The caller must prove both streams were active throughout the window and
/// that no later record can belong to it. The file-side process start is only
/// a procfs clock tick, so the caller must also exclude same-PID reuse within
/// that tick; this comparison cannot prove that condition itself. This is an
/// isolated matching gate, not a streaming collector or an ML-admitted
/// evidence contract. Missing, duplicate, ambiguous, oversized, and lossy
/// windows are refused in full.
pub fn match_closed_temporary_execution_window(
    files: &[NormalizedTemporaryExecutionEvent],
    witnesses: &[CurrentExecEvent],
    file_health: TemporaryExecutionCollectorHealth,
    witness_health: ExecSourceCollectorHealth,
) -> Result<Vec<CurrentExecEvent>, &'static str> {
    if files.is_empty() || files.len() > MAX_WITNESS_WINDOW_FILES {
        return Err("temporary execution window size is unsupported");
    }
    if witnesses.len() > MAX_WITNESS_WINDOW_SUCCESSES {
        return Err("success witness window parameters are unsupported");
    }
    // Procfs records the start tick, not a rounded nearest nanosecond value.
    // An exact kernel start outside this half-open tick is another generation.
    let clock_tick_ns =
        process_clock_tick_ns().map_err(|_| "process clock precision is unavailable")?;
    if !witness_health.is_clean() {
        return Err("success witness source reported loss");
    }
    if file_health.process_events_dropped != 0
        || file_health.correlation_losses != 0
        || file_health.filesystem.kernel_queue_overflows != 0
        || file_health.filesystem.path_resolution_losses != 0
        || file_health.filesystem.attribution_losses != 0
    {
        return Err("temporary execution source was not clean");
    }
    let mut matched = Vec::with_capacity(files.len());
    let mut consumed = vec![false; witnesses.len()];
    for file in files {
        let Event::FileActivity(event) = &file.event else {
            return Err("temporary execution window contains another event kind");
        };
        let Some(FileActivityPlatformMetadata::Linux(metadata)) = &event.platform else {
            return Err("temporary execution file identity is unavailable");
        };
        let (Some(device), Some(inode), Some(start), Some(source_time)) = (
            metadata.device_id,
            metadata.inode,
            event.process.start_time_monotonic_ns,
            event.timestamp.source_monotonic_ns,
        ) else {
            return Err("temporary execution file or generation is unavailable");
        };
        if event.operation != FileOperation::Executed
            || file.health.process_events_dropped != 0
            || file.health.correlation_losses != 0
            || file.health.filesystem.kernel_queue_overflows != 0
            || file.health.filesystem.path_resolution_losses != 0
            || file.health.filesystem.attribution_losses != 0
        {
            return Err("temporary execution source was not clean");
        }
        let candidates = witnesses
            .iter()
            .enumerate()
            .filter(|(_, witness)| {
                event.process.pid == witness.pid
                    && witness.pid == witness.tid
                    && start.checked_add(clock_tick_ns).is_some_and(|tick_end| {
                        witness.task_start_ns >= start && witness.task_start_ns < tick_end
                    })
                    && source_time.abs_diff(witness.timestamp_ns)
                        <= SUCCESS_WITNESS_CLOCK_TOLERANCE_NS
                    && inode == witness.inode
                    && libc::major(device) == witness.device_major
                    && libc::minor(device) == witness.device_minor
                    && file
                        .success_proof
                        .is_none_or(|_| file.matches_success_witness(witness))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let [index] = candidates.as_slice() else {
            return Err(if candidates.is_empty() {
                "temporary execution witness match is missing"
            } else {
                "temporary execution witness match is ambiguous"
            });
        };
        if consumed[*index] {
            return Err("success witness was matched to multiple file events");
        }
        consumed[*index] = true;
        matched.push(witnesses[*index]);
    }
    Ok(matched)
}

/// Variant of the isolated closed-window gate that also proves the original
/// fanotify process remained alive through the independent witness join.
/// A process that exited before closure is refused, even if its numeric PID
/// was reused within the same procfs clock tick. This still requires a caller
/// that proves a complete, closed window; it is not a streaming collector.
pub fn match_identity_pinned_closed_window(
    files: &[NormalizedTemporaryExecutionEvent],
    witnesses: &[CurrentExecEvent],
    file_health: TemporaryExecutionCollectorHealth,
    witness_health: ExecSourceCollectorHealth,
) -> Result<Vec<CurrentExecEvent>, &'static str> {
    let origin_live = || {
        files.iter().all(|file| {
            file.origin_pin
                .as_ref()
                .is_some_and(|pin| matches!(pin.is_live(), Ok(true)))
        })
    };
    if !origin_live() {
        return Err("temporary execution origin is unpinned or exited");
    }
    let matched =
        match_closed_temporary_execution_window(files, witnesses, file_health, witness_health)?;
    if !origin_live() {
        return Err("temporary execution origin exited during witness matching");
    }
    Ok(matched)
}

#[derive(Debug)]
struct PendingOpenExec {
    raw: RawOpenExecEvent,
    observed_at: Instant,
    identity_pin: Option<ProcessIdentityPin>,
}

#[derive(Debug, Eq, PartialEq)]
struct PendingSuccessfulExec {
    event: ProcessExecEvent,
    observed_at: Instant,
    feature_ambiguous: bool,
}

/// Correlates exact executable opens with post-success process-exec events.
///
/// `FAN_OPEN_EXEC` alone records intent and can precede a failed `execve`.
/// This source emits `executed` only after matching that candidate to the
/// existing `sched_process_exec` success signal for the same process
/// generation and command. Both pending sides are time- and count-bounded.
pub struct LinuxTemporaryExecutionSource {
    watcher: AsyncFd<FanotifyOpenExecWatcher>,
    process: TemporarySuccessSource,
    roots: Vec<PathBuf>,
    pending_candidates: VecDeque<PendingOpenExec>,
    pending_successes: VecDeque<PendingSuccessfulExec>,
    pending_events: VecDeque<NormalizedTemporaryExecutionEvent>,
    health: TemporaryExecutionCollectorHealth,
    next_sequence: u64,
    process_start_tolerance_ns: u64,
    pin_candidate_identity: bool,
}

enum TemporarySuccessSource {
    Independent(LinuxProcessEventSource),
    Shared(tokio::sync::broadcast::Receiver<(Event, u64)>),
}
impl TemporarySuccessSource {
    async fn next_event(&mut self) -> Result<(Event, u64), String> {
        match self {
            Self::Independent(source) => Ok(source.next_event().await?.into_parts()),
            Self::Shared(receiver) => receiver.recv().await.map_err(|error| {
                format!("shared temporary-execution success source lost: {error}")
            }),
        }
    }
}

impl LinuxTemporaryExecutionSource {
    /// Attaches process-success telemetry and recursively marks selected mounts.
    pub fn attach(object_path: &Path, roots: Vec<PathBuf>) -> Result<Self, String> {
        Self::attach_inner(Some(object_path), roots, false, None)
    }

    /// Isolated opt-in source retaining at most 64 candidate PIDFDs until the
    /// success join. This does not retain the pin after canonical publication.
    pub fn attach_identity_pinned(object_path: &Path, roots: Vec<PathBuf>) -> Result<Self, String> {
        Self::attach_inner(Some(object_path), roots, true, None)
    }

    /// Consume the daemon's one canonical success publisher. A lagged or
    /// closed bounded subscription stops attribution; no legacy hook fallback.
    pub fn attach_shared(
        roots: Vec<PathBuf>,
        successes: tokio::sync::broadcast::Receiver<(Event, u64)>,
    ) -> Result<Self, String> {
        Self::attach_inner(None, roots, false, Some(successes))
    }

    fn attach_inner(
        object_path: Option<&Path>,
        roots: Vec<PathBuf>,
        pin_candidate_identity: bool,
        successes: Option<tokio::sync::broadcast::Receiver<(Event, u64)>>,
    ) -> Result<Self, String> {
        let roots = canonicalize_execution_roots(roots)?;
        // Attach post-success process telemetry first. A startup gap can then
        // miss a candidate rather than retaining an open that can never be
        // confirmed as successful.
        let process = match successes {
            Some(receiver) => TemporarySuccessSource::Shared(receiver),
            None => TemporarySuccessSource::Independent(LinuxProcessEventSource::attach(
                object_path.ok_or("missing process object")?,
            )?),
        };
        let watcher = FanotifyOpenExecWatcher::watch_mounts(&roots)
            .map_err(|error| format!("failed to mark temporary execution mounts: {error}"))?;
        let watcher = AsyncFd::new(watcher).map_err(|error| {
            format!("failed to poll fanotify executable-open descriptor: {error}")
        })?;
        let process_start_tolerance_ns = if darkaegis_linux_fanotify::exact_process_birth_enabled()
        {
            0
        } else {
            process_clock_tick_ns()
                .and_then(|tick| {
                    tick.checked_mul(2).ok_or_else(|| {
                        std::io::Error::other("process clock-tick tolerance overflowed")
                    })
                })
                .map_err(|error| format!("failed to determine process clock precision: {error}"))?
        };
        Ok(Self {
            watcher,
            process,
            roots,
            pending_candidates: VecDeque::new(),
            pending_successes: VecDeque::new(),
            pending_events: VecDeque::new(),
            health: TemporaryExecutionCollectorHealth::default(),
            next_sequence: 0,
            process_start_tolerance_ns,
            pin_candidate_identity,
        })
    }

    /// Waits for one path-exact, post-success temporary execution event.
    pub async fn next_event(&mut self) -> Result<NormalizedTemporaryExecutionEvent, String> {
        loop {
            self.expire_pending(Instant::now());
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }

            tokio::select! {
                readiness = self.watcher.readable() => {
                    let mut readiness = readiness
                        .map_err(|error| format!("fanotify executable-open readiness failed: {error}"))?;
                    let batch = match readiness.try_io(|watcher| watcher.get_ref().read_events()) {
                        Ok(Ok(batch)) => batch,
                        Ok(Err(error)) => {
                            return Err(format!("fanotify executable-open read failed: {error}"));
                        }
                        Err(_) => continue,
                    };
                    self.handle_open_exec_batch(batch)?;
                }
                normalized = self.process.next_event() => {
                    let (event,dropped)=normalized?;
                    self.handle_process_event(event,dropped)?;
                }
            }
        }
    }

    /// Returns cumulative collection and correlation health.
    pub const fn health(&self) -> TemporaryExecutionCollectorHealth {
        self.health
    }

    fn handle_open_exec_batch(&mut self, batch: Vec<FanotifyEvent>) -> Result<(), String> {
        for event in batch {
            match event {
                FanotifyEvent::FilteredCreation => {
                    return Err("unexpected filtered creation outside creation source".into());
                }
                FanotifyEvent::Accessed(_) => {
                    return Err("unexpected access record in another filesystem collector".into());
                }
                FanotifyEvent::OpenExec(event) => {
                    if !self.roots.iter().any(|root| event.path().starts_with(root))
                        || event.mode() & LINUX_MODE_TYPE_MASK != LINUX_MODE_REGULAR
                    {
                        self.health.filesystem.events_filtered =
                            self.health.filesystem.events_filtered.saturating_add(1);
                        continue;
                    }
                    let raw = RawOpenExecEvent::from(&event);
                    self.accept_candidate(PendingOpenExec {
                        raw,
                        observed_at: Instant::now(),
                        identity_pin: if self.pin_candidate_identity {
                            event.into_identity_pin()
                        } else {
                            None
                        },
                    })?;
                }
                FanotifyEvent::CloseWrite(_)
                | FanotifyEvent::Create(_)
                | FanotifyEvent::AttributeChanged(_) => {
                    return Err("executable-open watcher returned an unrelated event".to_owned());
                }
                FanotifyEvent::QueueOverflow => {
                    self.health.filesystem.kernel_queue_overflows = self
                        .health
                        .filesystem
                        .kernel_queue_overflows
                        .saturating_add(1);
                }
                FanotifyEvent::PathResolutionLost { .. } => {
                    self.health.filesystem.path_resolution_losses = self
                        .health
                        .filesystem
                        .path_resolution_losses
                        .saturating_add(1);
                }
                FanotifyEvent::AttributionLost { path, reason, .. } => {
                    let selected = self.roots.iter().any(|root| path.starts_with(root));
                    account_attribution_loss(&mut self.health.filesystem, selected, reason);
                }
            }
        }
        Ok(())
    }

    fn handle_process_event(&mut self, event: Event, dropped: u64) -> Result<(), String> {
        self.health.process_events_dropped = dropped;
        match event {
            Event::ProcessExec(event) => self.accept_success(PendingSuccessfulExec {
                event,
                observed_at: Instant::now(),
                feature_ambiguous: false,
            }),
            Event::ProcessFork(_) | Event::ProcessExit(_) => Ok(()),
            Event::ExecutableImage(_)
            | Event::ProcessFault(_)
            | Event::PrivilegeChange(_)
            | Event::NetworkConnect(_)
            | Event::NetworkFlow(_)
            | Event::FileActivity(_)
            | Event::InterpreterActivity(_)
            | Event::IdentityContext(_)
            | Event::FileMutation(_)
            | Event::MemoryActivity(_)
            | Event::ProcessAccess(_) => {
                Err("process source returned an unrelated canonical event".to_owned())
            }
        }
    }

    fn accept_candidate(&mut self, candidate: PendingOpenExec) -> Result<(), String> {
        let matching_successes = self
            .pending_successes
            .iter()
            .filter(|success| {
                execution_records_match(&candidate, success, self.process_start_tolerance_ns)
            })
            .count();
        if matching_successes > 1 {
            for pending in &mut self.pending_successes {
                if execution_records_match(&candidate, pending, self.process_start_tolerance_ns) {
                    pending.feature_ambiguous = true;
                }
            }
        }
        if let Some(index) = self.pending_successes.iter().rposition(|success| {
            execution_records_match(&candidate, success, self.process_start_tolerance_ns)
        }) {
            let success = self
                .pending_successes
                .remove(index)
                .ok_or_else(|| "successful-exec correlation index disappeared".to_owned())?;
            let mut candidate = candidate;
            if matching_successes != 1 || success.feature_ambiguous {
                candidate.raw.size_bytes = None;
                candidate.raw.process_launch_imports = None;
            }
            self.emit_correlated(candidate, success.event)?;
            return Ok(());
        }
        let capacity = if self.pin_candidate_identity {
            MAX_IDENTITY_PINNED_CANDIDATES
        } else {
            MAX_PENDING_EXEC_CORRELATIONS
        };
        if self.pending_candidates.len() == capacity {
            self.pending_candidates.pop_front();
            self.health.correlation_losses = self.health.correlation_losses.saturating_add(1);
        }
        self.pending_candidates.push_back(candidate);
        Ok(())
    }

    fn accept_success(&mut self, success: PendingSuccessfulExec) -> Result<(), String> {
        let matching_candidates = self
            .pending_candidates
            .iter()
            .filter(|candidate| {
                execution_records_match(candidate, &success, self.process_start_tolerance_ns)
            })
            .count();
        if let Some(index) = self.pending_candidates.iter().rposition(|candidate| {
            execution_records_match(candidate, &success, self.process_start_tolerance_ns)
        }) {
            let candidate = self
                .pending_candidates
                .remove(index)
                .ok_or_else(|| "executable-open correlation index disappeared".to_owned())?;
            let mut candidate = candidate;
            if matching_candidates != 1 {
                candidate.raw.size_bytes = None;
                candidate.raw.process_launch_imports = None;
                for pending in &mut self.pending_candidates {
                    if execution_records_match(pending, &success, self.process_start_tolerance_ns) {
                        pending.raw.size_bytes = None;
                        pending.raw.process_launch_imports = None;
                    }
                }
            }
            self.emit_correlated(candidate, success.event)?;
            return Ok(());
        }
        if self.pending_successes.len() == MAX_PENDING_EXEC_CORRELATIONS {
            // Most successful execs are outside the selected temporary roots;
            // discarding an unmatched success is not by itself telemetry loss.
            self.pending_successes.pop_front();
        }
        self.pending_successes.push_back(success);
        Ok(())
    }

    fn emit_correlated(
        &mut self,
        mut candidate: PendingOpenExec,
        success: ProcessExecEvent,
    ) -> Result<(), String> {
        let success_proof = match success.platform.as_ref() {
            Some(ProcessPlatformMetadata::Linux(metadata)) => metadata.kernel_exec_proof,
            _ => None,
        };
        if let Some(main) = success_proof.and_then(|proof| proof.main_executable_file) {
            if main.inode != candidate.raw.inode
                || main.device_major != libc::major(candidate.raw.device)
                || main.device_minor != libc::minor(candidate.raw.device)
            {
                candidate.raw.size_bytes = None;
                candidate.raw.process_launch_imports = None;
            }
        }
        if self.health.process_events_dropped != 0
            || self.health.correlation_losses != 0
            || self.health.filesystem.kernel_queue_overflows != 0
            || self.health.filesystem.path_resolution_losses != 0
            || self.health.filesystem.attribution_losses != 0
        {
            candidate.raw.size_bytes = None;
            candidate.raw.process_launch_imports = None;
        }
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| "temporary execution sequence exhausted".to_owned())?;
        let event = normalize_temporary_execution(candidate.raw, success, self.next_sequence)?;
        self.pending_events
            .push_back(NormalizedTemporaryExecutionEvent {
                event,
                health: self.health,
                success_proof,
                origin_pin: candidate.identity_pin.map(Arc::new),
            });
        Ok(())
    }

    fn expire_pending(&mut self, now: Instant) {
        while self.pending_candidates.front().is_some_and(|candidate| {
            instant_distance(now, candidate.observed_at) > EXEC_CORRELATION_WINDOW
        }) {
            self.pending_candidates.pop_front();
            self.health.unconfirmed_candidates =
                self.health.unconfirmed_candidates.saturating_add(1);
        }
        while self.pending_successes.front().is_some_and(|success| {
            instant_distance(now, success.observed_at) > EXEC_CORRELATION_WINDOW
        }) {
            self.pending_successes.pop_front();
        }
    }
}

fn canonicalize_execution_roots(roots: Vec<PathBuf>) -> Result<Vec<PathBuf>, String> {
    let roots = validate_scope_roots(roots)?;
    let mut canonical = roots
        .into_iter()
        .map(|root| {
            root.canonicalize()
                .map_err(|error| format!("failed to canonicalize {}: {error}", root.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for root in &canonical {
        validate_non_root_absolute_path(root)?;
        if !root.is_dir() {
            return Err(format!(
                "temporary execution root is not a directory: {}",
                root.display()
            ));
        }
    }
    canonical.sort();
    canonical.dedup();
    Ok(canonical)
}

fn execution_records_match(
    candidate: &PendingOpenExec,
    success: &PendingSuccessfulExec,
    start_tolerance_ns: u64,
) -> bool {
    candidate
        .identity_pin
        .as_ref()
        .is_none_or(|pin| pin.is_live().unwrap_or(false))
        && candidate.raw.process.pid == success.event.process.pid
        && success
            .event
            .process
            .start_time_monotonic_ns
            .is_some_and(|start| {
                candidate
                    .raw
                    .process
                    .start_time_monotonic_ns
                    .abs_diff(start)
                    <= start_tolerance_ns
            })
        && command_matches_path(&success.event.executable.command, &candidate.raw.path)
        && instant_distance(candidate.observed_at, success.observed_at) <= EXEC_CORRELATION_WINDOW
}

fn command_matches_path(command: &str, path: &[u8]) -> bool {
    let Some(basename) = path.rsplit(|byte| *byte == b'/').next() else {
        return false;
    };
    if basename.is_empty() {
        return false;
    }
    let comm_bytes = &basename[..basename.len().min(15)];
    String::from_utf8_lossy(comm_bytes) == command
}

fn instant_distance(left: Instant, right: Instant) -> Duration {
    left.checked_duration_since(right)
        .or_else(|| right.checked_duration_since(left))
        .unwrap_or_default()
}

fn normalize_temporary_execution(
    candidate: RawOpenExecEvent,
    success: ProcessExecEvent,
    sequence: u64,
) -> Result<Event, String> {
    let source_monotonic_ns = success
        .timestamp
        .source_monotonic_ns
        .ok_or_else(|| "successful process exec omitted its source timestamp".to_owned())?;
    let process_start = success
        .process
        .start_time_monotonic_ns
        .ok_or_else(|| "successful process exec omitted its process generation".to_owned())?;
    let event = Event::FileActivity(FileActivityEvent {
        schema_version: if !success.process.generation_domain.is_legacy() {
            darkaegis_events::EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
        } else if candidate.size_bytes.is_some() {
            FILE_ACTIVITY_EXEC_IMPORTS_SCHEMA_VERSION
        } else {
            EVENT_SCHEMA_VERSION
        },
        event_id: format!(
            "file:{}:{}:{}:{}:{}",
            success.host.boot_session_id,
            source_monotonic_ns,
            success.process.pid,
            process_start,
            sequence
        ),
        timestamp: success.timestamp,
        host: success.host,
        process: success.process,
        operation: FileOperation::Executed,
        path: FilePath::from_unix_bytes(candidate.path).map_err(|error| error.to_string())?,
        previous_path: None,
        object_type: object_type_from_mode(candidate.mode),
        platform: Some(FileActivityPlatformMetadata::Linux(
            LinuxFileActivityMetadata {
                device_id: Some(candidate.device),
                inode: Some(candidate.inode),
                mode: Some(candidate.mode),
                executable_size_class: candidate.size_bytes.map(ExecutableSizeClass::from_bytes),
                process_launch_imports: candidate.size_bytes.map(|_| {
                    ExecutableProcessLaunchImports::from_observation(
                        candidate.process_launch_imports,
                    )
                }),
            },
        )),
    });
    event.validate().map_err(|error| error.to_string())?;
    Ok(event)
}

fn matches_optional_scope(scope_root: Option<&Path>, path: &[u8]) -> bool {
    let path = Path::new(OsStr::from_bytes(path));
    scope_root.is_none_or(|root| path.starts_with(root))
}

fn validate_scope_roots(mut roots: Vec<PathBuf>) -> Result<Vec<PathBuf>, String> {
    if roots.is_empty() {
        return Err("at least one filesystem scope root is required".to_owned());
    }
    if roots.len() > MAX_SCOPE_ROOTS {
        return Err(format!(
            "filesystem scope accepts at most {MAX_SCOPE_ROOTS} roots"
        ));
    }
    for root in &roots {
        validate_non_root_absolute_path(root)?;
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn validate_non_root_absolute_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(
            "filesystem scope roots must be absolute, non-root paths without '..' components"
                .to_owned(),
        );
    }
    Ok(())
}

fn nearest_existing_ancestor(mut path: PathBuf) -> Option<PathBuf> {
    loop {
        if path.exists() {
            return Some(path);
        }
        if !path.pop() {
            return None;
        }
    }
}

fn is_service_unit_path(path: &Path) -> bool {
    [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ]
    .iter()
    .any(|root| path.starts_with(root))
}

fn is_service_unit_file_path(path: &Path) -> bool {
    is_service_unit_path(path) && path.as_os_str().as_bytes().ends_with(b".service")
}

fn is_scheduled_task_path(path: &Path) -> bool {
    path == Path::new("/etc/crontab")
        || [
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/var/spool/cron",
            "/var/spool/anacron",
        ]
        .iter()
        .any(|root| path.starts_with(root))
}

fn is_authorized_keys_path(path: &Path) -> bool {
    user_home_relative_path(path).is_some_and(|relative| {
        relative == Path::new(".ssh/authorized_keys")
            || relative == Path::new(".ssh/authorized_keys2")
    })
}

fn is_ssh_configuration_path(path: &Path) -> bool {
    path.starts_with("/etc/ssh")
        || user_home_relative_path(path).is_some_and(|relative| relative.starts_with(".ssh"))
}

fn is_sudoers_path(path: &Path) -> bool {
    path == Path::new("/etc/sudoers") || path.starts_with("/etc/sudoers.d")
}

fn is_shell_startup_path(path: &Path) -> bool {
    if path == Path::new("/etc/profile")
        || path == Path::new("/etc/bash.bashrc")
        || path.starts_with("/etc/profile.d")
        || path == Path::new("/etc/zsh/zprofile")
        || path == Path::new("/etc/zsh/zshrc")
    {
        return true;
    }
    user_home_relative_path(path).is_some_and(|relative| {
        matches!(
            relative.as_os_str().as_bytes(),
            b".profile"
                | b".bashrc"
                | b".bash_profile"
                | b".bash_login"
                | b".zshrc"
                | b".zprofile"
                | b".zlogin"
                | b".kshrc"
                | b".cshrc"
                | b".login"
                | b".config/fish/config.fish"
        )
    })
}

fn is_privileged_binary_path(path: &Path) -> bool {
    [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ]
    .iter()
    .any(|root| path.starts_with(root))
}

fn user_home_relative_path(path: &Path) -> Option<&Path> {
    if let Ok(relative) = path.strip_prefix("/root") {
        return Some(relative);
    }
    let relative = path.strip_prefix("/home").ok()?;
    let mut components = relative.components();
    match components.next()? {
        Component::Normal(_) => Some(components.as_path()),
        Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {
            None
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct RawCloseWriteEvent {
    process: ProcessAttribution,
    path: Vec<u8>,
    device: u64,
    inode: u64,
    mode: u32,
}

#[derive(Debug, Eq, PartialEq)]
struct RawCreateEvent {
    process: ProcessAttribution,
    path: Vec<u8>,
    device: u64,
    inode: u64,
    mode: u32,
}

#[derive(Debug, Eq, PartialEq)]
struct RawAttributeEvent {
    process: ProcessAttribution,
    path: Vec<u8>,
    device: u64,
    inode: u64,
    mode: u32,
}

#[derive(Debug, Eq, PartialEq)]
struct RawOpenExecEvent {
    process: ProcessAttribution,
    path: Vec<u8>,
    device: u64,
    inode: u64,
    mode: u32,
    size_bytes: Option<u64>,
    process_launch_imports: Option<bool>,
}

impl From<CreateEvent> for RawCreateEvent {
    fn from(event: CreateEvent) -> Self {
        Self {
            process: event.process(),
            path: event.path().as_os_str().as_bytes().to_vec(),
            device: event.device(),
            inode: event.inode(),
            mode: event.mode(),
        }
    }
}

impl From<AttributeEvent> for RawAttributeEvent {
    fn from(event: AttributeEvent) -> Self {
        Self {
            process: event.process(),
            path: event.path().as_os_str().as_bytes().to_vec(),
            device: event.device(),
            inode: event.inode(),
            mode: event.mode(),
        }
    }
}

impl From<&OpenExecEvent> for RawOpenExecEvent {
    fn from(event: &OpenExecEvent) -> Self {
        Self {
            process: event.process(),
            path: event.path().as_os_str().as_bytes().to_vec(),
            device: event.device(),
            inode: event.inode(),
            mode: event.mode(),
            size_bytes: Some(event.size_bytes()),
            process_launch_imports: event.process_launch_imports(),
        }
    }
}

impl From<CloseWriteEvent> for RawCloseWriteEvent {
    fn from(event: CloseWriteEvent) -> Self {
        Self {
            process: event.process(),
            path: event.path().as_os_str().as_bytes().to_vec(),
            device: event.device(),
            inode: event.inode(),
            mode: event.mode(),
        }
    }
}

impl LinuxEventNormalizer {
    fn normalize_close_write(
        &self,
        raw: RawCloseWriteEvent,
        sequence: u64,
    ) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_close_write_at(raw, observed_unix_ns, sequence)
    }

    fn normalize_close_write_at(
        &self,
        raw: RawCloseWriteEvent,
        observed_unix_ns: u64,
        sequence: u64,
    ) -> Result<Event, String> {
        let process_start = self
            .canonical_process_start(Some(raw.process.start_time_monotonic_ns))
            .ok_or_else(|| "filesystem process generation was unavailable".to_owned())?;
        let event = Event::FileActivity(FileActivityEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "file:{}:{}:{}:{}:{}",
                self.boot_session_id, observed_unix_ns, raw.process.pid, process_start, sequence
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                // Fanotify notification metadata does not include an operation
                // timestamp, so the source clock must remain explicitly absent.
                source_monotonic_ns: None,
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.process.pid,
                start_time_monotonic_ns: Some(process_start),
            },
            operation: FileOperation::ContentModified,
            path: FilePath::from_unix_bytes(raw.path).map_err(|error| error.to_string())?,
            previous_path: None,
            object_type: object_type_from_mode(raw.mode),
            platform: Some(FileActivityPlatformMetadata::Linux(
                LinuxFileActivityMetadata {
                    device_id: Some(raw.device),
                    inode: Some(raw.inode),
                    mode: Some(raw.mode),
                    executable_size_class: None,
                    process_launch_imports: None,
                },
            )),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    fn normalize_create(&self, raw: RawCreateEvent, sequence: u64) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_create_at(raw, observed_unix_ns, sequence)
    }

    fn normalize_create_at(
        &self,
        raw: RawCreateEvent,
        observed_unix_ns: u64,
        sequence: u64,
    ) -> Result<Event, String> {
        let process_start = self
            .canonical_process_start(Some(raw.process.start_time_monotonic_ns))
            .ok_or_else(|| "filesystem process generation was unavailable".to_owned())?;
        let event = Event::FileActivity(FileActivityEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "file:{}:{}:{}:{}:{}",
                self.boot_session_id, observed_unix_ns, raw.process.pid, process_start, sequence
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                // Fanotify FID notifications do not include an operation time.
                source_monotonic_ns: None,
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.process.pid,
                start_time_monotonic_ns: Some(process_start),
            },
            operation: FileOperation::Created,
            path: FilePath::from_unix_bytes(raw.path).map_err(|error| error.to_string())?,
            previous_path: None,
            object_type: object_type_from_mode(raw.mode),
            platform: Some(FileActivityPlatformMetadata::Linux(
                LinuxFileActivityMetadata {
                    device_id: Some(raw.device),
                    inode: Some(raw.inode),
                    mode: Some(raw.mode),
                    executable_size_class: None,
                    process_launch_imports: None,
                },
            )),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }

    fn normalize_attribute(&self, raw: RawAttributeEvent, sequence: u64) -> Result<Event, String> {
        let observed_unix_ns = current_unix_time_ns()?;
        self.normalize_attribute_at(raw, observed_unix_ns, sequence)
    }

    fn normalize_attribute_at(
        &self,
        raw: RawAttributeEvent,
        observed_unix_ns: u64,
        sequence: u64,
    ) -> Result<Event, String> {
        let process_start = self
            .canonical_process_start(Some(raw.process.start_time_monotonic_ns))
            .ok_or_else(|| "filesystem process generation was unavailable".to_owned())?;
        let event = Event::FileActivity(FileActivityEvent {
            schema_version: self.event_schema(EVENT_SCHEMA_VERSION),
            event_id: format!(
                "file:{}:{}:{}:{}:{}",
                self.boot_session_id, observed_unix_ns, raw.process.pid, process_start, sequence
            ),
            timestamp: EventTimestamp {
                observed_unix_ns,
                // FAN_ATTRIB FID notifications do not include an operation time.
                source_monotonic_ns: None,
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: self.host_id.clone(),
                boot_session_id: self.boot_session_id.clone(),
            },
            process: ProcessIdentity {
                generation_domain: self.generation_domain,
                pid: raw.process.pid,
                start_time_monotonic_ns: Some(process_start),
            },
            operation: FileOperation::MetadataChanged,
            path: FilePath::from_unix_bytes(raw.path).map_err(|error| error.to_string())?,
            previous_path: None,
            object_type: object_type_from_mode(raw.mode),
            platform: Some(FileActivityPlatformMetadata::Linux(
                LinuxFileActivityMetadata {
                    device_id: Some(raw.device),
                    inode: Some(raw.inode),
                    mode: Some(raw.mode),
                    executable_size_class: None,
                    process_launch_imports: None,
                },
            )),
        });
        event.validate().map_err(|error| error.to_string())?;
        Ok(event)
    }
}

/// Account only attribution failures within the configured monitoring scope.
fn account_attribution_loss(
    health: &mut FilesystemCollectorHealth,
    selected: bool,
    reason: darkaegis_linux_fanotify::AttributionFailure,
) {
    if selected {
        health.attribution_losses = health.attribution_losses.saturating_add(1);
        use darkaegis_linux_fanotify::AttributionFailure;
        let counter = match reason {
            AttributionFailure::MissingReportedPid => &mut health.attribution_missing_pid,
            AttributionFailure::MissingPidfd => &mut health.attribution_missing_pidfd,
            AttributionFailure::GenerationUnavailable => {
                &mut health.attribution_generation_unavailable
            }
        };
        *counter = counter.saturating_add(1);
    } else {
        health.events_filtered = health.events_filtered.saturating_add(1);
    }
}

fn object_type_from_mode(mode: u32) -> FileObjectType {
    match mode & LINUX_MODE_TYPE_MASK {
        LINUX_MODE_REGULAR => FileObjectType::RegularFile,
        LINUX_MODE_DIRECTORY => FileObjectType::Directory,
        LINUX_MODE_SYMLINK => FileObjectType::SymbolicLink,
        0 => FileObjectType::Unknown,
        _ => FileObjectType::Other,
    }
}
