//! Local approval and observed target changes, never benign/prevention authority.
use crate::{AlertProcessFilter, PackageFileObject, PackageMemberMetadata, PackageReferenceChoice};
use darkaegis_events::{
    Event, FileMutationEvent, FileMutationOperation, FileOperation, FilePath, FilePathKind,
    MutationNamespaces, MutationObjectIdentity, ProcessGenerationDomain, ProcessIdentity,
    SecurityAlert, UserIdentity,
};
use serde::{Deserialize, Serialize};

/// Explicit finite native transaction bounds.
pub const MAX_MAINTENANCE_TARGETS: usize = 4;
/// Raw selected observations retained with one explicit run.
pub const MAX_MAINTENANCE_OPERATIONS: usize = 16;
/// Original findings considered for one immutable activity.
pub const MAX_MAINTENANCE_FINDINGS: usize = 16;
/// Display limit shared by both interfaces.
pub const MAINTENANCE_LIMIT: &str = "Local approval and observed changes only. Operation-time contents, complete history, uninterrupted paths and package-script safety remain unverified. Original severities, reviews and prevention controls are preserved.";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
/// Supported fixed native package manager.
pub enum MaintenanceManager {
    /// Fixed /usr/bin/dpkg installer.
    Dpkg,
    /// Fixed /usr/bin/pacman installer.
    Pacman,
}
impl MaintenanceManager {
    /// Fixed executable; plans cannot supply executable paths or shell options.
    pub fn executable(self) -> &'static str {
        match self {
            Self::Dpkg => "/usr/bin/dpkg",
            Self::Pacman => "/usr/bin/pacman",
        }
    }
    /// Human-readable fixed manager label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Dpkg => "dpkg",
            Self::Pacman => "pacman",
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// Local root approval context; PID does not identify a human account.
pub struct MaintenanceApprover {
    /// Local numeric user identifier.
    pub uid: u32,
    /// Local numeric primary group identifier.
    pub gid: u32,
    /// Operating-system process identifier.
    pub pid: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// Independent expected digest and held updater object.
pub struct MaintenanceManagerPin {
    /// Fixed manager kind; no caller executable.
    pub kind: MaintenanceManager,
    /// Independently approved SHA-256, never derived from the current target.
    pub expected_sha256: String,
    /// SHA-256 observed from the held object.
    pub observed_sha256: String,
    /// Subsequently observed held regular-file metadata.
    pub object: MutationObjectIdentity,
}
/// Metadata projection of an original canonical exec; no copied argument payload.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceExecution {
    /// Original canonical source event identifier.
    pub event_id: String,
    /// Exact kernel birth-domain process identity.
    pub process: ProcessIdentity,
    #[serde(with = "decimal")]
    /// Original kernel source clock, encoded as decimal text.
    pub source_monotonic_ns: u64,
    #[serde(with = "decimal")]
    /// Same-hook execution epoch; reexecution is distinct.
    pub epoch: u64,
    #[serde(with = "decimal")]
    /// Selected cgroup object identity, encoded as decimal text.
    pub cgroup_id: u64,
    /// Main executable object captured at successful exec.
    pub image: MutationObjectIdentity,
    /// User/group captured by the original exec source.
    pub user: UserIdentity,
}
/// Metadata projection of the exact original final group exit.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceExit {
    /// Original canonical source event identifier.
    pub event_id: String,
    /// Exact kernel birth-domain process identity.
    pub process: ProcessIdentity,
    #[serde(with = "decimal")]
    /// Original kernel source clock, encoded as decimal text.
    pub source_monotonic_ns: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// Selected target and independently authenticated package member.
pub struct MaintenanceTarget {
    /// Original byte-preserving absolute target or source path.
    pub path: FilePath,
    /// Administrator-selected package identity.
    pub reference: PackageReferenceChoice,
    /// Digest of the independently authenticated archive.
    pub archive_sha256: String,
    /// Explicitly approved fingerprints that verified the package inputs.
    pub signers: Vec<String>,
    /// Independently approved SHA-256, never derived from the current target.
    pub expected_sha256: String,
    /// Metadata of the authenticated regular archive member.
    pub expected: PackageMemberMetadata,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// Subsequent protected regular-file check; no operation-time content claim.
pub struct MaintenanceFileCheck {
    /// Subsequently checked file digest, absent when unavailable.
    pub sha256: Option<String>,
    /// Subsequently observed held regular-file metadata.
    pub object: Option<PackageFileObject>,
    /// Stable missingness/refusal code, not an inferred match.
    pub unavailable: Option<String>,
}
/// Source boundary samples, not a claim that a journal has complete history.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceSourceStamp {
    /// Agent instance supplying both source boundary samples.
    pub agent_pid: u32,
    /// Selected sources and history were available at this sample.
    pub healthy: bool,
    #[serde(with = "decimal")]
    /// Cumulative local journal omissions.
    pub journal_dropped: u64,
    #[serde(with = "decimal")]
    /// Cumulative local journal retention evictions.
    pub journal_evicted: u64,
    #[serde(with = "decimal")]
    /// Recorded prior unclean journal sessions.
    pub unclean_sessions: u64,
    #[serde(with = "decimal")]
    /// Cumulative process source ring drops.
    pub process_dropped: u64,
    #[serde(with = "decimal")]
    /// Selected observer attachment generation.
    pub mutation_generation: u64,
    #[serde(with = "decimal")]
    /// Cumulative selected-source failures.
    pub mutation_failures: u64,
    #[serde(with = "decimal")]
    /// Cumulative selected kernel ring drops.
    pub mutation_ring_dropped: u64,
    #[serde(with = "decimal")]
    /// Cumulative selected userspace delivery losses.
    pub mutation_queue_dropped: u64,
    #[serde(with = "decimal")]
    /// Cumulative selected observations lacking independent exec binding.
    pub mutation_unbound: u64,
    #[serde(with = "decimal")]
    /// Cumulative unsupported namespace observations.
    pub namespace_refusals: u64,
    #[serde(with = "decimal")]
    /// Cumulative changed actor/location refusals.
    pub mutation_changed: u64,
}
/// Immutable original finding key; optional execution context is not rewritten.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceFinding {
    /// Exact original finding identifier.
    pub alert_id: String,
    /// Original canonical source event identifier.
    pub event_id: String,
    /// Original finding observation time.
    pub timestamp_unix_ms: u64,
    /// Original deterministic detection rule identifier.
    pub rule_id: String,
    /// Original severity, never rewritten by maintenance approval.
    pub severity: darkaegis_events::AlertSeverity,
    /// Original boot domain; never joined by PID alone.
    pub boot_session_id: String,
    /// Exact kernel birth-domain process identity.
    pub process: ProcessIdentity,
    /// Original notification or completed mutation operation.
    pub operation: FileOperation,
    /// Original byte-preserving absolute target or source path.
    pub path: FilePath,
    /// Original device identity as decimal text.
    pub device: Option<String>,
    /// Original inode identity as decimal text.
    pub inode: Option<String>,
    /// Optional exact execution cited by the original notification.
    pub observed_exec: Option<String>,
}
impl MaintenanceFinding {
    /// Capture only validated original file-context findings.
    pub fn from_alert(alert: &SecurityAlert) -> Option<Self> {
        alert.validate().ok()?;
        let c = alert.file_context.as_ref()?;
        Some(Self {
            alert_id: alert.alert_id.clone(),
            event_id: alert.event_id.clone(),
            timestamp_unix_ms: alert.timestamp_unix_ms,
            rule_id: alert.rule_id.clone(),
            severity: alert.severity,
            boot_session_id: c.boot_session_id.clone(),
            process: c.process,
            operation: c.operation,
            path: c.path.clone(),
            device: c.device_id.clone(),
            inode: c.inode.clone(),
            observed_exec: c.observed_execution.as_ref().map(|e| e.event_id.clone()),
        })
    }
    /// Require exact equality with the validated original core fields.
    pub fn matches(&self, alert: &SecurityAlert) -> bool {
        Self::from_alert(alert).as_ref() == Some(self)
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
/// Native updater wait outcome; interrupted remains unknown.
pub enum MaintenanceOutcome {
    /// Updater returned success; source qualification remains separate.
    Completed,
    /// Updater returned failure or terminated by signal.
    Failed,
    /// No terminal wait result; no completion is inferred.
    Interrupted,
}
/// Separate protected evidence. It never edits an original SecurityAlert.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceTransaction {
    /// Separate maintenance evidence contract version; currently one.
    pub schema_version: u32,
    /// Immutable locally generated transaction identifier.
    pub id: String,
    /// Administrator-prepared local plan identifier.
    pub plan_id: String,
    /// Exact protected plan digest captured before release.
    pub plan_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Local host binding.
    pub machine_id_sha256: Option<String>,
    /// Durably recorded local root authorization.
    pub approver: MaintenanceApprover,
    /// Fixed updater approval and held object.
    pub manager: MaintenanceManagerPin,
    /// Exact held worker identity before updater execution.
    pub actor: AlertProcessFilter,
    /// Source namespace domain, compared with each original mutation.
    pub namespaces: MutationNamespaces,
    #[serde(with = "decimal")]
    /// Selected cgroup object identity, encoded as decimal text.
    pub cgroup_id: u64,
    /// Time the approval was durably prepared.
    pub approved_unix_ms: u64,
    /// Subsequent evidence collection completion time.
    pub finished_unix_ms: u64,
    #[serde(with = "decimal")]
    /// Kernel clock before worker release.
    pub approved_monotonic_ns: u64,
    #[serde(with = "decimal")]
    /// Kernel clock after bounded observation and current-file checks.
    pub finished_monotonic_ns: u64,
    /// Finite approved evidence window, one through 900 seconds.
    pub maximum_seconds: u16,
    /// Observed native wait result or explicit unknown outcome.
    pub outcome: MaintenanceOutcome,
    /// Native wait exit code; signal termination has no exit code.
    pub exit_status: Option<i32>,
    /// Original successful exec metadata projection, without arguments.
    pub execution: Option<MaintenanceExecution>,
    /// Original exact process-group exit metadata projection.
    pub exit: Option<MaintenanceExit>,
    /// Source boundary sample before approval.
    pub before: MaintenanceSourceStamp,
    /// Source boundary sample after bounded reads.
    pub after: MaintenanceSourceStamp,
    /// A declared read/frame limit omitted possible evidence.
    pub scan_limited: bool,
    /// A required source/read was unavailable.
    pub source_unavailable: bool,
    /// The approved process reexecuted after release.
    pub additional_exec_observed: bool,
    /// Bounded selected authenticated targets.
    pub targets: Vec<MaintenanceTarget>,
    /// One subsequent current-file check per target.
    pub checks: Vec<MaintenanceFileCheck>,
    /// Bounded original canonical selected mutations.
    pub observations: Vec<FileMutationEvent>,
    /// Bounded immutable original-finding bindings.
    pub findings: Vec<MaintenanceFinding>,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
/// Source distinction preserved in the presentation.
pub enum MaintenanceMemberRole {
    /// Original completed selected mutation matches the approval.
    ApprovedObservation,
    /// Original notification is related through the exact exec/path/object.
    RelatedNotification,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// Derived original-finding membership, never an uploaded verdict.
pub struct MaintenanceMember {
    /// Exact original finding identifier.
    pub alert_id: String,
    /// Index of the authenticated target for this original.
    pub target: usize,
    /// Completed-operation proof or separately related notification.
    pub role: MaintenanceMemberRole,
}
#[derive(Clone, Debug, Serialize)]
/// Conservative presentation eligibility and its boundary.
pub struct MaintenanceAssessment {
    /// Stable refusal code; absence only permits selected presentation.
    pub boundary: Option<&'static str>,
    /// Eligible originals; no severity, disposition or response changes.
    pub members: Vec<MaintenanceMember>,
}

fn hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn ident(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn object(v: MutationObjectIdentity) -> bool {
    v.inode > 0 && v.device_major <= 0xfff && v.device_minor <= 0xfffff
}
fn path(v: &FilePath) -> Option<&[u8]> {
    match v {
        FilePath::UnixBytes {
            kind: FilePathKind::Absolute,
            value,
        } if v.validate().is_ok() => Some(value),
        _ => None,
    }
}
fn basename(v: &FilePath) -> Option<&[u8]> {
    path(v)?.rsplit(|b| *b == b'/').next()
}
fn process(v: ProcessIdentity) -> bool {
    v.pid > 0
        && v.generation_domain == ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        && v.start_time_monotonic_ns.is_some_and(|n| n > 0)
}
fn file_object(v: &PackageFileObject) -> Option<MutationObjectIdentity> {
    let d = v.device.parse::<u64>().ok()?;
    Some(MutationObjectIdentity {
        device_major: (((d >> 8) & 0xfff) | ((d >> 32) & 0xfffff000)) as u32,
        device_minor: ((d & 0xff) | ((d >> 12) & 0xffffff00)) as u32,
        inode: v.inode.parse().ok()?,
    })
}
fn eligible_rule(id: &str) -> bool {
    matches!(
        id,
        "DA-PERSIST-SYSTEMD-SERVICE-CREATED"
            | "DA-PERSIST-SYSTEMD-SERVICE-WRITE"
            | "DA-PERSIST-SYSTEMD-SERVICE-RENAME"
            | "DA-PERSIST-CRON-WRITE"
            | "DA-PERSIST-CRON-RENAME"
            | "DA-PERSIST-SSH-AUTHORIZED-KEYS-WRITE"
            | "DA-PERSIST-AUTHORIZED-KEYS-RENAME"
    )
}
fn canonical_id(id: &str, kind: &str, boot: &str, clock: u64, pid: u32) -> bool {
    id == format!("{kind}:{boot}:{clock}:{pid}:{pid}")
}

impl MaintenanceTransaction {
    /// Validate bounded structure, identities and source contracts.
    pub fn validate(&self) -> bool {
        let actor = ProcessIdentity {
            pid: self.actor.pid,
            start_time_monotonic_ns: Some(self.actor.start_time_monotonic_ns),
            generation_domain: self.actor.generation_domain,
        };
        self.schema_version == 1
            && crate::reference_id(&self.id)
            && crate::reference_id(&self.plan_id)
            && hash(&self.plan_sha256)
            && self.machine_id_sha256.as_ref().is_none_or(|v| hash(v))
            && self.approver.uid == 0
            && self.approver.pid > 0
            && hash(&self.manager.expected_sha256)
            && hash(&self.manager.observed_sha256)
            && object(self.manager.object)
            && process(actor)
            && ident(&self.actor.boot_session_id)
            && self.cgroup_id > 0
            && self.before.agent_pid > 0
            && self.after.agent_pid > 0
            && self.namespaces.mount > 0
            && self.namespaces.pid_for_children > 0
            && self.namespaces.user > 0
            && self.approved_unix_ms > 0
            && self.finished_unix_ms > 0
            && self.approved_monotonic_ns > self.actor.start_time_monotonic_ns
            && self.finished_monotonic_ns >= self.approved_monotonic_ns
            && (1..=900).contains(&self.maximum_seconds)
            && !self.targets.is_empty()
            && self.targets.len() <= MAX_MAINTENANCE_TARGETS
            && self.checks.len() == self.targets.len()
            && self.targets.iter().all(|t| {
                path(&t.path).is_some()
                    && t.reference.validate()
                    && hash(&t.archive_sha256)
                    && hash(&t.expected_sha256)
                    && t.expected.bytes <= 32 * 1024 * 1024
                    && t.expected.mode <= 0o7777
                    && !t.signers.is_empty()
                    && t.signers.len() <= 8
                    && t.signers.iter().all(|s| {
                        matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
                    })
            })
            && self
                .targets
                .iter()
                .enumerate()
                .all(|(i, t)| self.targets[..i].iter().all(|p| p.path != t.path))
            && self.observations.len() <= MAX_MAINTENANCE_OPERATIONS
            && self.findings.len() <= MAX_MAINTENANCE_FINDINGS
            && self.observations.iter().enumerate().all(|(i, e)| {
                Event::FileMutation(e.clone()).validate().is_ok()
                    && self.observations[..i]
                        .iter()
                        .all(|p| p.event_id != e.event_id)
            })
            && self.findings.iter().enumerate().all(|(i, f)| {
                ident(&f.alert_id)
                    && ident(&f.event_id)
                    && ident(&f.rule_id)
                    && process(f.process)
                    && path(&f.path).is_some()
                    && f.timestamp_unix_ms > 0
                    && self.findings[..i].iter().all(|p| p.alert_id != f.alert_id)
            })
            && self.execution.as_ref().is_none_or(|e| {
                ident(&e.event_id)
                    && process(e.process)
                    && e.source_monotonic_ns > 0
                    && e.epoch > 0
                    && e.cgroup_id > 0
                    && object(e.image)
            })
            && self.exit.as_ref().is_none_or(|e| {
                ident(&e.event_id) && process(e.process) && e.source_monotonic_ns > 0
            })
            && self.checks.iter().all(|c| {
                c.sha256.as_ref().is_none_or(|s| hash(s))
                    && c.unavailable
                        .as_ref()
                        .is_none_or(|s| ident(s) && s.len() <= 80)
            })
    }

    /// Derive eligible originals without changing their original evidence or reviews.
    pub fn assess(&self) -> MaintenanceAssessment {
        let no = |code| MaintenanceAssessment {
            boundary: Some(code),
            members: vec![],
        };
        if !self.validate() {
            return no("invalid_transaction_evidence");
        }
        if self.outcome != MaintenanceOutcome::Completed || self.exit_status != Some(0) {
            return no("updater_completion_unconfirmed_or_failed");
        }
        if self.scan_limited
            || self.source_unavailable
            || !self.before.healthy
            || !self.after.healthy
            || self.before != self.after
        {
            return no("source_gap_restart_or_bounded_read");
        }
        if self.finished_monotonic_ns - self.approved_monotonic_ns
            > u64::from(self.maximum_seconds) * 1_000_000_000
        {
            return no("approval_window_exceeded");
        }
        if self.manager.expected_sha256 != self.manager.observed_sha256 {
            return no("updater_pin_mismatch");
        }
        if self.additional_exec_observed {
            return no("additional_execution_observed");
        }
        let (Some(exec), Some(exit)) = (&self.execution, &self.exit) else {
            return no("canonical_execution_or_exit_unavailable");
        };
        let actor = ProcessIdentity {
            pid: self.actor.pid,
            start_time_monotonic_ns: Some(self.actor.start_time_monotonic_ns),
            generation_domain: self.actor.generation_domain,
        };
        if exec.process != actor
            || exit.process != actor
            || exec.image != self.manager.object
            || exec.cgroup_id != self.cgroup_id
            || exec.user.user_id != "0"
            || exec.user.primary_group_id != Some(self.approver.gid.to_string())
            || !canonical_id(
                &exec.event_id,
                "exec",
                &self.actor.boot_session_id,
                exec.source_monotonic_ns,
                actor.pid,
            )
            || !canonical_id(
                &exit.event_id,
                "exit",
                &self.actor.boot_session_id,
                exit.source_monotonic_ns,
                actor.pid,
            )
            || exec.source_monotonic_ns <= self.approved_monotonic_ns
            || exit.source_monotonic_ns < exec.source_monotonic_ns
            || exit.source_monotonic_ns > self.finished_monotonic_ns
        {
            return no("execution_identity_or_clock_boundary");
        }
        let source = |m: &FileMutationEvent| {
            m.host.boot_session_id == self.actor.boot_session_id
                && m.process == actor
                && m.exec_event_id() == Some(exec.event_id.as_str())
                && m.execution_epoch == exec.epoch
                && m.executable_file == exec.image
                && m.cgroup_id == self.cgroup_id
                && m.namespaces == self.namespaces
                && m.entry_credentials == m.completion_credentials
                && m.entry_credentials.uid.to_string() == exec.user.user_id
                && Some(m.entry_credentials.gid.to_string()) == exec.user.primary_group_id
                && m.entry_credentials.effective_uid == m.entry_credentials.uid
                && m.entry_credentials.effective_gid == m.entry_credentials.gid
                && m.entry_monotonic_ns >= exec.source_monotonic_ns
                && m.timestamp
                    .source_monotonic_ns
                    .is_some_and(|n| n <= exit.source_monotonic_ns)
        };
        let mut members = vec![];
        for (index, target) in self.targets.iter().enumerate() {
            let check = &self.checks[index];
            let Some(current) = &check.object else {
                continue;
            };
            if check.unavailable.is_some()
                || check.sha256.as_deref() != Some(target.expected_sha256.as_str())
                || current.bytes != target.expected.bytes
                || current.mode != target.expected.mode
                || current.uid != target.expected.uid
                || current.gid != target.expected.gid
            {
                continue;
            }
            let Some(file) = file_object(current) else {
                continue;
            };
            let mut anchors = vec![];
            for m in self
                .observations
                .iter()
                .filter(|m| source(m) && m.file == file && m.path == target.path)
            {
                match &m.mutation {
                    FileMutationOperation::Write { .. } | FileMutationOperation::Writev { .. } => {
                        anchors.push(m)
                    }
                    FileMutationOperation::Rename { previous, .. } => {
                        let FilePath::UnixBytes { value: old, .. } = &previous.name else {
                            continue;
                        };
                        if previous.directory == m.directory && basename(&m.path) == Some(old) {
                            continue;
                        }
                        anchors.push(m);
                        for w in self.observations.iter().filter(|w| {
                            source(w)
                                && w.file == file
                                && w.directory == previous.directory
                                && basename(&w.path) == Some(old)
                                && matches!(
                                    w.mutation,
                                    FileMutationOperation::Write { .. }
                                        | FileMutationOperation::Writev { .. }
                                )
                                && w.timestamp
                                    .source_monotonic_ns
                                    .is_some_and(|n| n < m.entry_monotonic_ns)
                                && w.completion_credentials == m.entry_credentials
                        }) {
                            anchors.push(w);
                        }
                    }
                    _ => {}
                }
            }
            if anchors.is_empty() {
                continue;
            }
            for finding in &self.findings {
                if finding.boot_session_id != self.actor.boot_session_id
                    || finding.process != actor
                    || !eligible_rule(&finding.rule_id)
                    || finding.device.as_ref() != Some(&current.device)
                    || finding.inode.as_ref() != Some(&current.inode)
                {
                    continue;
                }
                let role = if anchors.iter().any(|e| {
                    e.event_id == finding.event_id
                        && e.path == finding.path
                        && matches!(e.mutation, FileMutationOperation::Rename { .. })
                        && finding.operation == FileOperation::Renamed
                }) {
                    Some(MaintenanceMemberRole::ApprovedObservation)
                } else if finding.observed_exec.as_deref() == Some(exec.event_id.as_str())
                    && matches!(
                        finding.operation,
                        FileOperation::Created | FileOperation::ContentModified
                    )
                    && anchors.iter().any(|e| e.path == finding.path)
                {
                    Some(MaintenanceMemberRole::RelatedNotification)
                } else {
                    None
                };
                if let Some(role) = role {
                    if !members
                        .iter()
                        .any(|m: &MaintenanceMember| m.alert_id == finding.alert_id)
                    {
                        members.push(MaintenanceMember {
                            alert_id: finding.alert_id.clone(),
                            target: index,
                            role,
                        });
                    }
                }
            }
        }
        MaintenanceAssessment {
            boundary: None,
            members,
        }
    }
}

mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        let n = s.parse::<u64>().map_err(serde::de::Error::custom)?;
        if s != n.to_string() {
            return Err(serde::de::Error::custom("noncanonical decimal"));
        }
        Ok(n)
    }
}
