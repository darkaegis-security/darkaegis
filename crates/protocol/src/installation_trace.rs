//! Bounded observed file installation links. Never transaction/action authority.
use crate::PackageFindingBinding;
use darkaegis_events::{
    Event, FileMutationEvent, FileMutationOperation, FilePath, ProcessGenerationDomain,
};
use serde::{Deserialize, Serialize};

/// Upper bound for an explicitly requested process/object trace.
pub const MAX_INSTALLATION_OBSERVATIONS: usize = 16;
/// Finite observation-time discovery window; not a kernel operation clock.
pub const INSTALLATION_WINDOW_MS: u64 = 300_000;
/// Limits shared by both operator interfaces.
pub const INSTALLATION_LIMIT: &str = "Related observed operations only. Complete history, uninterrupted paths, operation-time contents and transaction authorization are unverified. Other actors and malicious follow-on activity retain independent findings and response.";

/// Coverage of a bounded explicit read, distinct from positive source observations.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallationCoverage {
    /// Current process evidence cache could be queried.
    pub cache_available: bool,
    /// Independent local persistent history setting, when queried.
    pub history_enabled: Option<bool>,
    /// A source query failed or supplied inconsistent data.
    pub query_unavailable: bool,
    /// More records may exist beyond the bounded scan or frame budget.
    pub scan_limited: bool,
    /// Cumulative journal omissions, not assigned to these individual operations.
    pub historical_omissions: Option<u64>,
    /// Prior journal sessions without a clean close; not a specific source-gap claim.
    pub unclean_sessions: Option<u64>,
}
/// Immutable source observations associated with one explicit read or saved review.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallationEvidence {
    /// Evidence contract version; currently one.
    pub schema_version: u32,
    /// Explicit native review ID when persisted with a package check.
    pub for_review: Option<String>,
    /// Time this evidence set was collected, never an operation clock.
    pub collected_unix_ms: u64,
    /// Original canonical completed operations; no inferred rename or rewritten ID.
    pub observations: Vec<FileMutationEvent>,
    /// Collection/read limitations, preserved alongside positive observations.
    pub coverage: InstallationCoverage,
}
/// Human-readable evidence classification, not an incident verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallationKind {
    /// No qualifying completed operation body is available.
    Unavailable,
    /// A positive write to the selected final label was observed.
    DirectWrite,
    /// A destination rename is retained, without a qualifying earlier write.
    Rename,
    /// An ordered same-execution write and source-object-qualified rename exist.
    WriteThenRename,
    /// Distinct observations cannot be represented as one safe ordered link.
    Boundary,
}
/// Derived presentation, recomputed from source bodies rather than trusted labels.
#[derive(Serialize)]
pub struct InstallationAssessment {
    /// Conservative type of the retained observations.
    pub kind: InstallationKind,
    /// Stable boundary code or absent for one qualified observed link.
    pub boundary: Option<&'static str>,
}
impl InstallationEvidence {
    /// Validate original source scope and refuse conflicting duplicate IDs.
    pub fn validate(&self, binding: &PackageFindingBinding) -> bool {
        if self.schema_version != 1
            || self.collected_unix_ms == 0
            || !binding.validate()
            || self
                .for_review
                .as_ref()
                .is_some_and(|v| !crate::reference_id(v))
            || self.observations.len() > MAX_INSTALLATION_OBSERVATIONS
        {
            return false;
        }

        let mut seen = std::collections::BTreeSet::new();
        self.observations
            .iter()
            .all(|event| related(binding, event) && seen.insert(&event.event_id))
    }

    /// Derive a conservative ordered link using original kernel clocks only.
    pub fn assess(&self, binding: &PackageFindingBinding) -> InstallationAssessment {
        let result = |kind, boundary| InstallationAssessment { kind, boundary };
        if !self.validate(binding) {
            return result(InstallationKind::Boundary, Some("invalid_source_evidence"));
        }

        if self.coverage.scan_limited {
            return result(
                InstallationKind::Boundary,
                Some("bounded_or_conflicting_evidence"),
            );
        }
        let mut events = self.observations.iter().collect::<Vec<_>>();
        events.sort_by_key(|e| (e.timestamp.source_monotonic_ns, &e.event_id));
        if events.is_empty() {
            return result(
                InstallationKind::Unavailable,
                Some("completed_operations_unavailable"),
            );
        }
        // A later notification has no operation clock. Do not select an exec
        // merely because the PID or a familiar updater name happens to match.
        if events.iter().any(|e| {
            e.exec_event_id().is_none()
                || binding
                    .context
                    .observed_execution
                    .as_ref()
                    .is_some_and(|original| Some(original.event_id.as_str()) != e.exec_event_id())
        }) {
            return result(
                InstallationKind::Boundary,
                Some("execution_association_unavailable_or_changed"),
            );
        }
        if events.iter().any(|e| {
            matches!(
                e.mutation,
                FileMutationOperation::Truncate { .. }
                    | FileMutationOperation::Unlink { .. }
                    | FileMutationOperation::IterWrite { .. }
            )
        }) {
            return result(
                InstallationKind::Boundary,
                Some("size_removal_or_unqualified_write_boundary"),
            );
        }
        let destinations = events
            .iter()
            .copied()
            .filter(|e| e.path == binding.context.path)
            .collect::<Vec<_>>();
        let renames = destinations
            .iter()
            .copied()
            .filter(|e| matches!(e.mutation, FileMutationOperation::Rename { .. }))
            .collect::<Vec<_>>();
        if renames.len() > 1 {
            return result(
                InstallationKind::Boundary,
                Some("multiple_destination_renames"),
            );
        }
        if let Some(rename) = renames.first().copied() {
            let FileMutationOperation::Rename { previous, .. } = &rename.mutation else {
                return result(InstallationKind::Boundary, Some("invalid_rename"));
            };
            if previous.directory == rename.directory
                && unix(&previous.name) == basename(&rename.path)
            {
                return result(InstallationKind::Boundary, Some("same_entry_rename"));
            }
            if events.iter().any(|e| {
                e.event_id != rename.event_id
                    && e.timestamp.source_monotonic_ns >= Some(rename.entry_monotonic_ns)
            }) {
                return result(
                    InstallationKind::Boundary,
                    Some("overlapping_or_later_object_activity"),
                );
            }
            let writes = events
                .iter()
                .copied()
                .filter(|e| {
                    matches!(
                        e.mutation,
                        FileMutationOperation::Write { .. } | FileMutationOperation::Writev { .. }
                    ) && e.directory == previous.directory
                        && basename(&e.path) == unix(&previous.name)
                })
                .collect::<Vec<_>>();
            let Some(write) = writes.last().copied() else {
                return result(
                    InstallationKind::Rename,
                    Some("earlier_staging_write_unavailable"),
                );
            };
            if !same_execution(write, rename) {
                return result(
                    InstallationKind::Boundary,
                    Some("execution_namespace_or_credential_boundary"),
                );
            }
            if write
                .timestamp
                .source_monotonic_ns
                .is_none_or(|end| end >= rename.entry_monotonic_ns)
            {
                return result(
                    InstallationKind::Boundary,
                    Some("operation_order_unavailable"),
                );
            }
            return result(InstallationKind::WriteThenRename, None);
        }
        if destinations.iter().any(|e| {
            matches!(
                e.mutation,
                FileMutationOperation::Write { .. } | FileMutationOperation::Writev { .. }
            )
        }) {
            return result(InstallationKind::DirectWrite, None);
        }
        result(
            InstallationKind::Unavailable,
            Some("destination_operation_unavailable"),
        )
    }
}
/// Exact scope and bounded observation-time discovery. Equality supplies no continuity proof.
pub fn installation_related(binding: &PackageFindingBinding, event: &FileMutationEvent) -> bool {
    related(binding, event)
}
fn related(binding: &PackageFindingBinding, event: &FileMutationEvent) -> bool {
    if Event::FileMutation(event.clone()).validate().is_err()
        || event.host.boot_session_id != binding.context.boot_session_id
        || event.process != binding.context.process
        || event.process.generation_domain != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        || (event.timestamp.observed_unix_ns / 1_000_000).abs_diff(binding.finding_unix_ms)
            > INSTALLATION_WINDOW_MS
    {
        return false;
    }
    let Some(device) = binding
        .context
        .device_id
        .as_ref()
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return false;
    };
    let Some(inode) = binding
        .context
        .inode
        .as_ref()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|i| *i > 0)
    else {
        return false;
    };
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000);
    let minor = (device & 0xff) | ((device >> 12) & 0xffffff00);
    u64::from(event.file.device_major) == major
        && u64::from(event.file.device_minor) == minor
        && event.file.inode == inode
}
fn unix(path: &FilePath) -> Option<&[u8]> {
    match path {
        FilePath::UnixBytes { value, .. } => Some(value),
        _ => None,
    }
}
fn basename(path: &FilePath) -> Option<&[u8]> {
    unix(path)?.rsplit(|b| *b == b'/').next()
}
fn same_execution(a: &FileMutationEvent, b: &FileMutationEvent) -> bool {
    a.process == b.process
        && a.host == b.host
        && a.exec_event_id() == b.exec_event_id()
        && a.execution_epoch == b.execution_epoch
        && a.executable_file == b.executable_file
        && a.cgroup_id == b.cgroup_id
        && a.namespaces == b.namespaces
        && a.entry_credentials == a.completion_credentials
        && b.entry_credentials == b.completion_credentials
        && a.completion_credentials == b.entry_credentials
}
