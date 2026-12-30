//! Finite UI state for bounded daemon reads and explicit protection mode changes.

use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use darkaegis_behavior::{DEFAULT_MAX_PROCESS_TREE_NODES, ProcessTreeNode};
use darkaegis_events::{AlertSeverity, Event, ProcessIdentity};
use darkaegis_protocol::{
    AlertDetailResponse, AlertPriorityResponse, AlertProcessFilter, FaultEvidenceResponse,
    ProcessFeaturesResponse, ProcessTreePageResponse, ProtectionMode, ProtectionResponse,
    RecentAlertSummary, StatusResponse,
};

use crate::client;

const ALERT_FETCH_SIZE: u16 = darkaegis_protocol::MAX_ALERT_SUMMARY_PAGE_SIZE;
pub(super) const PROCESS_PAGE_SIZE: u16 = 16;
const MAX_BACK_PAGES: usize = 64;
const MAX_ANCESTORS: usize = 8;
const PRIORITY_REFRESH: Duration = Duration::from_secs(60);
const PROTECTION_CONFIRM_WINDOW: Duration = Duration::from_secs(10);
const PRIORITY_RETRY: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PriorityMarker {
    pid: u32,
    emitted: u64,
    writes_committed: u64,
    records_pruned: u64,
    ring_evicted: u64,
}

impl PriorityMarker {
    fn from_status(status: &StatusResponse) -> Self {
        Self {
            pid: status.pid,
            emitted: status.local_alerts_emitted,
            writes_committed: status.local_alert_store.writes_committed,
            records_pruned: status.local_alert_store.records_pruned,
            ring_evicted: status.alert_history.evicted,
        }
    }
}

fn identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum View {
    Overview,
    Defense,
    Alerts,
    Processes,
    Health,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AlertSource {
    Summaries,
    Stored,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DetailSection {
    All,
    Assessment,
    Evidence,
    Process,
    Audit,
}

impl DetailSection {
    const fn next(self) -> Self {
        match self {
            Self::All | Self::Assessment => Self::Evidence,
            Self::Evidence => Self::Process,
            Self::Process => Self::Audit,
            Self::Audit => Self::Assessment,
        }
    }

    const fn previous(self) -> Self {
        match self {
            Self::All | Self::Assessment => Self::Audit,
            Self::Evidence => Self::Assessment,
            Self::Process => Self::Evidence,
            Self::Audit => Self::Process,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "Full detail",
            Self::Assessment => "Assessment 1/4",
            Self::Evidence => "Evidence 2/4",
            Self::Process => "Process & risk 3/4",
            Self::Audit => "Audit 4/4",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::All => "Full detail",
            Self::Assessment => "Assess 1/4",
            Self::Evidence => "Evidence 2/4",
            Self::Process => "Process 3/4",
            Self::Audit => "Audit 4/4",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AlertRetention {
    CurrentAgentRun,
    ProtectedSummaries,
    StoredHistory,
}

impl AlertRetention {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CurrentAgentRun => "CURRENT RUN ONLY",
            Self::ProtectedSummaries => "PROTECTED SUMMARIES",
            Self::StoredHistory => "OPT-IN STORED HISTORY",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AlertOrder {
    Newest,
    Oldest,
    SeverityHigh,
    SeverityLow,
    RiskHigh,
    RiskLow,
}

impl AlertOrder {
    fn next(self) -> Self {
        match self {
            Self::Newest => Self::Oldest,
            Self::Oldest => Self::SeverityHigh,
            Self::SeverityHigh => Self::SeverityLow,
            Self::SeverityLow => Self::RiskHigh,
            Self::RiskHigh => Self::RiskLow,
            Self::RiskLow => Self::Newest,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Newest => "time newest",
            Self::Oldest => "time oldest",
            Self::SeverityHigh => "severity high",
            Self::SeverityLow => "severity low",
            Self::RiskHigh => "risk high",
            Self::RiskLow => "risk low",
        }
    }

    fn sort(self, rows: &mut [RecentAlertSummary]) {
        fn severity_rank(value: AlertSeverity) -> u8 {
            match value {
                AlertSeverity::Informational => 0,
                AlertSeverity::Low => 1,
                AlertSeverity::Medium => 2,
                AlertSeverity::High => 3,
                AlertSeverity::Critical => 4,
            }
        }
        rows.sort_by(|a, b| {
            let newest = || {
                b.timestamp_unix_ms
                    .cmp(&a.timestamp_unix_ms)
                    .then_with(|| b.alert_id.cmp(&a.alert_id))
            };
            match self {
                Self::Newest => newest(),
                Self::Oldest => newest().reverse(),
                Self::SeverityHigh => severity_rank(b.severity)
                    .cmp(&severity_rank(a.severity))
                    .then_with(newest),
                Self::SeverityLow => severity_rank(a.severity)
                    .cmp(&severity_rank(b.severity))
                    .then_with(newest),
                Self::RiskHigh => b.risk_score.cmp(&a.risk_score).then_with(newest),
                Self::RiskLow => a.risk_score.cmp(&b.risk_score).then_with(newest),
            }
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FeatureDisplay {
    Triage,
    All,
    Known,
    Unavailable,
}

impl FeatureDisplay {
    pub fn next(self) -> Self {
        match self {
            Self::Triage => Self::All,
            Self::All => Self::Known,
            Self::Known => Self::Unavailable,
            Self::Unavailable => Self::Triage,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Triage => "triage summary",
            Self::All => "all",
            Self::Known => "known only",
            Self::Unavailable => "unavailable only",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ReadQuery {
    Defense(Option<String>),
    OverviewDefense(Box<ReadQuery>),
    Overview {
        refresh_priority: bool,
    },
    Health(Option<String>),
    Alerts {
        source: AlertSource,
        before: Option<String>,
        limit: u16,
        severity: Option<AlertSeverity>,
        rule: Option<String>,
        process: Option<AlertProcessFilter>,
    },
    Detail(String),
    Digest(Option<darkaegis_protocol::DigestQuery>),
    FollowUpReceipts(crate::follow_up::Bookmark),
    Evidence(crate::follow_up::Bookmark, crate::evidence::Options),
    FaultEvidence {
        alert_id: String,
        event_id: String,
    },
    Processes(u32),
    Features(AlertProcessFilter),
    Ancestry(AlertProcessFilter),
    Activity {
        process: AlertProcessFilter,
        alert_id: Option<String>,
        before: Option<u64>,
    },
}

pub(super) struct AlertPage {
    pub original: Vec<RecentAlertSummary>,
    pub rows: Vec<RecentAlertSummary>,
    pub next: Option<String>,
    pub scope: String,
    pub retention: AlertRetention,
}

fn apply_repeat_view(
    page: &mut AlertPage,
    grouped: bool,
    order: AlertOrder,
    package: Option<&str>,
) {
    if page.original.is_empty() {
        page.original = page.rows.clone();
    }
    #[cfg(target_os = "linux")]
    if let Some(id) = package {
        let book = crate::maintenance_transaction::presentation::annotations();
        page.rows = page
            .original
            .iter()
            .filter(|row| {
                book.get(&row.alert_id)
                    .is_some_and(|a| a.transaction == id && a.matches(row))
            })
            .cloned()
            .collect();
        order.sort(&mut page.rows);
        return;
    }
    page.rows = super::file_activity::visible_rows(&page.original, grouped);
    order.sort(&mut page.rows);
}

struct ReturnLocation {
    group_file_repeats: bool,
    package_group: Option<String>,
    view: View,
    source: AlertSource,
    order: AlertOrder,
    severity: Option<AlertSeverity>,
    rule: Option<String>,
    process: Option<AlertProcessFilter>,
    before: Option<String>,
    back: Vec<Option<String>>,
    process_offset: u32,
    selected: usize,
    scroll: u16,
    detail_id: Option<String>,
    detail_section: DetailSection,
    alerts: Option<AlertPage>,
    detail: Option<Box<AlertDetailResponse>>,
    package_evidence_lines: Vec<String>,
    processes: Option<Box<ProcessTreePageResponse>>,
}

pub(super) enum Data {
    Defense(
        Box<Data>,
        Box<Result<darkaegis_protocol::ProcessResponse, String>>,
    ),
    OverviewDefense(
        Box<Data>,
        Box<Result<ProtectionResponse, String>>,
        Box<Result<darkaegis_protocol::WorkloadAuditResponse, String>>,
        Box<Result<darkaegis_protocol::NetworkIsolationResponse, String>>,
    ),
    Overview(
        Box<StatusResponse>,
        Option<Result<AlertPriorityResponse, String>>,
    ),
    Health(
        Box<StatusResponse>,
        Box<Result<ProtectionResponse, String>>,
        Box<Result<darkaegis_protocol::WorkloadAuditResponse, String>>,
        Box<Result<darkaegis_protocol::NetworkIsolationResponse, String>>,
    ),
    Alerts(AlertPage),
    Detail(Box<AlertDetailResponse>, Vec<String>),
    Digest(Result<super::indicators::ResultSet, String>),
    FollowUpReceipts(Result<crate::follow_up::Receipts, String>),
    Evidence(Box<Result<darkaegis_evidence::Snapshot, String>>),
    FaultEvidence(Box<FaultEvidenceResponse>),
    Processes(Box<ProcessTreePageResponse>),
    Features(Box<ProcessFeaturesResponse>),
    Ancestry(Box<AncestryChain>),
    Activity(Box<ActivitySnapshot>),
}

pub(super) struct ActivitySnapshot {
    pub authentication: Vec<String>,
    pub identity_context: Result<darkaegis_protocol::IdentityContextResponse, String>,
    pub interpreter_activities: Vec<darkaegis_events::InterpreterActivityEvent>,
    pub file_mutations: Vec<darkaegis_events::FileMutationEvent>,
    pub requested: AlertProcessFilter,
    pub node: Option<ProcessTreeNode>,
    pub retained_finding: Option<darkaegis_events::SecurityAlert>,
    pub coverage: Option<String>,
    pub history: Result<darkaegis_protocol::EventHistoryResponse, String>,
    pub ancestry: Result<AncestryChain, String>,
    pub truncated: bool,
    pub local_user_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AncestryStop {
    ParentUnavailable,
    ParentGenerationUnavailable,
    ParentLookupFailed,
    ParentGenerationChanged,
    CycleRefused,
    DepthLimit,
}

impl AncestryStop {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ParentUnavailable => "fork-time parent identity unavailable; root not inferred",
            Self::ParentGenerationUnavailable => {
                "parent generation unavailable; PID-only link refused"
            }
            Self::ParentLookupFailed => "parent query failed; retained ancestry incomplete",
            Self::ParentGenerationChanged => "parent generation changed; stale PID link refused",
            Self::CycleRefused => "repeated process identity refused",
            Self::DepthLimit => "eight-ancestor query limit reached; older ancestry may exist",
        }
    }
}

pub(super) struct AncestryEntry {
    pub process: AlertProcessFilter,
    pub parent_pid: Option<u32>,
    pub parent_start_time_monotonic_ns: Option<u64>,
    pub command: Option<String>,
    pub user_id: Option<String>,
    pub exit_observed_unix_ns: Option<u64>,
}

pub(super) struct AncestryChain {
    pub entries: Vec<AncestryEntry>,
    pub stop: AncestryStop,
    pub exit_telemetry_available: bool,
}

fn rooted_node(socket: &Path, pid: u32) -> Result<(ProcessTreeNode, bool, String), String> {
    rooted_node_with_interpreter(socket, pid).and_then(|(node, exit, boot, _, _)| {
        node.map(|node| (node, exit, boot))
            .ok_or_else(|| "(process_not_observed): no process graph node retained".into())
    })
}
fn rooted_node_with_interpreter(
    socket: &Path,
    pid: u32,
) -> Result<
    (
        Option<ProcessTreeNode>,
        bool,
        String,
        Vec<darkaegis_events::InterpreterActivityEvent>,
        Vec<darkaegis_events::FileMutationEvent>,
    ),
    String,
> {
    let response = client::query_process_tree(socket, Some(pid))?;
    if response.interpreter_activities.len() > 2
        || response.file_mutations.len() > 2
        || response.interpreter_activities.iter().any(|e| {
            e.host.boot_session_id != response.boot_session_id
                || e.process.pid != pid
                || Event::InterpreterActivity(e.clone()).validate().is_err()
        })
        || response.file_mutations.iter().any(|e| {
            e.host.boot_session_id != response.boot_session_id
                || e.process.pid != pid
                || Event::FileMutation(e.clone()).validate().is_err()
        })
    {
        return Err("agent returned invalid auxiliary process evidence".into());
    }
    if response.graph.returned_nodes == 0
        && response.graph.roots.is_empty()
        && (!response.interpreter_activities.is_empty() || !response.file_mutations.is_empty())
        && darkaegis_events::valid_boot_session_id(&response.boot_session_id)
        && response.interpreter_activities.iter().all(|e| {
            e.host.boot_session_id == response.boot_session_id
                && e.process.pid == pid
                && Event::InterpreterActivity(e.clone()).validate().is_ok()
        })
        && response.file_mutations.iter().all(|e| {
            e.host.boot_session_id == response.boot_session_id
                && e.process.pid == pid
                && Event::FileMutation(e.clone()).validate().is_ok()
        })
    {
        return Ok((
            None,
            response.exit_telemetry_available,
            response.boot_session_id,
            response.interpreter_activities,
            response.file_mutations,
        ));
    }
    if !darkaegis_events::valid_boot_session_id(&response.boot_session_id)
        || response.graph.returned_nodes == 0
        || response.graph.returned_nodes > DEFAULT_MAX_PROCESS_TREE_NODES
        || response.graph.roots.len() != 1
        || response.graph.roots[0].pid != pid
    {
        return Err("agent returned an invalid rooted process graph".to_owned());
    }
    let root = response
        .graph
        .roots
        .into_iter()
        .next()
        .ok_or_else(|| "agent returned an empty rooted process graph".to_owned())?;
    Ok((
        Some(root),
        response.exit_telemetry_available,
        response.boot_session_id,
        response.interpreter_activities,
        response.file_mutations,
    ))
}

fn query_ancestry(
    socket: &Path,
    requested: &AlertProcessFilter,
    canceled: &dyn Fn() -> bool,
) -> Result<AncestryChain, String> {
    if canceled() {
        return Err("inspection superseded".into());
    }
    let (subject, exit_telemetry_available, boot_session_id) = rooted_node(socket, requested.pid)?;
    exact_feature_identity(
        requested,
        ProcessIdentity {
            generation_domain: subject.generation_domain,
            pid: subject.pid,
            start_time_monotonic_ns: subject.start_time_monotonic_ns,
        },
        &boot_session_id,
    )?;
    let mut entries = Vec::with_capacity(MAX_ANCESTORS + 1);
    let mut current = subject;
    let stop = loop {
        let process = AlertProcessFilter {
            boot_session_id: boot_session_id.clone(),
            generation_domain: current.generation_domain,
            pid: current.pid,
            start_time_monotonic_ns: current
                .start_time_monotonic_ns
                .ok_or_else(|| "retained process generation is unavailable".to_owned())?,
        };
        let parent_domain = current.parent_generation_domain.unwrap_or_default();
        let parent = (current.parent_pid, current.parent_start_time_monotonic_ns);
        entries.push(AncestryEntry {
            process,
            parent_pid: parent.0,
            parent_start_time_monotonic_ns: parent.1,
            command: current.command,
            user_id: current.user_id,
            exit_observed_unix_ns: current.exit_observed_unix_ns,
        });
        let (Some(parent_pid), Some(parent_start_time_monotonic_ns)) = parent else {
            break if parent.0.is_some() {
                AncestryStop::ParentGenerationUnavailable
            } else {
                AncestryStop::ParentUnavailable
            };
        };
        if parent_pid == 0 || parent_start_time_monotonic_ns == 0 {
            break AncestryStop::ParentGenerationUnavailable;
        }
        if entries.len() > MAX_ANCESTORS {
            break AncestryStop::DepthLimit;
        }
        if entries.iter().any(|entry| {
            entry.process.pid == parent_pid
                && entry.process.generation_domain == parent_domain
                && entry.process.start_time_monotonic_ns == parent_start_time_monotonic_ns
        }) {
            break AncestryStop::CycleRefused;
        }
        if canceled() {
            return Err("inspection superseded".into());
        }
        let Ok((next, _, next_boot)) = rooted_node(socket, parent_pid) else {
            break AncestryStop::ParentLookupFailed;
        };
        if next_boot != boot_session_id
            || next.generation_domain != parent_domain
            || next.start_time_monotonic_ns != Some(parent_start_time_monotonic_ns)
        {
            break AncestryStop::ParentGenerationChanged;
        }
        current = next;
    };
    Ok(AncestryChain {
        entries,
        stop,
        exit_telemetry_available,
    })
}

fn exact_feature_identity(
    requested: &AlertProcessFilter,
    observed: ProcessIdentity,
    observed_boot: &str,
) -> Result<(), String> {
    if observed_boot != requested.boot_session_id
        || observed.pid != requested.pid
        || observed.generation_domain != requested.generation_domain
        || observed.start_time_monotonic_ns != Some(requested.start_time_monotonic_ns)
    {
        return Err(
            "retained process generation differs from the selected alert; refusing PID-only association"
                .to_owned(),
        );
    }
    Ok(())
}

fn stagnant_cursor(next: Option<&str>, current: Option<&str>) -> bool {
    next.is_some() && next == current
}

pub(super) fn query_cancellable(
    socket: &Path,
    query: &ReadQuery,
    canceled: &dyn Fn() -> bool,
) -> Result<Data, String> {
    if canceled() {
        return Err("inspection superseded".into());
    }
    match query {
        ReadQuery::Overview { refresh_priority } => {
            let status = Box::new(client::query_status(socket)?);
            let priority = refresh_priority.then(|| client::query_alert_priority(socket));
            Ok(Data::Overview(status, priority))
        }
        ReadQuery::OverviewDefense(inner) => Ok(Data::OverviewDefense(
            Box::new(query_cancellable(socket, inner, canceled)?),
            Box::new(client::query_protection(socket)),
            Box::new(client::query_workload_profile(socket, None)),
            Box::new(client::network_isolation(
                socket,
                darkaegis_protocol::Request::NetworkIsolationStatus,
            )),
        )),
        ReadQuery::Health(profile) | ReadQuery::Defense(profile) => {
            let status = Box::new(client::query_status(socket)?);
            let protection = Box::new(client::query_protection(socket));
            let workload = Box::new(client::query_workload_profile(socket, profile.as_deref()));
            let defense = matches!(query, ReadQuery::Defense(_));
            let isolation = Box::new(if defense {
                crate::network_isolation::history(socket)
            } else {
                client::network_isolation(
                    socket,
                    darkaegis_protocol::Request::NetworkIsolationStatus,
                )
            });
            let data = Data::Health(status, protection, workload, isolation);
            if defense {
                Ok(Data::Defense(
                    Box::new(data),
                    Box::new(client::process_response(
                        socket,
                        darkaegis_protocol::Request::ProcessResponseHistory { target: None },
                    )),
                ))
            } else {
                Ok(data)
            }
        }
        ReadQuery::Alerts {
            source,
            before,
            limit,
            severity,
            rule,
            process,
        } => {
            if *limit == 0 || *limit > super::terminal::MAX_ALERT_ROWS {
                return Err("invalid console alert viewport capacity".to_owned());
            }
            let mut rows: Vec<RecentAlertSummary> = Vec::with_capacity(usize::from(*limit));
            let mut cursor = before.clone();
            let mut scope = None;
            let mut retention = None;
            let mut next = None;
            #[cfg(target_os = "linux")]
            let annotations = crate::maintenance_transaction::presentation::annotations();
            let mut through = None::<u64>;
            // Carry known package observations across the four-record IPC batches.
            // Keep every intervening original and the agent's real paging cursor.
            loop {
                let remaining = usize::from(*limit).saturating_sub(rows.len());
                if remaining == 0
                    && (rows.len() >= 4096
                        || !through.is_some_and(|oldest| {
                            rows.last().is_some_and(|r| r.timestamp_unix_ms >= oldest)
                        }))
                {
                    break;
                }
                let batch = if remaining == 0 {
                    ALERT_FETCH_SIZE
                } else {
                    (remaining as u16).min(ALERT_FETCH_SIZE)
                };
                let (received, following, current_scope, current_retention) = match source {
                    AlertSource::Summaries => {
                        let response = client::list_alerts(
                            socket,
                            cursor.clone(),
                            batch,
                            *severity,
                            rule.clone(),
                            process.clone(),
                        )?;
                        (
                            response.alerts,
                            response.next_before,
                            format!(
                                "{} matching | {} retained | {} evicted | {}{}",
                                response.matching_retained,
                                response.retained,
                                response.evicted,
                                if response.persistence_enabled {
                                    "summary checkpoint"
                                } else {
                                    "current agent lifetime"
                                },
                                if response.persistence_dirty || response.checkpoint_failures > 0 {
                                    " | WARNING: checkpoint dirty/failed"
                                } else {
                                    ""
                                }
                            ),
                            if response.persistence_enabled {
                                AlertRetention::ProtectedSummaries
                            } else {
                                AlertRetention::CurrentAgentRun
                            },
                        )
                    }
                    AlertSource::Stored => {
                        let response = client::stored_alerts(
                            socket,
                            cursor.clone(),
                            batch,
                            *severity,
                            rule.clone(),
                            process.clone(),
                            None,
                        )?;
                        (
                            response.alerts,
                            response.next_before,
                            "Opt-in stored alerts | source-event bodies unavailable".to_owned(),
                            AlertRetention::StoredHistory,
                        )
                    }
                };
                if received.len() > usize::from(batch)
                    || following.as_ref().is_some_and(|id| !identifier(id, 128))
                    || stagnant_cursor(following.as_deref(), cursor.as_deref())
                    || following
                        .as_ref()
                        .is_some_and(|id| received.last().is_none_or(|row| row.alert_id != *id))
                    || received.iter().enumerate().any(|(index, row)| {
                        row.file_activity.as_ref().is_some_and(|h| !h.valid())
                            || !identifier(&row.alert_id, 128)
                            || !identifier(&row.rule_id, 128)
                            || !identifier(&row.source_event_id, 192)
                            || row.risk_score > 100
                            || row.process_pid == 0
                            || row.process_start_monotonic_ns == Some(0)
                            || severity.is_some_and(|value| value != row.severity)
                            || rule.as_ref().is_some_and(|value| value != &row.rule_id)
                            || process.as_ref().is_some_and(|value| {
                                value.pid != row.process_pid
                                    || value.generation_domain != row.process_generation_domain
                                    || Some(value.start_time_monotonic_ns)
                                        != row.process_start_monotonic_ns
                                    || darkaegis_events::source_event_boot_session_id(
                                        &row.source_event_id,
                                    ) != Some(value.boot_session_id.as_str())
                            })
                            || rows.iter().any(|seen| seen.alert_id == row.alert_id)
                            || received[..index]
                                .iter()
                                .any(|seen| seen.alert_id == row.alert_id)
                    })
                {
                    return Err("agent returned an invalid or oversized alert page".to_owned());
                }
                if received.is_empty() && following.is_some() {
                    return Err("agent returned a non-advancing alert page".to_owned());
                }
                scope.get_or_insert(current_scope);
                retention.get_or_insert(current_retention);
                #[cfg(target_os = "linux")]
                for row in &received {
                    if let Some(a) = annotations
                        .get(&row.alert_id)
                        .filter(|a| a.package_file.is_some() && a.matches(row))
                    {
                        through = Some(through.map_or(a.earliest_ms, |old| old.min(a.earliest_ms)));
                    }
                }
                rows.extend(received);
                next = following;
                if next.is_none() {
                    break;
                }
                cursor = next.clone();
            }
            Ok(Data::Alerts(AlertPage {
                original: rows.clone(),
                rows,
                next,
                scope: scope.unwrap_or_default(),
                retention: retention.unwrap_or(AlertRetention::CurrentAgentRun),
            }))
        }
        ReadQuery::Digest(q) => Ok(Data::Digest(super::indicators::load(socket, q.as_ref()))),
        ReadQuery::Evidence(book, options) => Ok(Data::Evidence(Box::new(
            crate::evidence::capture_verified(socket, &book.alert_id, *options, Some(book)),
        ))),
        ReadQuery::FollowUpReceipts(book) => Ok(Data::FollowUpReceipts(
            super::follow_up::receipts(socket, book),
        )),
        ReadQuery::Detail(id) => client::show_alert(socket, id).map(|value| {
            #[cfg(target_os = "linux")]
            let lines = {
                let mut lines =
                    crate::maintenance_transaction::presentation::detail_lines(&value.alert);
                if value.alert.file_context.is_some() {
                    lines.extend(crate::package_evidence::lines(
                        &crate::package_evidence::snapshot(&value.alert),
                    ));
                }
                lines
            };
            #[cfg(not(target_os = "linux"))]
            let lines = vec![];
            Data::Detail(Box::new(value), lines)
        }),
        ReadQuery::FaultEvidence { alert_id, event_id } => {
            client::show_fault_evidence(socket, alert_id, event_id)
                .map(|value| Data::FaultEvidence(Box::new(value)))
        }
        ReadQuery::Processes(offset) => {
            let response =
                client::query_process_tree_page(socket, None, *offset, PROCESS_PAGE_SIZE)?;
            if response.page.nodes.len() > usize::from(PROCESS_PAGE_SIZE)
                || response.page.returned_nodes != response.page.nodes.len()
                || response
                    .page
                    .nodes
                    .iter()
                    .any(|node| !node.children.is_empty())
                || response.page.next_offset.is_some_and(|next| {
                    next <= response.page.offset || u32::try_from(next).is_err()
                })
            {
                return Err("agent returned an invalid or oversized process page".to_owned());
            }
            Ok(Data::Processes(Box::new(response)))
        }
        ReadQuery::Features(process) => {
            let response = client::query_process_features(socket, process.pid)?;
            exact_feature_identity(process, response.vector.process, &response.boot_session_id)?;
            Ok(Data::Features(Box::new(response)))
        }
        ReadQuery::Ancestry(process) => {
            query_ancestry(socket, process, canceled).map(|chain| Data::Ancestry(Box::new(chain)))
        }
        ReadQuery::Activity {
            process,
            alert_id,
            before,
        } => {
            let mut identity_context = client::query_identity_context(socket, process);
            if canceled() {
                return Err("inspection superseded".into());
            }
            let history = client::query_event_history(socket, Some(process.clone()), *before);
            if let Ok(page) = &history {
                let archived = page
                    .events
                    .iter()
                    .filter_map(|item| match &item.event {
                        Event::IdentityContext(c) => Some(c.clone()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if !archived.is_empty() {
                    if identity_context.is_err() {
                        identity_context = Ok(darkaegis_protocol::IdentityContextResponse {
                            protocol_version: darkaegis_protocol::PROTOCOL_VERSION,
                            process: process.clone(),
                            status: Default::default(),
                            contexts: vec![],
                            truncated: false,
                        });
                    }
                    let Ok(r) = &mut identity_context else {
                        unreachable!()
                    };
                    for context in archived {
                        if !r
                            .contexts
                            .iter()
                            .any(|old| old.event_id == context.event_id)
                        {
                            r.contexts.push(context);
                        }
                    }
                    r.contexts
                        .sort_by_key(|c| std::cmp::Reverse(c.timestamp.observed_unix_ns));
                    if r.contexts.len() > 4 {
                        r.contexts.truncate(4);
                        r.truncated = true;
                    }
                }
            }

            if canceled() {
                return Err("inspection superseded".into());
            }
            let graph = rooted_node_with_interpreter(socket, process.pid).and_then(
                |(node, truncated, boot, interpreter, mutations)| {
                    if let Some(node) = &node {
                        exact_feature_identity(
                            process,
                            ProcessIdentity {
                                pid: node.pid,
                                start_time_monotonic_ns: node.start_time_monotonic_ns,
                                generation_domain: node.generation_domain,
                            },
                            &boot,
                        )?;
                    }
                    if boot != process.boot_session_id {
                        return Err("process boot differs".into());
                    }
                    let interpreter = interpreter
                        .into_iter()
                        .filter(|e| {
                            e.host.boot_session_id == process.boot_session_id
                                && e.process.pid == process.pid
                                && e.process.start_time_monotonic_ns
                                    == Some(process.start_time_monotonic_ns)
                                && e.process.generation_domain == process.generation_domain
                        })
                        .collect();
                    let mutations = mutations
                        .into_iter()
                        .filter(|e| {
                            e.host.boot_session_id == process.boot_session_id
                                && e.process.pid == process.pid
                                && e.process.start_time_monotonic_ns
                                    == Some(process.start_time_monotonic_ns)
                                && e.process.generation_domain == process.generation_domain
                        })
                        .collect();
                    Ok((node, truncated, interpreter, mutations))
                },
            );
            let (node,truncated,coverage,interpreter_activities,file_mutations)=match graph {
                Ok((node,truncated,interpreter,mutations))=>{let coverage=node.is_none().then(||"Process graph node no longer retained; bounded execution/file observations remain available.".into());(node,truncated,coverage,interpreter,mutations)},
                Err(error) if error.contains("(process_not_observed)") || error.contains("generation") || error.contains("boot") =>
                    (None,false,Some("The current agent graph does not retain this process identity. It may predate this agent run or have been evicted.".into()),vec![],vec![]),
                Err(error)=>return Err(error),
            };
            if canceled() {
                return Err("inspection superseded".into());
            }
            let retained_finding = alert_id
                .as_ref()
                .and_then(|id| client::show_alert(socket, id).ok())
                .map(|detail| detail.alert)
                .filter(|alert| {
                    alert.process.pid == process.pid
                        && alert.process.generation_domain == process.generation_domain
                        && alert.process.start_time_monotonic_ns
                            == Some(process.start_time_monotonic_ns)
                        && darkaegis_events::source_event_boot_session_id(&alert.event_id)
                            == Some(process.boot_session_id.as_str())
                });
            let local_user_name =
                node.as_ref()
                    .and_then(|n| n.user_id.as_deref())
                    .and_then(|uid| {
                        use std::io::Read;
                        let mut text = String::new();
                        std::fs::File::open("/etc/passwd")
                            .ok()?
                            .take(1_048_576)
                            .read_to_string(&mut text)
                            .ok()?;
                        text.lines().find_map(|line| {
                            let mut fields = line.split(':');
                            let name = fields.next()?;
                            fields.next()?;
                            (fields.next()? == uid).then(|| name.to_owned())
                        })
                    });
            let ancestry = if node.is_some() {
                query_ancestry(socket, process, canceled)
            } else {
                Err("Historical ancestry is not retained locally.".into())
            };
            let authentication = identity_context
                .as_ref()
                .map(|r| crate::authentication::for_process(socket, r))
                .unwrap_or_default();
            Ok(Data::Activity(Box::new(ActivitySnapshot {
                authentication,
                identity_context,
                interpreter_activities,
                file_mutations,
                requested: process.clone(),
                node,
                retained_finding,
                coverage,
                history,
                ancestry,
                truncated,
                local_user_name,
            })))
        }
    }
}

pub(super) struct App {
    pub hunt: super::indicators::Panel,
    pub follow_up: super::follow_up::Panel,
    pub evidence: Option<super::evidence::Panel>,
    pub defense_checked: Option<Instant>,
    pub defense_responses: Option<darkaegis_protocol::ProcessResponse>,
    pub defense_error: Option<String>,
    pub isolation: Option<darkaegis_protocol::NetworkIsolationResponse>,
    pub isolation_error: Option<String>,
    pub isolation_controls: bool,
    pub isolation_busy: bool,
    pub isolation_preview: Option<darkaegis_protocol::NetworkIsolationPreview>,
    pub isolation_duration: Option<String>,
    pub isolation_seconds: u32,
    pub isolation_reason: Option<String>,
    pub isolation_confirm: bool,
    pub isolation_action: darkaegis_protocol::NetworkIsolationAction,
    pending_isolation_inspect: Option<darkaegis_protocol::NetworkIsolationAction>,
    pending_isolation_apply: Option<(
        darkaegis_protocol::NetworkIsolationPreview,
        darkaegis_protocol::NetworkIsolationAction,
        u32,
        String,
    )>,
    pub behavior_controls: bool,
    confirm_behavior_mode: Option<(ProtectionMode, Instant)>,
    pending_behavior_mode: Option<ProtectionMode>,
    pub activity_before: Option<u64>,
    pub activity_back: Vec<Option<u64>>,
    pub activity_process: Option<AlertProcessFilter>,
    pub activity: Option<Box<ActivitySnapshot>>,
    pub view: View,
    pub status_details: bool,
    pub status_privacy: bool,
    pub help: bool,
    pub help_scroll: u16,
    pub source: AlertSource,
    pub order: AlertOrder,
    pub alert_limit: u16,
    pub severity: Option<AlertSeverity>,
    pub rule: Option<String>,
    pub process: Option<AlertProcessFilter>,
    pub before: Option<String>,
    pub back: Vec<Option<String>>,
    pub process_offset: u32,
    pub selected: usize,
    pub scroll: u16,
    pub scroll_limit: u16,
    pub detail_id: Option<String>,
    pub detail_section: DetailSection,
    pub show_evidence_ids: bool,
    pub prompt: Option<String>,
    pub feature_process: Option<AlertProcessFilter>,
    pub ancestry_process: Option<AlertProcessFilter>,
    pub feature_display: FeatureDisplay,
    pub status: Option<Box<StatusResponse>>,
    pub protection: Option<ProtectionResponse>,
    pub protection_error: Option<String>,
    pub workload: Option<darkaegis_protocol::WorkloadAuditResponse>,
    pub workload_profile: Option<String>,
    pub workload_profile_ids: Vec<String>,
    pub workload_error: Option<String>,
    pub response_preview: Option<darkaegis_protocol::ProcessResponsePreview>,
    pub response_reason: Option<String>,
    pub response_confirm: bool,
    pub response_action: darkaegis_protocol::ProcessTerminationAction,
    pending_response_inspect: Option<AlertProcessFilter>,
    pending_response_terminate: Option<(
        darkaegis_protocol::ProcessResponsePreview,
        String,
        darkaegis_protocol::ProcessTerminationAction,
    )>,
    confirm_protection_mode: Option<(ProtectionMode, Instant)>,
    pending_protection_mode: Option<ProtectionMode>,
    pub service_restart_available: bool,
    confirm_service_restart_at: Option<Instant>,
    pending_service_restart: bool,
    pub priority: Option<AlertPriorityResponse>,
    pub priority_error: Option<String>,
    priority_checked: Option<Instant>,
    priority_marker: Option<PriorityMarker>,
    pub alerts: Option<AlertPage>,
    pub group_file_repeats: bool,
    pub package_group: Option<String>,
    pub detail: Option<Box<AlertDetailResponse>>,
    pub package_evidence_lines: Vec<String>,
    pub fault_evidence_id: Option<String>,
    pub fault_evidence: Option<Box<FaultEvidenceResponse>>,
    pub processes: Option<Box<ProcessTreePageResponse>>,
    pub features: Option<Box<ProcessFeaturesResponse>>,
    pub ancestry: Option<Box<AncestryChain>>,
    related_return: Option<Box<ReturnLocation>>,
    pub error: Option<String>,
    pub note: Option<String>,
    pub revision: u64,
}

impl App {
    pub fn new() -> Self {
        Self {
            hunt: super::indicators::Panel::default(),
            follow_up: super::follow_up::Panel::default(),
            evidence: None,
            defense_checked: None,
            defense_responses: None,
            defense_error: None,
            isolation: None,
            isolation_error: None,
            isolation_controls: false,
            isolation_busy: false,
            isolation_preview: None,
            isolation_duration: None,
            isolation_seconds: 0,
            isolation_reason: None,
            isolation_confirm: false,
            isolation_action: darkaegis_protocol::NetworkIsolationAction::Isolate,
            pending_isolation_inspect: None,
            pending_isolation_apply: None,
            behavior_controls: false,
            confirm_behavior_mode: None,
            pending_behavior_mode: None,
            activity_before: None,
            activity_back: Vec::new(),
            activity_process: None,
            activity: None,
            view: View::Overview,
            status_details: false,
            status_privacy: false,
            help: false,
            help_scroll: 0,
            source: AlertSource::Summaries,
            order: AlertOrder::Newest,
            alert_limit: 4,
            severity: None,
            rule: None,
            process: None,
            before: None,
            back: Vec::new(),
            process_offset: 0,
            selected: 0,
            scroll: 0,
            scroll_limit: 512,
            detail_id: None,
            detail_section: DetailSection::All,
            show_evidence_ids: false,
            prompt: None,
            feature_process: None,
            ancestry_process: None,
            feature_display: FeatureDisplay::Triage,
            status: None,
            protection: None,
            protection_error: None,
            workload: None,
            workload_profile: None,
            workload_profile_ids: vec![],
            workload_error: None,
            response_preview: None,
            response_reason: None,
            response_confirm: false,
            response_action: Default::default(),
            pending_response_inspect: None,
            pending_response_terminate: None,
            confirm_protection_mode: None,
            pending_protection_mode: None,
            service_restart_available: false,
            confirm_service_restart_at: None,
            pending_service_restart: false,
            priority: None,
            priority_error: None,
            priority_checked: None,
            priority_marker: None,
            alerts: None,
            group_file_repeats: true,
            package_group: None,
            detail: None,
            package_evidence_lines: Vec::new(),
            fault_evidence_id: None,
            fault_evidence: None,
            processes: None,
            features: None,
            ancestry: None,
            related_return: None,
            error: None,
            note: None,
            revision: 0,
        }
    }

    pub fn query(&self) -> ReadQuery {
        if self.hunt.visible {
            return ReadQuery::Digest(self.hunt.query.clone());
        }
        if let Some(p) = &self.evidence {
            return ReadQuery::Evidence(p.book.clone(), p.options);
        }
        if let Some(book) = self.follow_up.pending() {
            return ReadQuery::FollowUpReceipts(book);
        }
        if let Some(process) = &self.activity_process {
            let alert_id = (self.view == View::Alerts)
                .then(|| {
                    self.detail_id.clone().or_else(|| {
                        self.alerts
                            .as_ref()?
                            .rows
                            .get(self.selected)
                            .map(|r| r.alert_id.clone())
                    })
                })
                .flatten();
            return ReadQuery::Activity {
                process: process.clone(),
                alert_id,
                before: self.activity_before,
            };
        }
        match self.view {
            View::Overview => {
                let q = ReadQuery::Overview {
                    refresh_priority: !self.status_details
                        && !self.status_privacy
                        && self.priority_checked.is_none_or(|when| {
                            when.elapsed()
                                >= if self.priority_error.is_some() {
                                    PRIORITY_RETRY
                                } else {
                                    PRIORITY_REFRESH
                                }
                        }),
                };
                if !self.status_details
                    && !self.status_privacy
                    && self
                        .defense_checked
                        .is_none_or(|at| at.elapsed() >= Duration::from_secs(30))
                {
                    ReadQuery::OverviewDefense(Box::new(q))
                } else {
                    q
                }
            }
            View::Defense => ReadQuery::Defense(self.workload_profile.clone()),
            View::Health => ReadQuery::Health(self.workload_profile.clone()),
            View::Alerts => match (
                self.ancestry_process.clone(),
                self.feature_process.clone(),
                &self.detail_id,
                &self.fault_evidence_id,
            ) {
                (Some(process), _, _, _) => ReadQuery::Ancestry(process),
                (None, Some(process), _, _) => ReadQuery::Features(process),
                (None, None, Some(alert_id), Some(event_id)) => ReadQuery::FaultEvidence {
                    alert_id: alert_id.clone(),
                    event_id: event_id.clone(),
                },
                (None, None, Some(id), None) => ReadQuery::Detail(id.clone()),
                (None, None, None, _) => ReadQuery::Alerts {
                    source: self.source,
                    before: self.before.clone(),
                    limit: self.alert_limit,
                    severity: self.severity,
                    rule: self.rule.clone(),
                    process: self.process.clone(),
                },
            },
            View::Processes => self.ancestry_process.clone().map_or_else(
                || {
                    self.feature_process.clone().map_or_else(
                        || ReadQuery::Processes(self.process_offset),
                        ReadQuery::Features,
                    )
                },
                ReadQuery::Ancestry,
            ),
        }
    }

    pub fn priority_age_seconds(&self) -> Option<u64> {
        self.priority_checked
            .map(|checked| checked.elapsed().as_secs())
    }

    /// An ancestry view is an explicit, sequential read, not a poll loop.
    pub fn auto_refresh(&self) -> bool {
        if self.hunt.visible || self.follow_up.visible() || self.evidence.is_some() {
            return false;
        }
        self.activity_process.is_none()
            && self.feature_process.is_none()
            && self.ancestry_process.is_none()
            && self.fault_evidence_id.is_none()
    }

    pub fn showing_related_alerts(&self) -> bool {
        self.related_return.is_some()
    }

    pub fn receive(&mut self, data: Result<Data, String>) {
        self.error = None;
        match data {
            Ok(Data::Defense(inner, responses)) => {
                self.receive(Ok(*inner));
                match *responses {
                    Ok(r) => {
                        self.defense_responses = Some(r);
                        self.defense_error = None;
                    }
                    Err(e) => {
                        self.defense_responses = None;
                        self.defense_error = Some(e);
                    }
                }
            }
            Ok(Data::OverviewDefense(inner, p, w, i)) => {
                self.receive(Ok(*inner));
                if let Some(status) = self.status.clone() {
                    self.receive(Ok(Data::Health(status, p, w, i)));
                }
            }
            Err(error) => {
                if self.follow_up.resumed.is_some() && matches!(self.query(), ReadQuery::Detail(_))
                {
                    self.detail = None;
                    self.package_evidence_lines.clear();
                }
                if matches!(self.view, View::Overview | View::Health | View::Defense) {
                    self.priority = None;
                    self.priority_checked = None;
                    self.priority_marker = None;
                    self.priority_error = Some("local read failed; retrying".to_owned());
                }
                self.error = Some(error);
            }
            Ok(Data::Overview(status, priority)) => {
                let marker = PriorityMarker::from_status(&status);
                if self
                    .status
                    .as_ref()
                    .is_some_and(|previous| previous.pid != status.pid)
                {
                    self.priority = None;
                    self.priority_checked = None;
                    self.priority_marker = None;
                    self.priority_error = Some("agent restarted; refreshing priority".to_owned());
                }
                self.status = Some(status);
                if let Some(priority) = priority {
                    self.priority_checked = Some(Instant::now());
                    self.priority_marker = Some(marker);
                    match priority {
                        Ok(value) => {
                            self.priority = Some(value);
                            self.priority_error = None;
                        }
                        Err(error) => {
                            self.priority = None;
                            self.priority_error = Some(error);
                        }
                    }
                    self.defense_checked = None;
                    self.protection = None;
                    self.workload = None;
                    self.isolation = None;
                } else if self
                    .priority_marker
                    .is_some_and(|previous| previous != marker)
                {
                    self.priority = None;
                    self.priority_checked = None;
                    self.priority_marker = None;
                    self.priority_error =
                        Some("retained alert state changed; refreshing priority".to_owned());
                }
            }
            Ok(Data::Health(status, protection, workload, isolation)) => {
                self.defense_checked = Some(Instant::now());
                match *isolation {
                    Ok(r) => {
                        self.isolation = Some(r);
                        self.isolation_error = None;
                    }
                    Err(e) => {
                        self.isolation = None;
                        self.isolation_error = Some(e);
                    }
                }
                match *workload {
                    Ok(value) => {
                        self.workload_profile_ids =
                            value.profiles.iter().map(|p| p.id.clone()).collect();
                        self.workload = Some(value);
                        self.workload_error = None;
                    }
                    Err(error) => {
                        self.workload = None;
                        self.workload_error = Some(error);
                    }
                }
                self.status = Some(status);
                match *protection {
                    Ok(response) => {
                        self.protection = Some(response);
                        self.protection_error = None;
                    }
                    Err(error) => {
                        self.protection = None;
                        self.protection_error = Some(error);
                    }
                }
            }
            Ok(Data::Digest(result)) => self.hunt.received(result),
            Ok(Data::Evidence(result)) => {
                if let Some(p) = &mut self.evidence {
                    p.receive(*result);
                }
            }
            Ok(Data::FollowUpReceipts(result)) => self.follow_up.received(result),
            Ok(Data::Detail(value, lines)) => {
                if let Some(book) = &self.follow_up.resumed {
                    if let Err(error) = book.verify(&value.alert) {
                        self.detail = None;
                        self.package_evidence_lines.clear();
                        self.error = Some(error);
                        return;
                    }
                }
                self.detail = Some(value);
                self.package_evidence_lines = lines;
            }
            Ok(Data::FaultEvidence(value)) => self.fault_evidence = Some(value),
            Ok(Data::Alerts(mut page)) => {
                let previous = self
                    .alerts
                    .as_ref()
                    .and_then(|page| page.rows.get(self.selected))
                    .map(|row| row.alert_id.clone());
                apply_repeat_view(
                    &mut page,
                    self.group_file_repeats,
                    self.order,
                    self.package_group.as_deref(),
                );
                self.selected = previous
                    .and_then(|id| page.rows.iter().position(|row| row.alert_id == id))
                    .unwrap_or(0);
                self.alerts = Some(page);
            }
            Ok(Data::Processes(page)) => {
                let previous = self
                    .processes
                    .as_ref()
                    .and_then(|page| page.page.nodes.get(self.selected))
                    .map(|node| {
                        (
                            node.generation_domain,
                            node.pid,
                            node.start_time_monotonic_ns,
                        )
                    });
                self.selected = previous
                    .and_then(|identity| {
                        page.page.nodes.iter().position(|node| {
                            (
                                node.generation_domain,
                                node.pid,
                                node.start_time_monotonic_ns,
                            ) == identity
                        })
                    })
                    .unwrap_or(0);
                self.processes = Some(page);
            }
            Ok(Data::Features(value)) => self.features = Some(value),
            Ok(Data::Ancestry(value)) => self.ancestry = Some(value),
            Ok(Data::Activity(value)) => self.activity = Some(value),
        }
    }

    pub fn take_protection_action(&mut self) -> Option<(ProtectionMode, u64, u64)> {
        let mode = self.pending_protection_mode.take()?;
        let current = self.protection.as_ref()?;
        Some((mode, current.policy_version, current.mode_generation))
    }
    pub fn take_behavior_action(&mut self) -> Option<(ProtectionMode, u64, u64, String)> {
        let mode = self.pending_behavior_mode.take()?;
        let response = self.workload.as_ref()?;
        if response.profile_id != self.workload_profile {
            self.note = Some("Profile changed; refresh its policy before acting.".into());
            return None;
        }
        let status = response.status.behavior_policy.as_ref()?;
        Some((
            mode,
            status.policy_version,
            status.mode_generation,
            status.policy_fingerprint.clone(),
        ))
    }
    pub fn behavior_action_result(
        &mut self,
        result: Result<darkaegis_protocol::WorkloadAuditResponse, String>,
    ) {
        self.confirm_behavior_mode = None;
        if result
            .as_ref()
            .is_ok_and(|r| r.profile_id != self.workload_profile)
        {
            self.note = Some("Profile response superseded; refresh the selected scope.".into());
            return;
        }
        match result {
            Ok(response) => {
                self.note = Some(format!(
                    "Behavior policy {} persisted.",
                    response
                        .status
                        .behavior_policy
                        .as_ref()
                        .map(|p| p.mode.as_str())
                        .unwrap_or("unavailable")
                ));
                self.workload = Some(response);
            }
            Err(error) => self.note = Some(format!("Behavior mode refused: {error}")),
        }
    }

    pub fn take_response_inspect(&mut self) -> Option<AlertProcessFilter> {
        self.pending_response_inspect.take()
    }
    pub fn take_isolation_inspect(&mut self) -> Option<darkaegis_protocol::NetworkIsolationAction> {
        self.pending_isolation_inspect.take()
    }
    pub fn take_isolation_apply(
        &mut self,
    ) -> Option<(
        darkaegis_protocol::NetworkIsolationPreview,
        darkaegis_protocol::NetworkIsolationAction,
        u32,
        String,
    )> {
        self.pending_isolation_apply.take()
    }
    pub fn isolation_inspected(
        &mut self,
        action: darkaegis_protocol::NetworkIsolationAction,
        result: Result<darkaegis_protocol::NetworkIsolationResponse, String>,
    ) {
        self.isolation_busy = false;
        match result {
            Ok(mut r) => {
                let permitted = if action == darkaegis_protocol::NetworkIsolationAction::Isolate {
                    r.preview.as_ref().is_some_and(|p| p.ready)
                } else {
                    r.status.release_available
                };
                if matches!(self.view, View::Health | View::Defense)
                    && self.isolation_controls
                    && permitted
                {
                    self.isolation_action = action;
                    self.isolation_preview = r.preview.take();
                    self.isolation_confirm = false;
                    if action == darkaegis_protocol::NetworkIsolationAction::Isolate {
                        self.isolation_duration = Some(r.status.default_lease_seconds.to_string());
                        self.isolation_reason = None;
                    } else {
                        self.isolation_reason = Some(String::new());
                        self.isolation_duration = None;
                    }
                    self.note = None;
                } else {
                    self.note = Some(if permitted {
                        "Network inspection complete; return to Health and press n to inspect again.".into()
                    } else {
                        format!(
                            "Network isolation unavailable: {}. Configure prevention.network_isolation and explicit management paths.",
                            r.preview
                                .as_ref()
                                .and_then(|p| p.refusal.as_deref())
                                .unwrap_or("kernel state unavailable")
                        )
                    });
                }
                self.isolation = Some(r);
            }
            Err(error) => self.note = Some(format!("Network inspection failed: {error}")),
        }
    }
    pub fn isolation_completed(
        &mut self,
        result: Result<darkaegis_protocol::NetworkIsolationResponse, String>,
    ) {
        self.isolation_busy = false;
        match result {
            Ok(r) => {
                self.note = Some(
                    r.record
                        .as_ref()
                        .map(|v| {
                            format!(
                                "Network response: {} · {} · receipt durable {}",
                                v.outcome,
                                v.detail.as_deref().unwrap_or("no detail"),
                                v.outcome_durable
                            )
                        })
                        .unwrap_or_else(|| {
                            "Agent omitted isolation receipt; inspect history.".into()
                        }),
                );
                self.isolation = Some(r);
            }
            Err(error) => {
                self.note = Some(format!(
                    "Network outcome not confirmed: {error}. Inspect isolation status/history; never assume release."
                ))
            }
        }
    }
    pub fn take_response_terminate(
        &mut self,
    ) -> Option<(
        darkaegis_protocol::ProcessResponsePreview,
        String,
        darkaegis_protocol::ProcessTerminationAction,
    )> {
        self.pending_response_terminate.take()
    }
    pub fn response_inspected(
        &mut self,
        result: Result<darkaegis_protocol::ProcessResponsePreview, String>,
    ) {
        match result{
            Ok(preview) if self.response_action==darkaegis_protocol::ProcessTerminationAction::Kill && !preview.force_termination_available=>self.note=Some("Force termination unavailable: enable separate host consent and verify exact execution identity.".into()),
            Ok(preview) if preview.ready=>{self.note=Some(format!("{} PID {} · UID {} · {}. Enter a reason below.",self.response_action.signal_name(),preview.target.pid,preview.user_id.unwrap_or(0),preview.executable.as_deref().unwrap_or("unknown")));self.response_preview=Some(preview);self.response_reason=Some(String::new());},
            Ok(preview)=>self.note=Some(format!("Termination unavailable: {}",preview.refusal.unwrap_or_default())),
            Err(error)=>self.note=Some(format!("Inspection failed: {error}")),
        }
    }
    pub fn response_completed(
        &mut self,
        result: Result<darkaegis_protocol::ProcessResponse, String>,
    ) {
        self.note = Some(match result {
            Ok(result) => result
                .record
                .map_or("Agent omitted response result".into(), |r| {
                    format!(
                        "PID {}: {} · signal acknowledged={} · exit confirmed={}{}",
                        r.request.preview.target.pid,
                        crate::behavior_policy::outcome_label(
                            &r.outcome,
                            r.signal_sent,
                            r.exit_confirmed
                        ),
                        r.signal_sent,
                        r.exit_confirmed,
                        r.detail.map_or(String::new(), |s| format!(" · {s}"))
                    )
                }),
            Err(error) => {
                format!("Termination not confirmed: {error}. Inspect dactl response history.")
            }
        });
    }

    pub fn take_service_restart_action(&mut self) -> bool {
        std::mem::take(&mut self.pending_service_restart)
    }

    pub fn service_restart_result(&mut self, result: Result<(), String>) {
        self.note = Some(match result {
            Ok(()) => {
                "Agent service restart requested; wait for the new agent response.".to_owned()
            }
            Err(error) => format!("Agent service restart failed: {error}"),
        });
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn protection_action_result(&mut self, result: Result<ProtectionResponse, String>) {
        match result {
            Ok(response) => {
                self.note = Some(format!(
                    "Protection mode is now {} and persisted locally.",
                    response.mode
                ));
                self.protection = Some(response);
                self.protection_error = None;
            }
            Err(error) => {
                self.note = Some(format!("Protection change failed: {error}"));
            }
        }
        self.revision = self.revision.wrapping_add(1);
    }

    pub(super) fn changed(&mut self) {
        if self
            .follow_up
            .resumed
            .as_ref()
            .is_some_and(|b| Some(&b.alert_id) != self.detail_id.as_ref())
        {
            self.follow_up.resumed = None;
        }
        self.revision = self.revision.wrapping_add(1);
        self.error = None;
        self.scroll = 0;
        self.note = None;
    }

    pub fn set_scroll_limit(&mut self, limit: u16) {
        self.scroll_limit = limit;
        self.scroll = self.scroll.min(self.scroll_limit);
        if self.help {
            self.help_scroll = self.help_scroll.min(self.scroll_limit);
        }
    }

    fn reset_alerts(&mut self) {
        self.package_group = None;
        self.before = None;
        self.back.clear();
        self.alerts = None;
        self.detail_id = None;
        self.detail_section = DetailSection::All;
        self.detail = None;
        self.fault_evidence_id = None;
        self.fault_evidence = None;
        self.feature_process = None;
        self.ancestry_process = None;
        self.activity_process = None;
        self.activity = None;
        self.feature_display = FeatureDisplay::Triage;
        self.features = None;
        self.ancestry = None;
        self.selected = 0;
        self.changed();
    }

    pub fn set_alert_limit(&mut self, limit: u16) {
        let limit = limit.clamp(1, super::terminal::MAX_ALERT_ROWS);
        if self.alert_limit != limit {
            self.alert_limit = limit;
            if self.view == View::Alerts && self.detail_id.is_none() {
                self.reset_alerts();
                self.note = Some("Resize: alert paging reset to newest.".to_owned());
            }
        }
    }

    pub fn key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return true;
        }
        if self.hunt.visible {
            return super::indicators::key(self, key);
        }
        if let Some(quit) = super::evidence::key(self, key) {
            return quit;
        }
        if let Some(quit) = super::follow_up::key(self, key) {
            return quit;
        }
        if self.isolation_duration.is_some() || self.isolation_reason.is_some() {
            if key.kind != KeyEventKind::Press {
                return false;
            }
            match key.code {
                KeyCode::PageDown => {
                    self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit);
                    return false;
                }
                KeyCode::PageUp => {
                    self.scroll = self.scroll.saturating_sub(8);
                    return false;
                }
                _ => {}
            }
            if key.code == KeyCode::Esc {
                self.isolation_duration = None;
                self.isolation_reason = None;
                self.isolation_preview = None;
                self.isolation_confirm = false;
                self.note = Some("Network response cancelled before submission.".into());
            } else if let Some(duration) = self.isolation_duration.as_mut() {
                match key.code {
                    KeyCode::Char(c) if c.is_ascii_digit() && duration.len() < 3 => {
                        duration.push(c)
                    }
                    KeyCode::Backspace => {
                        duration.pop();
                    }
                    KeyCode::Enter => {
                        let seconds = duration.parse::<u32>().ok();
                        let max = self
                            .isolation
                            .as_ref()
                            .map_or(0, |r| r.status.max_lease_seconds);
                        if let Some(s) = seconds.filter(|s| (5..=max).contains(s)) {
                            self.isolation_seconds = s;
                            self.isolation_duration = None;
                            self.isolation_reason = Some(String::new());
                        } else {
                            self.note = Some(format!("Choose a lease of 5–{max} seconds."));
                        }
                    }
                    _ => {}
                }
            } else if self.isolation_confirm {
                if key.code == KeyCode::Char('y') {
                    if let (Some(preview), Some(reason)) =
                        (self.isolation_preview.take(), self.isolation_reason.take())
                    {
                        self.pending_isolation_apply = Some((
                            preview,
                            self.isolation_action,
                            if self.isolation_action
                                == darkaegis_protocol::NetworkIsolationAction::Isolate
                            {
                                self.isolation_seconds
                            } else {
                                0
                            },
                            reason,
                        ));
                    }
                    self.isolation_confirm = false;
                }
            } else {
                match key.code {
                    KeyCode::Char(c) if !c.is_control() => {
                        if let Some(s) = self.isolation_reason.as_mut() {
                            if s.len() + c.len_utf8() <= 500 {
                                s.push(c);
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        if let Some(s) = self.isolation_reason.as_mut() {
                            s.pop();
                        }
                    }
                    KeyCode::Enter
                        if self
                            .isolation_reason
                            .as_ref()
                            .is_some_and(|s| !s.trim().is_empty()) =>
                    {
                        self.isolation_confirm = true
                    }
                    _ => {}
                }
            }
            return false;
        }
        if self.response_reason.is_some() {
            if key.kind != KeyEventKind::Press {
                return false;
            }
            if key.code == KeyCode::Esc {
                self.response_reason = None;
                self.response_preview = None;
                self.response_confirm = false;
                self.note = Some("Termination cancelled.".into());
            } else if self.response_confirm {
                if key.code == KeyCode::Char('y') {
                    if let (Some(preview), Some(reason)) =
                        (self.response_preview.take(), self.response_reason.take())
                    {
                        self.pending_response_terminate =
                            Some((preview, reason, self.response_action));
                    }
                    self.response_confirm = false;
                }
            } else {
                match key.code {
                    KeyCode::Char(c) if !c.is_control() => {
                        if let Some(s) = self.response_reason.as_mut() {
                            if s.len() + c.len_utf8() <= 500 {
                                s.push(c);
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        if let Some(s) = self.response_reason.as_mut() {
                            s.pop();
                        }
                    }
                    KeyCode::Enter
                        if self
                            .response_reason
                            .as_ref()
                            .is_some_and(|s| !s.trim().is_empty()) =>
                    {
                        self.response_confirm = true
                    }
                    _ => {}
                }
            }
            return false;
        }
        if matches!(key.code, KeyCode::Char('?') | KeyCode::F(1)) {
            self.confirm_behavior_mode = None;
            self.confirm_protection_mode = None;
            self.confirm_service_restart_at = None;
            self.help = !self.help;
            self.help_scroll = 0;
            return false;
        }
        if self.help {
            match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Esc => self.help = false,
                KeyCode::Down | KeyCode::Char('j') => {
                    self.help_scroll = self.help_scroll.saturating_add(1).min(self.scroll_limit);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.help_scroll = self.help_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.help_scroll = self.help_scroll.saturating_add(8).min(self.scroll_limit);
                }
                KeyCode::PageUp => self.help_scroll = self.help_scroll.saturating_sub(8),
                KeyCode::Home => self.help_scroll = 0,
                _ => {}
            }
            return false;
        }
        if self.prompt.is_none()
            && matches!(key.code, KeyCode::Char('t' | 'T'))
            && key.kind == KeyEventKind::Press
        {
            self.response_action = if key.code == KeyCode::Char('T') {
                darkaegis_protocol::ProcessTerminationAction::Kill
            } else {
                darkaegis_protocol::ProcessTerminationAction::Terminate
            };
            let selected = if self.view == View::Processes {
                self.selected_graph_process()
            } else if self.view == View::Alerts && self.detail_id.is_some() {
                self.selected_alert_process()
            } else {
                None
            };
            if let Some((boot_session_id, generation_domain, pid, Some(start_time_monotonic_ns))) =
                selected
            {
                self.pending_response_inspect = Some(AlertProcessFilter {
                    boot_session_id,
                    generation_domain,
                    pid,
                    start_time_monotonic_ns,
                });
                self.note = Some(format!(
                    "Inspecting PID {pid} for explicit {}…",
                    self.response_action.signal_name()
                ));
            } else {
                self.note = Some(
                    "Select a process or open an alert with an exact process generation first."
                        .into(),
                );
            }
            return false;
        }
        if let Some(prompt) = &mut self.prompt {
            match key.code {
                KeyCode::Esc => self.prompt = None,
                KeyCode::Enter => {
                    let value = self.prompt.take().unwrap_or_default();
                    self.rule = if value.is_empty() { None } else { Some(value) };
                    self.reset_alerts();
                }
                KeyCode::Backspace => {
                    prompt.pop();
                }
                KeyCode::Char(c)
                    if prompt.len() < 128
                        && (c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')) =>
                {
                    prompt.push(c)
                }
                _ => {}
            }
            return false;
        }
        if key.code == KeyCode::Char('6') && key.kind == KeyEventKind::Press {
            self.confirm_behavior_mode = None;
            self.confirm_protection_mode = None;
            self.confirm_service_restart_at = None;
            self.hunt.visible = true;
            self.changed();
            return false;
        }
        if self.fault_evidence_id.is_some() {
            match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Esc => {
                    self.fault_evidence_id = None;
                    self.fault_evidence = None;
                    self.changed();
                }
                KeyCode::Char('r') => {
                    self.fault_evidence = None;
                    self.changed();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = self.scroll.saturating_add(1).min(self.scroll_limit);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.scroll = self.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit);
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
                KeyCode::Home => self.scroll = 0,
                _ => {}
            }
            return false;
        }
        if key.code == KeyCode::Esc
            && (self.activity_process.is_some()
                || self.feature_process.is_some()
                || self.ancestry_process.is_some())
        {
            self.activity_process = None;
            self.activity = None;
            self.activity_before = None;
            self.activity_back.clear();
            self.feature_process = None;
            self.features = None;
            self.ancestry_process = None;
            self.ancestry = None;
            self.changed();
            return false;
        }
        if matches!(key.code, KeyCode::Char('i' | 'w' | 'a'))
            && matches!(self.view, View::Alerts | View::Processes)
        {
            if key.code == KeyCode::Char('i')
                && self.activity_process.is_some()
                && self.activity.as_ref().is_some_and(|a| a.node.is_none())
            {
                self.note=Some("Current-run features are unavailable for this historical process. Stored memory/image observations remain in activity history.".into());
                return false;
            }
            let selected = self
                .activity_process
                .as_ref()
                .or(self.feature_process.as_ref())
                .or(self.ancestry_process.as_ref())
                .cloned()
                .or_else(|| {
                    let selected = if self.view == View::Alerts {
                        self.selected_alert_process()
                    } else {
                        self.selected_graph_process()
                    };
                    selected.and_then(|(boot_session_id, generation_domain, pid, start)| {
                        start.map(|start_time_monotonic_ns| AlertProcessFilter {
                            boot_session_id,
                            generation_domain,
                            pid,
                            start_time_monotonic_ns,
                        })
                    })
                });
            if let Some(process) = selected {
                self.activity_process = None;
                self.activity = None;
                self.activity_before = None;
                self.activity_back.clear();
                self.feature_process = None;
                self.features = None;
                self.ancestry_process = None;
                self.ancestry = None;
                self.feature_display = FeatureDisplay::Triage;
                match key.code {
                    KeyCode::Char('i') => self.feature_process = Some(process),
                    KeyCode::Char('a') => self.ancestry_process = Some(process),
                    _ => self.activity_process = Some(process),
                }
                self.changed();
            } else {
                self.note = Some(
                    "Known boot and process generation are required; PID-only inspection refused."
                        .into(),
                );
            }
            return false;
        }
        if self.activity_process.is_some() {
            match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Esc => {
                    self.activity_process = None;
                    self.activity = None;
                    self.changed();
                }
                KeyCode::Char('r') => {
                    self.activity = None;
                    self.activity_before = None;
                    self.activity_back.clear();
                    self.changed();
                }
                KeyCode::Char('n') => {
                    if let Some(next) = self
                        .activity
                        .as_ref()
                        .and_then(|a| a.history.as_ref().ok())
                        .and_then(|h| h.next_before)
                    {
                        if self.activity_back.len() == MAX_BACK_PAGES {
                            self.activity_back.remove(0);
                        }
                        self.activity_back.push(self.activity_before);
                        self.activity_before = Some(next);
                        self.activity = None;
                        self.changed();
                    }
                }
                KeyCode::Char('p') => {
                    if let Some(before) = self.activity_back.pop() {
                        self.activity_before = before;
                        self.activity = None;
                        self.changed();
                    }
                }
                KeyCode::Char('i') => {
                    if self.activity.as_ref().is_some_and(|a| a.node.is_none()) {
                        self.note=Some("Current-run features are unavailable for this historical process. Stored memory/image observations remain in activity history.".into());
                    } else {
                        self.feature_process = self.activity_process.take();
                        self.activity = None;
                        self.features = None;
                        self.changed();
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = self.scroll.saturating_add(1).min(self.scroll_limit)
                }
                KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
                KeyCode::PageDown => {
                    self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit)
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
                KeyCode::Home => self.scroll = 0,
                _ => {}
            }
            return false;
        }
        if key.code == KeyCode::Char('w') && self.prompt.is_none() {
            if !matches!(self.view, View::Alerts | View::Processes) {
                self.note = Some(
                    "Activity: open Alerts (2) or Processes (3), select a row, then press w."
                        .into(),
                );
                return false;
            }
            let selected = self
                .feature_process
                .as_ref()
                .or(self.ancestry_process.as_ref())
                .map(|p| {
                    (
                        p.boot_session_id.clone(),
                        p.generation_domain,
                        p.pid,
                        Some(p.start_time_monotonic_ns),
                    )
                })
                .or_else(|| {
                    if self.view == View::Alerts {
                        self.selected_alert_process()
                    } else {
                        self.selected_graph_process()
                    }
                });
            if let Some((boot_session_id, generation_domain, pid, Some(start_time_monotonic_ns))) =
                selected
            {
                self.activity_process = Some(AlertProcessFilter {
                    boot_session_id,
                    generation_domain,
                    pid,
                    start_time_monotonic_ns,
                });
                self.activity_before = None;
                self.activity_back.clear();
                self.feature_process = None;
                self.features = None;
                self.ancestry_process = None;
                self.ancestry = None;
                self.activity = None;
                self.changed();
            } else {
                self.note = Some(
                    "Known boot and process generation are required for activity inspection."
                        .into(),
                );
            }
            return false;
        }
        if self.ancestry_process.is_some() {
            match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Esc => {
                    self.ancestry_process = None;
                    self.activity_process = None;
                    self.activity = None;
                    self.ancestry = None;
                    self.changed();
                }
                KeyCode::Char('r') => {
                    self.ancestry = None;
                    self.changed();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = self.scroll.saturating_add(1).min(self.scroll_limit);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.scroll = self.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit);
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
                KeyCode::Home => self.scroll = 0,
                _ => {}
            }
            return false;
        }
        if self.feature_process.is_some() {
            match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Char('f') => {
                    self.feature_display = self.feature_display.next();
                    self.scroll = 0;
                }
                KeyCode::Esc => {
                    self.feature_process = None;
                    self.features = None;
                    self.changed();
                }
                KeyCode::Char('r') => {
                    self.features = None;
                    self.changed();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.scroll = self.scroll.saturating_add(1).min(self.scroll_limit);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.scroll = self.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit);
                }
                KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
                KeyCode::Home => self.scroll = 0,
                _ => {}
            }
            return false;
        }
        if self.view == View::Alerts && self.detail_id.is_some() {
            match key.code {
                KeyCode::Char('v') => {
                    self.show_evidence_ids = !self.show_evidence_ids;
                    self.scroll = 0;
                    return false;
                }
                KeyCode::Char(']') => {
                    self.detail_section = self.detail_section.next();
                    self.scroll = 0;
                    return false;
                }
                KeyCode::Char('[') => {
                    self.detail_section = self.detail_section.previous();
                    self.scroll = 0;
                    return false;
                }
                KeyCode::Char('0') => {
                    self.detail_section = DetailSection::All;
                    self.scroll = 0;
                    return false;
                }
                _ => {}
            }
        }
        if matches!(self.view, View::Health | View::Defense) && key.kind == KeyEventKind::Press {
            if self.behavior_controls && matches!(key.code, KeyCode::Char('[') | KeyCode::Char(']'))
            {
                if self.workload_profile_ids.is_empty() {
                    self.note = Some("No named workload profiles are configured.".into());
                    return false;
                }
                let mut choices = vec![None];
                choices.extend(self.workload_profile_ids.iter().cloned().map(Some));
                let index = choices
                    .iter()
                    .position(|id| id == &self.workload_profile)
                    .unwrap_or(0);
                let next = if key.code == KeyCode::Char(']') {
                    (index + 1) % choices.len()
                } else {
                    (index + choices.len() - 1) % choices.len()
                };
                self.workload_profile = choices[next].clone();
                self.confirm_behavior_mode = None;
                self.pending_behavior_mode = None;
                self.workload = None;
                self.workload_error = None;
                self.revision = self.revision.wrapping_add(1);
                self.note = Some(format!(
                    "Selected profile {}. Refreshing its independent policy.",
                    self.workload_profile.as_deref().unwrap_or("default")
                ));
                return false;
            }
            if key.code == KeyCode::Char('n') || key.code == KeyCode::Esc && self.isolation_controls
            {
                self.isolation_controls =
                    key.code == KeyCode::Char('n') && !self.isolation_controls;
                self.behavior_controls = false;
                self.confirm_behavior_mode = None;
                self.confirm_protection_mode = None;
                self.note=Some(if self.isolation_controls{"Network controls: i inspect/isolate or renew; o inspect/release; Esc execution controls."}else{"Execution protection controls selected."}.into());
                return false;
            }
            if self.isolation_controls {
                if matches!(key.code, KeyCode::Char('i') | KeyCode::Char('o')) {
                    if self.isolation_busy {
                        self.note=Some("Network response pending; await its receipt or inspect history afterward.".into());
                    } else {
                        self.pending_isolation_inspect = Some(if key.code == KeyCode::Char('i') {
                            darkaegis_protocol::NetworkIsolationAction::Isolate
                        } else {
                            darkaegis_protocol::NetworkIsolationAction::Release
                        });
                    }
                    return false;
                }
                if matches!(key.code, KeyCode::Char('a') | KeyCode::Char('e')) {
                    return false;
                }
            }
            if key.code == KeyCode::Char('b')
                || (key.code == KeyCode::Esc && self.behavior_controls)
            {
                self.isolation_controls = false;
                self.behavior_controls = key.code == KeyCode::Char('b') && !self.behavior_controls;
                self.confirm_behavior_mode = None;
                self.confirm_protection_mode = None;
                self.note=Some(if self.behavior_controls{"Behavior controls selected: o Off immediately; a Audit or e Enforce twice to confirm."}else{"Execution protection controls selected."}.into());
                return false;
            }
            if self.behavior_controls {
                let requested = match key.code {
                    KeyCode::Char('o') => Some(ProtectionMode::Off),
                    KeyCode::Char('a') => Some(ProtectionMode::Audit),
                    KeyCode::Char('e') => Some(ProtectionMode::Enforce),
                    _ => None,
                };
                if let Some(mode) = requested {
                    if !self
                        .workload
                        .as_ref()
                        .and_then(|w| w.status.behavior_policy.as_ref())
                        .is_some_and(|p| p.control_available)
                    {
                        self.note=Some("Behavior control needs an explicitly configured workload profile and exact collectors.".into());
                    } else if mode == ProtectionMode::Off
                        || self.confirm_behavior_mode.is_some_and(|(previous, at)| {
                            previous == mode && at.elapsed() <= PROTECTION_CONFIRM_WINDOW
                        })
                    {
                        self.pending_behavior_mode = Some(mode);
                        self.confirm_behavior_mode = None;
                    } else {
                        let signal = self
                            .workload
                            .as_ref()
                            .and_then(|w| w.status.behavior_policy.as_ref())
                            .map(|p| p.action.signal_name())
                            .unwrap_or("signal");
                        self.confirm_behavior_mode = Some((mode, Instant::now()));
                        self.note = Some(format!(
                            "Press {} again within 10 seconds for behavior {}. Enforce uses the configured {} action.",
                            if mode == ProtectionMode::Audit {
                                'a'
                            } else {
                                'e'
                            },
                            mode.as_str(),
                            signal
                        ));
                    }
                    return false;
                }
                self.confirm_behavior_mode = None;
            }
            if key.code == KeyCode::Char('x') {
                self.confirm_protection_mode = None;
                if !self.service_restart_available {
                    self.note = Some(
                        "Service restart is available only for the installed local agent socket."
                            .to_owned(),
                    );
                } else if self
                    .confirm_service_restart_at
                    .is_some_and(|at| at.elapsed() <= PROTECTION_CONFIRM_WINDOW)
                {
                    self.pending_service_restart = true;
                    self.confirm_service_restart_at = None;
                    self.note = Some("Requesting agent service restart…".to_owned());
                } else {
                    self.confirm_service_restart_at = Some(Instant::now());
                    self.note = Some(
                        "Press x again within 10 seconds to restart darkaegis-agent.service."
                            .to_owned(),
                    );
                }
                return false;
            }
            let requested = match key.code {
                KeyCode::Char('o') => Some(ProtectionMode::Off),
                KeyCode::Char('a') => Some(ProtectionMode::Audit),
                KeyCode::Char('e') => Some(ProtectionMode::Enforce),
                _ => None,
            };
            if let Some(mode) = requested {
                self.confirm_service_restart_at = None;
                if !self
                    .protection
                    .as_ref()
                    .is_some_and(|status| status.control_available)
                {
                    self.note = Some("Persistent protection control is unavailable; configure a staged policy and local mode state first.".to_owned());
                } else if self
                    .protection
                    .as_ref()
                    .is_some_and(|status| status.mode == mode.as_str())
                {
                    self.note = Some(format!("Protection is already {}.", mode.as_str()));
                    self.confirm_protection_mode = None;
                } else if self.confirm_protection_mode.is_some_and(|(candidate, at)| {
                    candidate == mode && at.elapsed() <= PROTECTION_CONFIRM_WINDOW
                }) {
                    self.pending_protection_mode = Some(mode);
                    self.confirm_protection_mode = None;
                    self.note = Some(format!("Applying {} protection mode…", mode.as_str()));
                } else {
                    self.confirm_protection_mode = Some((mode, Instant::now()));
                    self.note = Some(format!(
                        "Press {} again within 10 seconds to confirm changing protection to {}.",
                        match mode {
                            ProtectionMode::Off => "o",
                            ProtectionMode::Audit => "a",
                            ProtectionMode::Enforce => "e",
                        },
                        mode.as_str()
                    ));
                }
                return false;
            }
        }
        self.confirm_protection_mode = None;
        self.confirm_service_restart_at = None;
        match key.code {
            KeyCode::Char('q') => return true,
            KeyCode::Char('d')
                if matches!(self.view, View::Overview | View::Health | View::Defense) =>
            {
                self.status_details = !self.status_details;
                self.status_privacy = false;
                self.scroll = 0;
            }
            KeyCode::Char('p') if self.view == View::Overview => {
                self.status_privacy = !self.status_privacy;
                self.status_details = false;
                self.scroll = 0;
            }
            KeyCode::Char('c' | 'h' | 'm' | 'l' | 'i')
                if self.view == View::Overview && !self.status_details && !self.status_privacy =>
            {
                self.severity = match key.code {
                    KeyCode::Char('c') => Some(AlertSeverity::Critical),
                    KeyCode::Char('h') => Some(AlertSeverity::High),
                    KeyCode::Char('m') => Some(AlertSeverity::Medium),
                    KeyCode::Char('l') => Some(AlertSeverity::Low),
                    _ => Some(AlertSeverity::Informational),
                };
                self.source = if self
                    .status
                    .as_ref()
                    .is_some_and(|status| status.local_alert_store.active)
                {
                    AlertSource::Stored
                } else {
                    AlertSource::Summaries
                };
                self.rule = None;
                self.process = None;
                self.view = View::Alerts;
                self.reset_alerts();
            }
            KeyCode::Char('1' | '2' | '3' | '4' | '5') | KeyCode::Tab => {
                self.behavior_controls = false;
                self.confirm_behavior_mode = None;
                if self.related_return.is_some() {
                    self.return_from_related_alerts();
                }
                self.view = match key.code {
                    KeyCode::Char('1') => View::Overview,
                    KeyCode::Char('2') => View::Alerts,
                    KeyCode::Char('3') => View::Processes,
                    KeyCode::Char('4') => View::Health,
                    KeyCode::Char('5') => View::Defense,
                    _ => match self.view {
                        View::Overview => View::Defense,
                        View::Defense => View::Alerts,
                        View::Alerts => View::Processes,
                        View::Processes => View::Health,
                        View::Health => View::Overview,
                    },
                };
                self.selected = 0;
                self.status_details = false;
                self.status_privacy = false;
                self.feature_process = None;
                self.ancestry_process = None;
                self.activity_process = None;
                self.activity = None;
                self.feature_display = FeatureDisplay::Triage;
                self.features = None;
                self.ancestry = None;
                self.fault_evidence_id = None;
                self.fault_evidence = None;
                self.changed();
            }
            KeyCode::Esc if self.detail_id.is_some() => {
                self.detail_id = None;
                self.detail_section = DetailSection::All;
                self.detail = None;
                self.fault_evidence_id = None;
                self.fault_evidence = None;
                self.changed();
            }
            KeyCode::Esc | KeyCode::Char('z')
                if self.view == View::Alerts
                    && self.package_group.is_some()
                    && self.detail_id.is_none() =>
            {
                let selected = self.package_group.take();
                if let Some(page) = self.alerts.as_mut() {
                    apply_repeat_view(page, self.group_file_repeats, self.order, None);
                    #[cfg(target_os = "linux")]
                    {
                        let book = crate::maintenance_transaction::presentation::annotations();
                        self.selected = page
                            .rows
                            .iter()
                            .position(|r| {
                                book.get(&r.alert_id).is_some_and(|a| {
                                    Some(&a.transaction) == selected.as_ref() && a.matches(r)
                                })
                            })
                            .unwrap_or(0);
                    }
                }
                self.note = None;
            }
            KeyCode::Char('n' | 'p')
                if self.view == View::Alerts
                    && self.package_group.is_some()
                    && self.detail_id.is_none() =>
            {
                self.note = Some("Esc returns to the alert queue.".into());
            }
            KeyCode::Esc if self.related_return.is_some() => {
                self.return_from_related_alerts();
            }
            KeyCode::Esc if self.view == View::Overview && self.status_privacy => {
                self.status_privacy = false;
                self.scroll = 0;
            }
            KeyCode::Char('r') => {
                self.defense_checked = None;
                self.process_offset = 0;
                if self.view == View::Alerts {
                    self.reset_alerts();
                } else {
                    if matches!(self.view, View::Overview | View::Health | View::Defense) {
                        self.priority_checked = None;
                        self.priority = None;
                        self.priority_error = Some("refresh requested".to_owned());
                    }
                    self.changed();
                }
            }
            KeyCode::Char('s') if self.view == View::Alerts && self.detail_id.is_none() => {
                self.severity = match self.severity {
                    None => Some(AlertSeverity::Critical),
                    Some(AlertSeverity::Critical) => Some(AlertSeverity::High),
                    Some(AlertSeverity::High) => Some(AlertSeverity::Medium),
                    Some(AlertSeverity::Medium) => Some(AlertSeverity::Low),
                    Some(AlertSeverity::Low) => Some(AlertSeverity::Informational),
                    Some(AlertSeverity::Informational) => None,
                };
                self.reset_alerts();
            }
            KeyCode::Char('o') if self.view == View::Alerts && self.detail_id.is_none() => {
                let selected_id = self
                    .alerts
                    .as_ref()
                    .and_then(|page| page.rows.get(self.selected).map(|row| row.alert_id.clone()));
                self.order = self.order.next();
                if let Some(page) = &mut self.alerts {
                    self.order.sort(&mut page.rows);
                    self.selected = selected_id
                        .and_then(|id| page.rows.iter().position(|row| row.alert_id == id))
                        .unwrap_or(0);
                }
            }
            KeyCode::Char('m') if self.view == View::Alerts && self.detail_id.is_none() => {
                self.source = match self.source {
                    AlertSource::Summaries => AlertSource::Stored,
                    AlertSource::Stored => AlertSource::Summaries,
                };
                self.reset_alerts();
            }
            KeyCode::Char('/') if self.view == View::Alerts && self.detail_id.is_none() => {
                self.prompt = Some(self.rule.clone().unwrap_or_default());
            }
            KeyCode::Char('c') if self.view == View::Alerts => {
                self.severity = None;
                self.rule = None;
                if self.related_return.is_none() {
                    self.process = None;
                }
                self.reset_alerts();
            }
            KeyCode::Char('n') if self.view == View::Alerts && self.detail_id.is_none() => {
                if let Some(next) = self.alerts.as_ref().and_then(|page| page.next.clone()) {
                    if self.back.len() < MAX_BACK_PAGES {
                        self.back.push(self.before.clone());
                        self.before = Some(next);
                        self.alerts = None;
                        self.selected = 0;
                        self.changed();
                    } else {
                        self.note = Some(
                            "Back-stack limit reached; r returns to newest alerts.".to_owned(),
                        );
                    }
                }
            }
            KeyCode::Char('p') if self.view == View::Alerts && self.detail_id.is_none() => {
                if let Some(before) = self.back.pop() {
                    self.before = before;
                    self.alerts = None;
                    self.selected = 0;
                    self.changed();
                }
            }
            KeyCode::Char('n') if self.view == View::Processes => {
                if let Some(next) = self
                    .processes
                    .as_ref()
                    .and_then(|page| page.page.next_offset)
                    .and_then(|value| u32::try_from(value).ok())
                {
                    self.process_offset = next;
                    self.processes = None;
                    self.selected = 0;
                    self.changed();
                }
            }
            KeyCode::Char('p') if self.view == View::Processes => {
                self.process_offset = self
                    .process_offset
                    .saturating_sub(u32::from(PROCESS_PAGE_SIZE));
                self.processes = None;
                self.selected = 0;
                self.changed();
            }
            KeyCode::Enter if self.view == View::Alerts && self.detail_id.is_none() => {
                if let Some(page) = self.alerts.as_mut() {
                    let Some(row) = page.rows.get(self.selected) else {
                        return false;
                    };
                    #[cfg(target_os = "linux")]
                    if self.group_file_repeats && self.package_group.is_none() {
                        if let Some(a) = crate::maintenance_transaction::presentation::annotations()
                            .get(&row.alert_id)
                            .filter(|a| a.package_file.is_some() && a.matches(row))
                        {
                            self.package_group = Some(a.transaction.clone());
                            let id = row.alert_id.clone();
                            apply_repeat_view(
                                page,
                                false,
                                self.order,
                                self.package_group.as_deref(),
                            );
                            self.selected =
                                page.rows.iter().position(|r| r.alert_id == id).unwrap_or(0);
                            self.note=Some("Package findings expanded. Enter opens a finding; Esc returns to the queue.".into());
                            return false;
                        }
                    }
                    self.detail_id = Some(row.alert_id.clone());
                    self.detail_section = DetailSection::All;
                    self.detail = None;
                    self.changed();
                }
            }
            KeyCode::Char('e') if self.view == View::Alerts && self.detail_id.is_some() => {
                if let Some(detail) = &self.detail {
                    let mut cited_faults = detail
                        .alert
                        .evidence
                        .iter()
                        .filter(|item| item.event_id.starts_with("fault:"));
                    match (cited_faults.next(), cited_faults.next()) {
                        (Some(source), None) => {
                            self.fault_evidence_id = Some(source.event_id.clone());
                            self.fault_evidence = None;
                            self.changed();
                        }
                        (None, _) => {
                            self.note = Some("No process fault cited by this alert; no retained fault projection can be requested.".to_owned());
                        }
                        (Some(_), Some(_)) => {
                            self.note = Some("Multiple process faults cited; console will not choose one. Use dactl alerts evidence with exact IDs.".to_owned());
                        }
                    }
                } else {
                    self.note = Some(
                        "Alert detail is unavailable; no fault reference can be selected."
                            .to_owned(),
                    );
                }
            }
            KeyCode::Char('i') if self.view == View::Alerts => {
                let selected = self.selected_alert_process();
                if let Some((
                    boot_session_id,
                    generation_domain,
                    pid,
                    Some(start_time_monotonic_ns),
                )) = selected
                    .filter(|(_, _, pid, start)| *pid != 0 && start.is_some_and(|ns| ns != 0))
                {
                    self.feature_process = Some(AlertProcessFilter {
                        boot_session_id,
                        generation_domain,
                        pid,
                        start_time_monotonic_ns,
                    });
                    self.feature_display = FeatureDisplay::Triage;
                    self.features = None;
                    self.changed();
                } else {
                    self.note = Some(
                        "Exact alert process generation unavailable; PID-only inspection refused."
                            .to_owned(),
                    );
                }
            }
            KeyCode::Char('a') if self.view == View::Alerts => {
                let selected = self.selected_alert_process();
                self.open_ancestry(selected);
            }
            KeyCode::Char('g') if self.view == View::Alerts && self.related_return.is_none() => {
                let selected = self.selected_alert_process();
                self.open_related_alerts(selected);
            }
            KeyCode::Char('z') if self.view == View::Alerts && self.detail_id.is_none() => {
                self.group_file_repeats = !self.group_file_repeats;
                if let Some(page) = &mut self.alerts {
                    let selected = page.rows.get(self.selected).cloned();
                    apply_repeat_view(
                        page,
                        self.group_file_repeats,
                        self.order,
                        self.package_group.as_deref(),
                    );
                    self.selected = selected
                        .and_then(|old| {
                            page.rows
                                .iter()
                                .position(|row| row.alert_id == old.alert_id)
                                .or_else(|| {
                                    page.rows.iter().position(|row| {
                                        old.file_activity.is_some()
                                            && row.file_activity == old.file_activity
                                    })
                                })
                        })
                        .unwrap_or(0);
                }
                self.note = Some(
                    if self.group_file_repeats {
                        "Repeat groups on this loaded page; z expands originals."
                    } else {
                        "All original findings on this loaded page; z groups repeats."
                    }
                    .into(),
                );
            }
            KeyCode::Char('i') if self.view == View::Processes => {
                let selected = self.selected_graph_process();
                if let Some((
                    boot_session_id,
                    generation_domain,
                    pid,
                    Some(start_time_monotonic_ns),
                )) = selected
                    .filter(|(_, _, pid, start)| *pid != 0 && start.is_some_and(|ns| ns != 0))
                {
                    self.feature_process = Some(AlertProcessFilter {
                        boot_session_id,
                        generation_domain,
                        pid,
                        start_time_monotonic_ns,
                    });
                    self.feature_display = FeatureDisplay::Triage;
                    self.features = None;
                    self.changed();
                } else {
                    self.note = Some(
                        "Exact process generation unavailable; PID-only inspection refused."
                            .to_owned(),
                    );
                }
            }
            KeyCode::Char('a') if self.view == View::Processes => {
                let selected = self.selected_graph_process();
                self.open_ancestry(selected);
            }
            KeyCode::Enter if self.view == View::Processes => {
                let selected = self.selected_graph_process();
                self.open_related_alerts(selected);
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(true),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(false),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(8).min(self.scroll_limit),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
            KeyCode::Home => {
                self.scroll = 0;
                self.selected = 0;
            }
            _ => {}
        }
        false
    }

    fn selected_alert_process(
        &self,
    ) -> Option<(
        String,
        darkaegis_events::ProcessGenerationDomain,
        u32,
        Option<u64>,
    )> {
        let (source, domain, pid, start) = if self.detail_id.is_some() {
            let a = &self.detail.as_ref()?.alert;
            (
                a.event_id.as_str(),
                a.process.generation_domain,
                a.process.pid,
                a.process.start_time_monotonic_ns,
            )
        } else {
            let a = self.alerts.as_ref()?.rows.get(self.selected)?;
            (
                a.source_event_id.as_str(),
                a.process_generation_domain,
                a.process_pid,
                a.process_start_monotonic_ns,
            )
        };
        let boot = darkaegis_events::source_event_boot_session_id(source)?;
        Some((boot.to_owned(), domain, pid, start))
    }

    fn selected_graph_process(
        &self,
    ) -> Option<(
        String,
        darkaegis_events::ProcessGenerationDomain,
        u32,
        Option<u64>,
    )> {
        let page = self.processes.as_ref()?;
        let p = page.page.nodes.get(self.selected)?;
        darkaegis_events::valid_boot_session_id(&page.boot_session_id).then(|| {
            (
                page.boot_session_id.clone(),
                p.generation_domain,
                p.pid,
                p.start_time_monotonic_ns,
            )
        })
    }

    fn open_ancestry(
        &mut self,
        selected: Option<(
            String,
            darkaegis_events::ProcessGenerationDomain,
            u32,
            Option<u64>,
        )>,
    ) {
        if let Some((boot_session_id, generation_domain, pid, Some(start_time_monotonic_ns))) =
            selected.filter(|(_, _, pid, start)| *pid != 0 && start.is_some_and(|ns| ns != 0))
        {
            self.ancestry_process = Some(AlertProcessFilter {
                boot_session_id,
                generation_domain,
                pid,
                start_time_monotonic_ns,
            });
            self.ancestry = None;
            self.changed();
        } else {
            self.note =
                Some("Exact process generation unavailable; PID-only ancestry refused.".to_owned());
        }
    }

    fn open_related_alerts(
        &mut self,
        selected: Option<(
            String,
            darkaegis_events::ProcessGenerationDomain,
            u32,
            Option<u64>,
        )>,
    ) {
        let Some((boot_session_id, generation_domain, pid, Some(start_time_monotonic_ns))) =
            selected
        else {
            self.note = Some(
                "Exact process generation unavailable; PID-only related-alert query refused."
                    .to_owned(),
            );
            return;
        };
        if pid == 0 || start_time_monotonic_ns == 0 || self.related_return.is_some() {
            self.note = Some(
                "Exact process generation unavailable; PID-only related-alert query refused."
                    .to_owned(),
            );
            return;
        }
        self.related_return = Some(Box::new(ReturnLocation {
            group_file_repeats: self.group_file_repeats,
            package_group: self.package_group.take(),
            view: self.view,
            source: self.source,
            order: self.order,
            severity: self.severity,
            rule: self.rule.take(),
            process: self.process.clone(),
            before: self.before.take(),
            back: std::mem::take(&mut self.back),
            process_offset: self.process_offset,
            selected: self.selected,
            scroll: self.scroll,
            detail_id: self.detail_id.take(),
            detail_section: self.detail_section,
            alerts: self.alerts.take(),
            detail: self.detail.take(),
            package_evidence_lines: std::mem::take(&mut self.package_evidence_lines),
            processes: self.processes.take(),
        }));
        self.view = View::Alerts;
        self.source = AlertSource::Summaries;
        self.order = AlertOrder::Newest;
        self.severity = None;
        self.process = Some(AlertProcessFilter {
            boot_session_id,
            generation_domain,
            pid,
            start_time_monotonic_ns,
        });
        self.selected = 0;
        self.features = None;
        self.ancestry = None;
        self.fault_evidence_id = None;
        self.fault_evidence = None;
        self.changed();
    }

    fn return_from_related_alerts(&mut self) {
        let Some(saved) = self.related_return.take() else {
            return;
        };
        let saved = *saved;
        self.changed();
        self.view = saved.view;
        self.source = saved.source;
        self.order = saved.order;
        self.group_file_repeats = saved.group_file_repeats;
        self.package_group = saved.package_group;
        self.severity = saved.severity;
        self.rule = saved.rule;
        self.process = saved.process;
        self.before = saved.before;
        self.back = saved.back;
        self.process_offset = saved.process_offset;
        self.selected = saved.selected;
        self.scroll = saved.scroll;
        self.detail_id = saved.detail_id;
        self.detail_section = saved.detail_section;
        self.alerts = saved.alerts;
        self.detail = saved.detail;
        self.package_evidence_lines = saved.package_evidence_lines;
        self.processes = saved.processes;
    }

    fn move_selection(&mut self, down: bool) {
        let rows = match self.view {
            View::Alerts if self.detail_id.is_none() => {
                self.alerts.as_ref().map_or(0, |page| page.rows.len())
            }
            View::Processes => self
                .processes
                .as_ref()
                .map_or(0, |page| page.page.nodes.len()),
            _ => {
                self.scroll = if down {
                    self.scroll.saturating_add(1).min(self.scroll_limit)
                } else {
                    self.scroll.saturating_sub(1)
                };
                return;
            }
        };
        self.selected = if rows == 0 {
            0
        } else if down {
            self.selected.saturating_add(1).min(rows - 1)
        } else {
            self.selected.saturating_sub(1)
        };
        self.scroll = 0;
    }
}
