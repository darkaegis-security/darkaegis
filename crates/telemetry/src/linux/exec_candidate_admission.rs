//! Local-only, fail-closed admission contract for a future graph-owned exec stream.
//!
//! This gate has no daemon caller. It neither publishes canonical events nor
//! authorizes fingerprinting. The caller must first select the graph source as
//! owner and independently establish source health and exact-current proof.

use std::collections::{HashMap, HashSet};

use darkaegis_events::{
    Event, PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION,
    PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION, ProcessExecEvent, ProcessPlatformMetadata,
};

use super::CurrentExecExitEvent;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ExactTask {
    boot_session_id: String,
    pid: u32,
    task_start_monotonic_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExactExitBoundary {
    timestamp_ns: u64,
    last_exec_id: u64,
}

/// A graph candidate that must not be published, or may advance to later checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphCandidateAdmission {
    /// Validated, current, unique exec instance; not authorization to publish.
    Eligible,
    /// A later exec made the observation stale before admission.
    RefusedStaleCurrent,
    /// The exec instance, ordering, or event identifier has already been admitted.
    RefusedReplayOrReorder,
    /// This exact task generation has already exited, even if an older ring
    /// record is delivered later or the caller claims it is still current.
    RefusedAfterExit,
}

/// Local-only accounting; none of these counters are production daemon status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GraphCandidateAdmissionCounters {
    /// Candidates admitted for subsequent checks (not published).
    pub eligible: u64,
    /// Candidates refused by independent exact-current inspection.
    pub stale_current: u64,
    /// Duplicate event IDs or same/older exec instances refused.
    pub replay_or_reorder: u64,
    /// Late candidates refused by a retained exact-generation exit boundary.
    pub after_exit: u64,
    /// Capacity exhaustion stopped the attachment without eviction.
    pub capacity_failures: u64,
    /// Collector-health or canonical-validation failure stopped admission.
    pub source_or_validation_failures: u64,
    /// Candidates refused after a sticky stop.
    pub refused_after_failure: u64,
    /// Exact exits that safely released an admitted task generation.
    pub exact_exits_retired: u64,
    /// Healthy exact exits for task generations never admitted by this gate.
    pub unrelated_exact_exits: u64,
    /// Exits whose final exec was not admitted before the exit ring arrived.
    pub unadmitted_tail_at_exit: u64,
    /// Exit-boundary capacity exhaustion stopped the attachment.
    pub exit_boundary_capacity_failures: u64,
}

/// Bounded exact-instance ledger with no silent eviction or live fallback.
///
/// Admission capacity counts currently admitted exec events, not processes.
/// Verified exact exits release those slots but retain an exact-generation
/// boundary against late ring records. Boundaries have a separate capacity
/// and no eviction; exhaustion stops this isolated attachment. There is no
/// daemon caller or canonical publication path.
pub struct GraphCandidateAdmissionGate {
    capacity: usize,
    failed: bool,
    last_exec_by_task: HashMap<ExactTask, u64>,
    admitted_event_ids: HashSet<String>,
    admitted_by_task: HashMap<ExactTask, Vec<String>>,
    exit_boundary_capacity: usize,
    exited_tasks: HashMap<ExactTask, ExactExitBoundary>,
    counters: GraphCandidateAdmissionCounters,
}

impl GraphCandidateAdmissionGate {
    /// Create a ledger with equal admission and exit-boundary capacities.
    pub fn new(capacity: usize) -> Result<Self, String> {
        Self::new_with_exit_capacity(capacity, capacity)
    }

    /// Keep at most `exit_boundary_capacity` exact-generation exit barriers.
    /// No age-based eviction is safe without a proved cross-ring watermark.
    pub fn new_with_exit_capacity(
        capacity: usize,
        exit_boundary_capacity: usize,
    ) -> Result<Self, String> {
        if capacity == 0 || exit_boundary_capacity == 0 {
            return Err("graph candidate admission capacity must be nonzero".to_owned());
        }
        Ok(Self {
            capacity,
            failed: false,
            last_exec_by_task: HashMap::new(),
            admitted_event_ids: HashSet::new(),
            admitted_by_task: HashMap::new(),
            exit_boundary_capacity,
            exited_tasks: HashMap::new(),
            counters: GraphCandidateAdmissionCounters::default(),
        })
    }

    /// Whether a source, validation, or capacity failure permanently stopped admission.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Return local-only refusal and eligibility counters.
    pub fn counters(&self) -> GraphCandidateAdmissionCounters {
        self.counters
    }

    /// Number of admitted exec instances retained for live task generations.
    pub fn active_exec_events(&self) -> usize {
        self.admitted_event_ids.len()
    }

    /// Number of exact exits retained to reject delayed candidates.
    pub fn exit_boundaries(&self) -> usize {
        self.exited_tasks.len()
    }

    /// Assess one selected-source candidate after independent current-state inspection.
    ///
    /// `sources_healthy` must cover the process, graph, independent
    /// current-exec, and (when exit boundaries are used) exact-exit ring.
    /// `exact_current` must come from a same-instance
    /// kernel lookup, not from PID, command, or file-name similarity.
    pub fn assess(
        &mut self,
        event: &ProcessExecEvent,
        sources_healthy: bool,
        exact_current: bool,
    ) -> Result<GraphCandidateAdmission, String> {
        if self.failed {
            self.counters.refused_after_failure =
                self.counters.refused_after_failure.saturating_add(1);
            return Err("graph candidate admission stopped; live fallback is forbidden".to_owned());
        }
        if !sources_healthy {
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("graph candidate sources are unhealthy".to_owned());
        }
        if !matches!(
            event.schema_version,
            PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                | PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
        ) || Event::ProcessExec(event.clone()).validate().is_err()
        {
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("selected graph source supplied an invalid candidate".to_owned());
        }
        let Some(ProcessPlatformMetadata::Linux(metadata)) = &event.platform else {
            return Err("validated graph candidate lost Linux metadata".to_owned());
        };
        let Some(proof) = metadata.kernel_exec_proof else {
            return Err("validated graph candidate lost exact exec proof".to_owned());
        };
        let task = ExactTask {
            boot_session_id: event.host.boot_session_id.clone(),
            pid: event.process.pid,
            task_start_monotonic_ns: proof.task_start_monotonic_ns,
        };
        if let Some(boundary) = self.exited_tasks.get(&task) {
            if proof.self_exec_id > boundary.last_exec_id
                || event
                    .timestamp
                    .source_monotonic_ns
                    .is_none_or(|time| time > boundary.timestamp_ns)
            {
                self.failed = true;
                self.counters.source_or_validation_failures = self
                    .counters
                    .source_or_validation_failures
                    .saturating_add(1);
                return Err("graph candidate contradicts exact task exit".to_owned());
            }
            self.counters.after_exit = self.counters.after_exit.saturating_add(1);
            return Ok(GraphCandidateAdmission::RefusedAfterExit);
        }
        if !exact_current {
            self.counters.stale_current = self.counters.stale_current.saturating_add(1);
            return Ok(GraphCandidateAdmission::RefusedStaleCurrent);
        }
        if self.admitted_event_ids.contains(&event.event_id)
            || self
                .last_exec_by_task
                .get(&task)
                .is_some_and(|last| proof.self_exec_id <= *last)
        {
            self.counters.replay_or_reorder = self.counters.replay_or_reorder.saturating_add(1);
            return Ok(GraphCandidateAdmission::RefusedReplayOrReorder);
        }
        if self.admitted_event_ids.len() >= self.capacity {
            self.failed = true;
            self.counters.capacity_failures = self.counters.capacity_failures.saturating_add(1);
            return Err(
                "graph candidate admission capacity exhausted without safe eviction".to_owned(),
            );
        }
        self.last_exec_by_task
            .insert(task.clone(), proof.self_exec_id);
        self.admitted_by_task
            .entry(task)
            .or_default()
            .push(event.event_id.clone());
        self.admitted_event_ids.insert(event.event_id.clone());
        self.counters.eligible = self.counters.eligible.saturating_add(1);
        Ok(GraphCandidateAdmission::Eligible)
    }

    /// Retire one task only after an isolated kernel exit record and an
    /// independent exact-current miss are both confirmed with clean sources.
    ///
    /// `sources_healthy` must include the process, graph, current-exec, and
    /// exact-exit ring health; it must be checked after the map lookup. This
    /// local contract cannot establish that callers supplied genuine evidence.
    pub fn retire_exact(
        &mut self,
        boot_session_id: &str,
        exit: CurrentExecExitEvent,
        sources_healthy: bool,
        current_absent: bool,
    ) -> Result<bool, String> {
        if self.failed {
            self.counters.refused_after_failure =
                self.counters.refused_after_failure.saturating_add(1);
            return Err("graph candidate admission stopped; live fallback is forbidden".to_owned());
        }
        if !sources_healthy
            || boot_session_id.is_empty()
            || exit.pid == 0
            || exit.task_start_ns == 0
            || exit.self_exec_id == 0
            || exit.timestamp_ns < exit.task_start_ns
            || !current_absent
        {
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("exact-exit evidence or source health is insufficient".to_owned());
        }
        let task = ExactTask {
            boot_session_id: boot_session_id.to_owned(),
            pid: exit.pid,
            task_start_monotonic_ns: exit.task_start_ns,
        };
        let boundary = ExactExitBoundary {
            timestamp_ns: exit.timestamp_ns,
            last_exec_id: exit.self_exec_id,
        };
        if let Some(previous) = self.exited_tasks.get(&task) {
            if *previous == boundary {
                return Ok(false);
            }
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("conflicting exact exits for one task generation".to_owned());
        }
        if self.exited_tasks.len() >= self.exit_boundary_capacity {
            self.failed = true;
            self.counters.exit_boundary_capacity_failures = self
                .counters
                .exit_boundary_capacity_failures
                .saturating_add(1);
            return Err("exact-exit boundary capacity exhausted without safe eviction".to_owned());
        }
        let Some(&last_exec_id) = self.last_exec_by_task.get(&task) else {
            self.exited_tasks.insert(task, boundary);
            self.counters.unrelated_exact_exits =
                self.counters.unrelated_exact_exits.saturating_add(1);
            return Ok(false);
        };
        if last_exec_id > exit.self_exec_id {
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("exact-exit exec ID precedes admitted task".to_owned());
        }
        let Some(ids) = self.admitted_by_task.remove(&task) else {
            self.failed = true;
            self.counters.source_or_validation_failures = self
                .counters
                .source_or_validation_failures
                .saturating_add(1);
            return Err("admitted task has no event ledger".to_owned());
        };
        for id in ids {
            self.admitted_event_ids.remove(&id);
        }
        self.last_exec_by_task.remove(&task);
        self.exited_tasks.insert(task, boundary);
        self.counters.exact_exits_retired = self.counters.exact_exits_retired.saturating_add(1);
        if last_exec_id < exit.self_exec_id {
            self.counters.unadmitted_tail_at_exit =
                self.counters.unadmitted_tail_at_exit.saturating_add(1);
        }
        Ok(true)
    }
}
