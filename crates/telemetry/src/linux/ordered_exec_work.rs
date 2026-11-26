//! Attachment-local lifetime gate for work spawned by one ordered ring.
//!
//! Exec and exact leader exit must be consumed serially from the same source.
//! A completion cannot recreate an active slot: once exit removes it, even a
//! claimed-current result is refused. The daemon may use this only as an
//! observe-only shadow gate. It is not a publication path, durable replay
//! policy, or authorization to collect a digest.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::{GraphExecCoverageRecord, GraphOrderedLifecycleRecord};

const CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// Exact request identity, including a caller-supplied attachment epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderedExecWorkToken {
    /// Unique per-attachment epoch; the caller must not reuse it after restart.
    pub attachment_epoch: [u8; 16],
    /// Thread-group leader process ID.
    pub pid: u32,
    /// Exact kernel task generation.
    pub task_start_ns: u64,
    /// Successful exec counter on that task.
    pub self_exec_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActiveExec {
    token: OrderedExecWorkToken,
    timestamp_ns: u64,
    completed: bool,
}

/// One active exec identity retained only to refuse old work after a restart.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedExecCheckpointActive {
    pid: u32,
    task_start_ns: u64,
    self_exec_id: u64,
    timestamp_ns: u64,
}

/// One exact exited generation retained against replay after a restart.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedExecCheckpointExit {
    pid: u32,
    task_start_ns: u64,
}

/// Local restart snapshot; no file durability or graph publication authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedExecWorkCheckpoint {
    schema_version: u32,
    boot_session_id: String,
    attachment_epoch: [u8; 16],
    active: Vec<OrderedExecCheckpointActive>,
    exited: Vec<OrderedExecCheckpointExit>,
}

/// Outcome of serially consuming one lifecycle record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderedWorkTransition {
    /// A new request may be queued, but has no publication authority.
    ExecQueued(OrderedExecWorkToken),
    /// An exact exit removed the active request for that task.
    ExactExitRetired,
    /// A process with no request in this attachment exited.
    UntrackedExit,
}

/// Outcome of checking a delayed request completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderedWorkCompletion {
    /// Locally eligible for subsequent independent current-state checks.
    Eligible,
    /// The token belongs to another source attachment.
    RefusedEpoch,
    /// No matching active task remains, including after exit.
    RefusedInactive,
    /// A newer exec superseded this request within the same task.
    RefusedSuperseded,
    /// Independent current-state evidence was unavailable or negative.
    RefusedNotCurrent,
    /// This request already completed once.
    RefusedDuplicate,
}

/// Attachment-local accounting for the ordered work gate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OrderedWorkCounters {
    /// Successful exec records consumed from the ordered ring.
    pub execs: u64,
    /// Exact leader exits consumed from the ordered ring.
    pub exits: u64,
    /// Re-execs that superseded an earlier request.
    pub superseded: u64,
    /// Matching exits that removed an active slot.
    pub retired: u64,
    /// Exits for processes that had no observed exec request.
    pub untracked_exits: u64,
    /// One-use completions locally admitted for further checks.
    pub eligible_completions: u64,
    /// Late, stale, or duplicate completions refused.
    pub refused_completions: u64,
    /// Sticky source, order, or capacity failures.
    pub failures: u64,
    /// Replay or repeated-exit records rejected after an exact exit.
    pub replay_refusals: u64,
    /// Exit-boundary capacity failures; no boundary is evicted.
    pub boundary_capacity_failures: u64,
}

/// Finite active work with attachment-local exact-exit replay boundaries.
///
/// This relies on a single ordered source and on external work returning only
/// through `complete`. Boundaries are never evicted: capacity stops the shadow
/// gate rather than permitting a replay. An attachment restart requires a
/// fresh epoch and new gate; these boundaries are not durable across restart.
pub struct OrderedExecWorkGate {
    attachment_epoch: [u8; 16],
    capacity: usize,
    boundary_capacity: usize,
    active: HashMap<u32, ActiveExec>,
    exited: HashSet<(u32, u64)>,
    failed: bool,
    stop_reason: Option<String>,
    counters: OrderedWorkCounters,
}

impl OrderedExecWorkGate {
    /// Create one ephemeral attachment gate with a nonzero, unique epoch.
    pub fn new(attachment_epoch: [u8; 16], capacity: usize) -> Result<Self, String> {
        Self::new_with_boundary_capacity(attachment_epoch, capacity, capacity)
    }

    /// Use a distinct finite exit-boundary capacity without eviction.
    pub fn new_with_boundary_capacity(
        attachment_epoch: [u8; 16],
        capacity: usize,
        boundary_capacity: usize,
    ) -> Result<Self, String> {
        if attachment_epoch == [0; 16] || capacity == 0 || boundary_capacity == 0 {
            return Err("ordered work gate requires a nonzero epoch and capacities".to_owned());
        }
        Ok(Self {
            attachment_epoch,
            capacity,
            boundary_capacity,
            active: HashMap::new(),
            exited: HashSet::new(),
            failed: false,
            stop_reason: None,
            counters: OrderedWorkCounters::default(),
        })
    }

    /// Capture active replay floors and exact exits for a caller-managed state file.
    ///
    /// A failed gate cannot be checkpointed as healthy. This snapshot alone is
    /// not a durable policy: a future owner would need protected synchronous
    /// persistence before treating any record as committed.
    pub fn checkpoint(&self, boot_session_id: &str) -> Result<OrderedExecWorkCheckpoint, String> {
        validate_boot_session_id(boot_session_id)?;
        if self.failed {
            return Err("stopped ordered work cannot produce a healthy checkpoint".to_owned());
        }
        let mut active = self
            .active
            .values()
            .map(|entry| OrderedExecCheckpointActive {
                pid: entry.token.pid,
                task_start_ns: entry.token.task_start_ns,
                self_exec_id: entry.token.self_exec_id,
                timestamp_ns: entry.timestamp_ns,
            })
            .collect::<Vec<_>>();
        active.sort_unstable_by_key(|entry| entry.pid);
        let mut exited = self
            .exited
            .iter()
            .map(|&(pid, task_start_ns)| OrderedExecCheckpointExit { pid, task_start_ns })
            .collect::<Vec<_>>();
        exited.sort_unstable_by_key(|entry| (entry.pid, entry.task_start_ns));
        Ok(OrderedExecWorkCheckpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            boot_session_id: boot_session_id.to_owned(),
            attachment_epoch: self.attachment_epoch,
            active,
            exited,
        })
    }

    /// Restore replay floors with a fresh epoch, never restoring pending work.
    ///
    /// Any invalid, over-capacity, or cross-boot state is refused. Restored
    /// active entries are marked completed, so a delayed old completion cannot
    /// be admitted even if a caller constructs a token for the fresh epoch.
    pub fn from_checkpoint(
        attachment_epoch: [u8; 16],
        capacity: usize,
        boundary_capacity: usize,
        boot_session_id: &str,
        checkpoint: OrderedExecWorkCheckpoint,
    ) -> Result<Self, String> {
        validate_boot_session_id(boot_session_id)?;
        if checkpoint.schema_version != CHECKPOINT_SCHEMA_VERSION
            || checkpoint.boot_session_id != boot_session_id
            || checkpoint.attachment_epoch == [0; 16]
            || checkpoint.attachment_epoch == attachment_epoch
        {
            return Err("ordered work checkpoint schema, boot, or epoch mismatch".to_owned());
        }
        let mut gate =
            Self::new_with_boundary_capacity(attachment_epoch, capacity, boundary_capacity)?;
        if checkpoint.active.len() > capacity || checkpoint.exited.len() > boundary_capacity {
            return Err("ordered work checkpoint exceeds configured capacity".to_owned());
        }
        let mut latest_exited_start_by_pid = HashMap::<u32, u64>::new();
        for entry in checkpoint.exited {
            if entry.pid == 0
                || entry.task_start_ns == 0
                || !gate.exited.insert((entry.pid, entry.task_start_ns))
            {
                return Err("invalid or duplicate ordered exit checkpoint entry".to_owned());
            }
            latest_exited_start_by_pid
                .entry(entry.pid)
                .and_modify(|latest| *latest = (*latest).max(entry.task_start_ns))
                .or_insert(entry.task_start_ns);
        }
        for entry in checkpoint.active {
            if entry.pid == 0
                || entry.task_start_ns == 0
                || entry.self_exec_id == 0
                || entry.timestamp_ns < entry.task_start_ns
                || latest_exited_start_by_pid
                    .get(&entry.pid)
                    .is_some_and(|&start| start >= entry.task_start_ns)
            {
                return Err("invalid ordered active checkpoint entry".to_owned());
            }
            let token = OrderedExecWorkToken {
                attachment_epoch,
                pid: entry.pid,
                task_start_ns: entry.task_start_ns,
                self_exec_id: entry.self_exec_id,
            };
            if gate
                .active
                .insert(
                    entry.pid,
                    ActiveExec {
                        token,
                        timestamp_ns: entry.timestamp_ns,
                        completed: true,
                    },
                )
                .is_some()
            {
                return Err("duplicate ordered active checkpoint PID".to_owned());
            }
        }
        Ok(gate)
    }

    /// A sticky failure refuses every subsequent observation or completion.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// First failure that stopped this attachment; absent while healthy.
    pub fn stop_reason(&self) -> Option<&str> {
        self.stop_reason.as_deref()
    }

    /// Number of live task slots; exits release them without retaining tombstones.
    pub fn active_tasks(&self) -> usize {
        self.active.len()
    }

    /// Exact exited generations retained against replay for this attachment.
    pub fn retained_boundaries(&self) -> usize {
        self.exited.len()
    }

    /// Maximum exact exited generations retained before stopping the gate.
    pub fn boundary_capacity(&self) -> usize {
        self.boundary_capacity
    }

    /// Return local-only accounting.
    pub fn counters(&self) -> OrderedWorkCounters {
        self.counters
    }

    fn stop(&mut self, reason: &str) -> Result<OrderedWorkTransition, String> {
        self.failed = true;
        self.stop_reason = Some(reason.to_owned());
        self.counters.failures = self.counters.failures.saturating_add(1);
        Err(reason.to_owned())
    }

    /// Stop after an independently detected source failure between records.
    pub fn stop_due_to_source(&mut self, reason: &str) {
        if !self.failed {
            self.failed = true;
            self.stop_reason = Some(reason.to_owned());
            self.counters.failures = self.counters.failures.saturating_add(1);
        }
    }

    /// Consume one already-decoded ring record in delivery order.
    ///
    /// `source_healthy` must cover read failures and ring drops, including a
    /// check after draining the record. Failure stops the attachment.
    pub fn observe(
        &mut self,
        record: &GraphOrderedLifecycleRecord,
        source_healthy: bool,
    ) -> Result<OrderedWorkTransition, String> {
        if self.failed {
            return Err("ordered work gate already stopped".to_owned());
        }
        if !source_healthy {
            return self.stop("ordered lifecycle source is unhealthy");
        }
        match record {
            GraphOrderedLifecycleRecord::Exec(record) => {
                let (pid, task_start_ns, self_exec_id, timestamp_ns) = match record {
                    GraphExecCoverageRecord::GraphPresent(value) => (
                        value.pid,
                        value.task_start_ns,
                        value.self_exec_id,
                        value.timestamp_ns,
                    ),
                    GraphExecCoverageRecord::ForkHistoryUnavailable(value) => (
                        value.pid,
                        value.task_start_ns,
                        value.self_exec_id,
                        value.timestamp_ns,
                    ),
                };
                if pid == 0
                    || task_start_ns == 0
                    || self_exec_id == 0
                    || timestamp_ns < task_start_ns
                {
                    return self.stop("invalid ordered exec identity");
                }
                if self.exited.contains(&(pid, task_start_ns)) {
                    self.counters.replay_refusals = self.counters.replay_refusals.saturating_add(1);
                    return self.stop("ordered exec replayed after exact exit");
                }
                if let Some(previous) = self.active.get(&pid) {
                    if previous.token.task_start_ns != task_start_ns
                        || previous.token.self_exec_id >= self_exec_id
                        || previous.timestamp_ns >= timestamp_ns
                    {
                        return self.stop("replayed or contradictory ordered exec");
                    }
                    self.counters.superseded = self.counters.superseded.saturating_add(1);
                } else if self.active.len() >= self.capacity {
                    return self.stop("ordered work capacity exhausted without eviction");
                }
                let token = OrderedExecWorkToken {
                    attachment_epoch: self.attachment_epoch,
                    pid,
                    task_start_ns,
                    self_exec_id,
                };
                self.active.insert(
                    pid,
                    ActiveExec {
                        token,
                        timestamp_ns,
                        completed: false,
                    },
                );
                self.counters.execs = self.counters.execs.saturating_add(1);
                Ok(OrderedWorkTransition::ExecQueued(token))
            }
            GraphOrderedLifecycleRecord::Exit(exit) => {
                if exit.pid == 0
                    || exit.task_start_ns == 0
                    || exit.self_exec_id == 0
                    || exit.timestamp_ns < exit.task_start_ns
                {
                    return self.stop("invalid ordered exit identity");
                }
                let exact_generation = (exit.pid, exit.task_start_ns);
                if self.exited.contains(&exact_generation) {
                    self.counters.replay_refusals = self.counters.replay_refusals.saturating_add(1);
                    return self.stop("ordered exact exit replayed");
                }
                if self.exited.len() >= self.boundary_capacity {
                    self.counters.boundary_capacity_failures =
                        self.counters.boundary_capacity_failures.saturating_add(1);
                    return self.stop("ordered exit-boundary capacity exhausted without eviction");
                }
                if let Some(previous) = self.active.get(&exit.pid) {
                    if previous.token.task_start_ns != exit.task_start_ns
                        || previous.token.self_exec_id != exit.self_exec_id
                        || previous.timestamp_ns >= exit.timestamp_ns
                    {
                        return self.stop("ordered exit contradicts active exec");
                    }
                    self.active.remove(&exit.pid);
                    self.exited.insert(exact_generation);
                    self.counters.retired = self.counters.retired.saturating_add(1);
                    self.counters.exits = self.counters.exits.saturating_add(1);
                    Ok(OrderedWorkTransition::ExactExitRetired)
                } else {
                    self.exited.insert(exact_generation);
                    self.counters.untracked_exits = self.counters.untracked_exits.saturating_add(1);
                    self.counters.exits = self.counters.exits.saturating_add(1);
                    Ok(OrderedWorkTransition::UntrackedExit)
                }
            }
        }
    }

    /// Check one delayed completion without recreating an absent active slot.
    ///
    /// `exact_current` is a separate caller-supplied proof, not generated by
    /// this gate. A true claim cannot override absent or superseded work.
    pub fn complete(
        &mut self,
        token: OrderedExecWorkToken,
        source_healthy: bool,
        exact_current: bool,
    ) -> Result<OrderedWorkCompletion, String> {
        if self.failed {
            return Err("ordered work gate already stopped".to_owned());
        }
        if !source_healthy {
            self.stop_due_to_source("ordered work completion source is unhealthy");
            return Err("ordered work completion source is unhealthy".to_owned());
        }
        let result = if token.attachment_epoch != self.attachment_epoch {
            OrderedWorkCompletion::RefusedEpoch
        } else if let Some(active) = self.active.get_mut(&token.pid) {
            if active.token.task_start_ns != token.task_start_ns {
                OrderedWorkCompletion::RefusedInactive
            } else if active.token.self_exec_id != token.self_exec_id {
                OrderedWorkCompletion::RefusedSuperseded
            } else if !exact_current {
                OrderedWorkCompletion::RefusedNotCurrent
            } else if active.completed {
                OrderedWorkCompletion::RefusedDuplicate
            } else {
                active.completed = true;
                OrderedWorkCompletion::Eligible
            }
        } else {
            OrderedWorkCompletion::RefusedInactive
        };
        if result == OrderedWorkCompletion::Eligible {
            self.counters.eligible_completions =
                self.counters.eligible_completions.saturating_add(1);
        } else {
            self.counters.refused_completions = self.counters.refused_completions.saturating_add(1);
        }
        Ok(result)
    }
}

pub(super) fn validate_boot_session_id(boot_session_id: &str) -> Result<(), String> {
    if boot_session_id.is_empty()
        || boot_session_id.len() > 64
        || !boot_session_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err("ordered work checkpoint requires a printable boot session ID".to_owned());
    }
    Ok(())
}
