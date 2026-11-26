//! Conservative join of opt-in syscall-entry metadata to process success.
//!
//! This does not prove which file was opened, freeze a process-feature vector,
//! or admit an alert to ML. It only establishes one exact, clean pre-exec
//! candidate before one successful-exec record in a shared kernel ring.

use std::collections::HashMap;

use darkaegis_ebpf_types::{ExecEventWire, PreExecEventWire};

use super::{PreExecSourceEvent, PreExecSourceHealth};

const MAX_PENDING_ATTEMPTS: usize = 65_536;

#[derive(Clone, Copy)]
enum Pending {
    One(PreExecEventWire),
    Ambiguous(u64),
}

/// One unambiguous syscall-entry/success pair from the same exact generation.
/// This is a correlation candidate, not an admitted process-feature snapshot.
#[derive(Clone, Copy)]
pub struct JoinedPreExecObservation {
    attempt: PreExecEventWire,
    success: ExecEventWire,
}

impl JoinedPreExecObservation {
    /// Metadata observed before the successful replacement.
    pub const fn attempt(&self) -> PreExecEventWire {
        self.attempt
    }

    /// Independent successful-exec record from the same kernel ring.
    pub const fn success(&self) -> ExecEventWire {
        self.success
    }
}

/// Bounded, fail-closed pairing for the separate pre-exec source.
///
/// Failed exec attempts do not emit a success and remain pending. A later
/// attempt on the same PID becomes ambiguous rather than treating the latest
/// entry as the successful attempt. Any ring loss poisons the entire instance;
/// missing identity for an unrelated process is diagnostic but does not poison
/// an otherwise complete exact-generation pair. A malformed delivered record
/// or unexplained PID-generation jump does poison the instance.
pub struct PreExecAttemptJoin {
    capacity: usize,
    pending: HashMap<u32, Pending>,
    poisoned: bool,
}

impl PreExecAttemptJoin {
    /// Construct a bounded joiner; zero or excessive capacities are refused.
    pub fn new(capacity: usize) -> Result<Self, &'static str> {
        if capacity == 0 || capacity > MAX_PENDING_ATTEMPTS {
            return Err("pre_exec_capacity_invalid");
        }
        Ok(Self {
            capacity,
            pending: HashMap::new(),
            poisoned: false,
        })
    }

    /// Observe one record in shared-ring order. `Ok(Some(..))` is still only
    /// a candidate for later feature and file-source verification.
    pub fn observe(
        &mut self,
        event: PreExecSourceEvent,
        health: PreExecSourceHealth,
    ) -> Result<Option<JoinedPreExecObservation>, &'static str> {
        if self.poisoned {
            return Err("pre_exec_source_poisoned");
        }
        if !health.is_clean() {
            self.poisoned = true;
            self.pending.clear();
            return Err("pre_exec_source_loss");
        }
        match event {
            PreExecSourceEvent::Attempt(attempt) => {
                if attempt.pid == 0
                    || attempt.tid == 0
                    || attempt.start_time_ns == 0
                    || attempt.timestamp_ns <= attempt.start_time_ns
                {
                    // A malformed second attempt could otherwise leave an
                    // earlier attempt eligible for an unrelated success.
                    // Its process attribution cannot be trusted, so refuse
                    // every pending pair for this source instance.
                    self.poisoned = true;
                    self.pending.clear();
                    return Err("pre_exec_attempt_invalid");
                }
                if let Some(existing) = self.pending.get_mut(&attempt.pid) {
                    let pending_start_ns = match *existing {
                        Pending::One(previous) => previous.start_time_ns,
                        Pending::Ambiguous(start_time_ns) => start_time_ns,
                    };
                    if pending_start_ns != attempt.start_time_ns {
                        // A new generation arrived with no final exit for
                        // the old one. We cannot prove what was missed.
                        self.poisoned = true;
                        self.pending.clear();
                        return Err("pre_exec_generation_discontinuity");
                    }
                    *existing = Pending::Ambiguous(pending_start_ns);
                    return Err("pre_exec_attempt_ambiguous");
                }
                if self.pending.len() >= self.capacity {
                    self.poisoned = true;
                    self.pending.clear();
                    return Err("pre_exec_capacity_exceeded");
                }
                self.pending.insert(attempt.pid, Pending::One(attempt));
                Ok(None)
            }
            PreExecSourceEvent::Success(success) => {
                let Some(pending) = self.pending.remove(&success.pid) else {
                    return Err("pre_exec_attempt_missing");
                };
                let attempt = match pending {
                    Pending::One(attempt) => attempt,
                    Pending::Ambiguous(_) => return Err("pre_exec_attempt_ambiguous"),
                };
                if success.start_time_ns() != Some(attempt.start_time_ns)
                    || success.timestamp_ns <= attempt.timestamp_ns
                    || success.parent_pid()
                        != (attempt.parent_pid != 0).then_some(attempt.parent_pid)
                    || success.parent_start_time_ns()
                        != (attempt.parent_start_time_ns != 0)
                            .then_some(attempt.parent_start_time_ns)
                {
                    return Err("pre_exec_success_identity_or_order_mismatch");
                }
                Ok(Some(JoinedPreExecObservation { attempt, success }))
            }
            PreExecSourceEvent::Exit(exit) => {
                // This source emits only group_dead exits. No later success
                // from the retired generation may be joined, even if the
                // exit came from a non-leader or success delivery is delayed.
                if let Some(pending) = self.pending.get(&exit.pid) {
                    let same_or_missing_generation = match *pending {
                        Pending::One(attempt) => exit
                            .start_time_ns()
                            .is_none_or(|start| start == attempt.start_time_ns),
                        Pending::Ambiguous(start_time_ns) => exit
                            .start_time_ns()
                            .is_none_or(|start| start == start_time_ns),
                    };
                    if same_or_missing_generation {
                        self.pending.remove(&exit.pid);
                    }
                }
                Ok(None)
            }
        }
    }
}
