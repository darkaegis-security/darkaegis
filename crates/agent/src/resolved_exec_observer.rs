//! Observe-only exact proof comparison to canonical execs or graph candidates.
//! Never changes events or scores.

use std::collections::{HashMap, HashSet};

use darkaegis_events::{Event, ProcessExecEvent, ProcessPlatformMetadata};
use darkaegis_telemetry::linux::{
    JoinedResolvedExec, ResolvedExecHealth, bind_joined_resolved_exec_to_canonical,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ExecKey {
    pid: u32,
    task_start_ns: u64,
    self_exec_id: u64,
}

impl ExecKey {
    fn candidate(candidate: &JoinedResolvedExec) -> Self {
        Self {
            pid: candidate.success.pid,
            task_start_ns: candidate.success.task_start_ns,
            self_exec_id: candidate.success.self_exec_id,
        }
    }

    fn canonical(event: &ProcessExecEvent) -> Option<Self> {
        let ProcessPlatformMetadata::Linux(metadata) = event.platform.as_ref()? else {
            return None;
        };
        let proof = metadata.kernel_exec_proof?;
        Some(Self {
            pid: event.process.pid,
            task_start_ns: proof.task_start_monotonic_ns,
            self_exec_id: proof.self_exec_id,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ObserveOutcome {
    Pending,
    Matched,
    Refused(&'static str),
    ExactProofUnavailable,
}

/// Two-sided, finite observer for independent ring arrival orders. It keeps
/// resolved keys retired for its full attachment lifetime. Reaching capacity
/// stops the observer rather than evicting a duplicate/ambiguity sentinel.
pub(crate) struct ResolvedExecObserverBinder {
    source_boot_session_id: String,
    capacity: usize,
    candidates: HashMap<ExecKey, JoinedResolvedExec>,
    canonicals: HashMap<ExecKey, ProcessExecEvent>,
    retired: HashSet<ExecKey>,
}

impl ResolvedExecObserverBinder {
    pub(crate) fn new(
        source_boot_session_id: String,
        capacity: usize,
    ) -> Result<Self, &'static str> {
        if source_boot_session_id.is_empty() || capacity == 0 || capacity > 65_536 {
            return Err("resolved_exec_observer_config_invalid");
        }
        Ok(Self {
            source_boot_session_id,
            capacity,
            candidates: HashMap::new(),
            canonicals: HashMap::new(),
            retired: HashSet::new(),
        })
    }

    fn ensure_capacity(&self) -> Result<(), &'static str> {
        if self.candidates.len() + self.canonicals.len() + self.retired.len() >= self.capacity {
            return Err("resolved_exec_observer_capacity_exceeded");
        }
        Ok(())
    }

    fn finish(
        &mut self,
        key: ExecKey,
        candidate: JoinedResolvedExec,
        canonical: ProcessExecEvent,
        health: ResolvedExecHealth,
    ) -> ObserveOutcome {
        self.retired.insert(key);
        match bind_joined_resolved_exec_to_canonical(
            &candidate,
            &canonical,
            &self.source_boot_session_id,
            health,
        ) {
            Ok(()) => ObserveOutcome::Matched,
            Err(reason) => ObserveOutcome::Refused(reason),
        }
    }

    pub(crate) fn candidate(
        &mut self,
        candidate: JoinedResolvedExec,
        health: ResolvedExecHealth,
    ) -> Result<ObserveOutcome, &'static str> {
        if health.source_read_failures != 0
            || health.ring_drops != 0
            || health.merge_order_failures != 0
        {
            return Err("resolved_exec_observer_source_loss");
        }
        let key = ExecKey::candidate(&candidate);
        if self.retired.contains(&key) {
            return Ok(ObserveOutcome::Refused("resolved_exec_observer_duplicate"));
        }
        if self.candidates.remove(&key).is_some() {
            self.canonicals.remove(&key);
            self.retired.insert(key);
            return Ok(ObserveOutcome::Refused("resolved_exec_observer_duplicate"));
        }
        if let Some(canonical) = self.canonicals.remove(&key) {
            return Ok(self.finish(key, candidate, canonical, health));
        }
        self.ensure_capacity()?;
        self.candidates.insert(key, candidate);
        Ok(ObserveOutcome::Pending)
    }

    pub(crate) fn canonical(
        &mut self,
        canonical: ProcessExecEvent,
        health: ResolvedExecHealth,
    ) -> Result<ObserveOutcome, &'static str> {
        self.exact_exec_event(canonical, health)
    }

    /// A separately observed graph candidate can be compared against the
    /// resolved source, but this does not promote it to canonical ownership.
    /// The caller must obtain the event directly from the graph observer.
    pub(crate) fn graph_candidate(
        &mut self,
        candidate: ProcessExecEvent,
        health: ResolvedExecHealth,
    ) -> Result<ObserveOutcome, &'static str> {
        self.exact_exec_event(candidate, health)
    }

    fn exact_exec_event(
        &mut self,
        canonical: ProcessExecEvent,
        health: ResolvedExecHealth,
    ) -> Result<ObserveOutcome, &'static str> {
        if health.source_read_failures != 0
            || health.ring_drops != 0
            || health.merge_order_failures != 0
        {
            return Err("resolved_exec_observer_source_loss");
        }
        let Some(key) = ExecKey::canonical(&canonical) else {
            return Ok(ObserveOutcome::ExactProofUnavailable);
        };
        if self.retired.contains(&key) {
            return Ok(ObserveOutcome::Refused("resolved_exec_observer_duplicate"));
        }
        if Event::ProcessExec(canonical.clone()).validate().is_err()
            || canonical.host.boot_session_id != self.source_boot_session_id
        {
            self.candidates.remove(&key);
            self.canonicals.remove(&key);
            self.retired.insert(key);
            return Ok(ObserveOutcome::Refused("resolved_exec_canonical_invalid"));
        }
        if self.canonicals.remove(&key).is_some() {
            self.candidates.remove(&key);
            self.retired.insert(key);
            return Ok(ObserveOutcome::Refused("resolved_exec_observer_duplicate"));
        }
        if let Some(candidate) = self.candidates.remove(&key) {
            return Ok(self.finish(key, candidate, canonical, health));
        }
        self.ensure_capacity()?;
        self.canonicals.insert(key, canonical);
        Ok(ObserveOutcome::Pending)
    }
}
