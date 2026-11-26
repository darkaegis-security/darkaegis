//! Bounded original-native mutation retention and independent canonical association.
use darkaegis_events::{
    Event, FileMutationEvent, ProcessExecEvent, ProcessIdentity, ProcessPlatformMetadata,
};
use darkaegis_telemetry::linux::{
    persistence_evidence::MutationCandidate, persistence_experiment::MutationSourceGuard,
};
use std::{
    collections::{HashMap, VecDeque},
    os::fd::OwnedFd,
    sync::Arc,
    time::{Duration, Instant},
};
type Key = (u32, u64, u64, u64);
const GRACE: Duration = Duration::from_secs(5);
const RECENT: usize = 128;
struct Anchor {
    event: ProcessExecEvent,
    ended: Option<(Instant, u64)>,
    exit_seen: Option<Instant>,
    lifetime: Option<Arc<OwnedFd>>,
}
impl Anchor {
    fn response_eligible(&self) -> bool {
        self.ended.is_none()
            && self
                .lifetime
                .as_ref()
                .map_or(self.exit_seen.is_none(), |fd| !whole_process_exited(fd))
    }
}
struct Original {
    generation: u64,
    candidate: MutationCandidate,
    event: FileMutationEvent,
}
pub(crate) struct Runtime {
    generation: u64,
    boot: String,
    guard: Option<Arc<MutationSourceGuard>>,
    capacity: usize,
    anchors: HashMap<Key, Anchor>,
    pending: VecDeque<(Instant, MutationCandidate)>,
    recent: VecDeque<Original>,
    exits: VecDeque<(Instant, ProcessIdentity, u64)>,
    sequence: u64,
    pub(crate) unbound: u64,
    pub(crate) failed: bool,
}
fn key(exec: &ProcessExecEvent) -> Option<Key> {
    let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
        return None;
    };
    let proof = meta.kernel_exec_proof?;
    Some((
        exec.process.pid,
        proof.task_start_monotonic_ns,
        proof.self_exec_id,
        meta.cgroup_id?,
    ))
}
fn candidate_key(c: &MutationCandidate) -> Key {
    (
        c.record.pid,
        c.record.process_birth_ns,
        c.record.exec_epoch,
        c.record.cgroup_id,
    )
}
fn whole_process_exited(fd: &OwnedFd) -> bool {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut handles = [PollFd::new(fd, PollFlags::IN)];
    poll(&mut handles, 0).is_ok()
        && handles[0].revents().contains(PollFlags::IN)
        && !handles[0]
            .revents()
            .intersects(PollFlags::ERR | PollFlags::NVAL)
}
fn pin_lifetime(exec: &ProcessExecEvent) -> Option<Arc<OwnedFd>> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(exec.process.pid).ok()?)?;
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
    let current = darkaegis_response::process::target_for_pid(exec.process.pid).ok()?;
    if current.boot_session_id != exec.host.boot_session_id
        || current.generation_domain != exec.process.generation_domain
        || Some(current.start_time_monotonic_ns) != exec.process.start_time_monotonic_ns
    {
        return None;
    }
    Some(Arc::new(fd))
}
impl Runtime {
    pub(crate) fn new(boot: String, guard: Arc<MutationSourceGuard>, capacity: usize) -> Self {
        Self {
            generation: 1,
            boot,
            guard: Some(guard),
            capacity,
            anchors: HashMap::new(),
            pending: VecDeque::new(),
            recent: VecDeque::new(),
            exits: VecDeque::new(),
            sequence: 0,
            unbound: 0,
            failed: false,
        }
    }
    pub(crate) fn guard_current(&self) -> Result<(), String> {
        if self.failed {
            return Err("persistence_binding_stopped".into());
        }
        self.guard
            .as_ref()
            .ok_or("persistence_source_unavailable")?
            .current()
    }
    fn emit(&mut self, candidate: MutationCandidate, bind: bool) -> Result<Event, String> {
        self.emit_generation(candidate, bind, self.generation)
    }
    fn emit_generation(
        &mut self,
        candidate: MutationCandidate,
        bind: bool,
        generation: u64,
    ) -> Result<Event, String> {
        let k = candidate_key(&candidate);
        let exec = if bind {
            self.anchors
                .get(&k)
                .filter(|a| {
                    a.ended
                        .is_none_or(|(_, end)| candidate.record.completed_ns < end)
                })
                .map(|a| &a.event)
        } else {
            None
        };
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("persistence_sequence_exhausted")?;
        let id = format!(
            "mutation:{}:{}:{}:{}:{}",
            self.boot,
            candidate.record.completed_ns,
            k.0,
            std::process::id(),
            self.sequence
        );
        let event = match candidate.bind(exec, &self.boot, id.clone()) {
            Ok(event) => event,
            Err(reason) if exec.is_some() => {
                self.fail("canonical_association", Some(&reason));
                candidate.bind(None, &self.boot, id)?
            }
            Err(reason) => return Err(reason),
        };
        if event.exec_event_id().is_none() {
            self.unbound = self.unbound.saturating_add(1);
        }
        if self.recent.len() == RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(Original {
            generation,
            candidate,
            event: event.clone(),
        });
        Ok(Event::FileMutation(event))
    }
    fn fail(&mut self, stage: &'static str, reason: Option<&str>) {
        tracing::warn!(
            event = "persistence_binding_failed",
            stage,
            reason,
            generation = self.generation,
            anchors = self.anchors.len(),
            pending = self.pending.len(),
            capacity = self.capacity,
            "mutation binding revoked"
        );
        self.failed = true;
        if let Some(guard) = &self.guard {
            guard.invalidate();
        }
    }
    fn reclaim_historical_anchor(&mut self) -> bool {
        let oldest = self
            .anchors
            .iter()
            .filter_map(|(key, anchor)| {
                let retired_at = anchor.ended.map(|(at, _)| at).or(anchor.exit_seen)?;
                (!anchor.response_eligible()).then_some((retired_at, *key))
            })
            .min();
        oldest.is_some_and(|(_, key)| self.anchors.remove(&key).is_some())
    }
    /// Original source ownership and independent anchor checks, never a JSON-only grant.
    /// Dispatch must additionally call guard_current and its existing task/policy guards.
    pub(crate) fn retains(&self, event: &FileMutationEvent) -> bool {
        !self.failed
            && event.host.boot_session_id == self.boot
            && self.recent.iter().any(|o| {
                o.generation == self.generation
                    && o.event == *event
                    && self
                        .anchors
                        .get(&candidate_key(&o.candidate))
                        .is_some_and(|a| {
                            a.response_eligible()
                                && event.exec_event_id() == Some(a.event.event_id.as_str())
                                && o.candidate
                                    .record
                                    .matches_exec(&a.event, &self.boot)
                                    .is_ok()
                        })
            })
    }
    pub(crate) fn pending(&self) -> usize {
        self.pending.len()
    }
    pub(crate) fn retained(&self) -> usize {
        if self.failed {
            0
        } else {
            self.recent
                .iter()
                .filter(|o| o.generation == self.generation)
                .count()
        }
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    /// Fresh attachment discards live anchors/authority while keeping readable observations.
    fn retire_generation(&mut self, generation: u64) -> Result<(), String> {
        if !self.failed || !self.pending.is_empty() || generation <= self.generation {
            return Err("persistence_recovery_boundary_invalid".into());
        }
        self.generation = generation;
        self.anchors.clear();
        self.exits.clear();
        self.failed = false;
        Ok(())
    }
    pub(crate) fn resume_source(
        &mut self,
        guard: Arc<MutationSourceGuard>,
        generation: u64,
    ) -> Result<(), String> {
        guard.current()?;
        self.retire_generation(generation)?;
        self.guard = Some(guard);
        Ok(())
    }
    /// A late frame from a retired producer remains evidence, never current proof.
    pub(crate) fn candidate_generation(
        &mut self,
        candidate: MutationCandidate,
        generation: u64,
    ) -> Result<Vec<Event>, String> {
        if generation == self.generation {
            return self.candidate(candidate);
        }
        if generation == 0 || generation > self.generation {
            return Err("persistence_delivery_generation_invalid".into());
        }
        let mut result = self.maintain()?;
        result.push(self.emit_generation(candidate, false, generation)?);
        Ok(result)
    }
    pub(crate) fn recent(&self, process: Option<ProcessIdentity>) -> Vec<FileMutationEvent> {
        self.recent
            .iter()
            .rev()
            .filter(|o| process.is_none_or(|p| p == o.event.process))
            .take(2)
            .map(|o| o.event.clone())
            .collect()
    }
    pub(crate) fn recent_pid(&self, pid: u32) -> Vec<FileMutationEvent> {
        self.recent
            .iter()
            .rev()
            .find(|o| o.event.process.pid == pid)
            .map(|o| self.recent(Some(o.event.process)))
            .unwrap_or_default()
    }
    pub(crate) fn maintain(&mut self) -> Result<Vec<Event>, String> {
        self.maintain_at(Instant::now())
    }
    fn maintain_at(&mut self, now: Instant) -> Result<Vec<Event>, String> {
        let mut result = vec![];
        while self
            .pending
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= GRACE)
        {
            let (_, candidate) = self
                .pending
                .pop_front()
                .ok_or("persistence_pending_inconsistent")?;
            result.push(self.emit(candidate, false)?);
        }
        self.anchors.retain(|_, a| {
            a.ended
                .is_none_or(|(at, _)| now.saturating_duration_since(at) < GRACE)
                && !(a
                    .exit_seen
                    .is_some_and(|at| now.saturating_duration_since(at) >= GRACE)
                    && a.lifetime
                        .as_ref()
                        .is_none_or(|fd| whole_process_exited(fd)))
        });
        self.exits
            .retain(|(at, _, _)| now.saturating_duration_since(*at) < GRACE);
        Ok(result)
    }
    pub(crate) fn candidate(&mut self, candidate: MutationCandidate) -> Result<Vec<Event>, String> {
        let mut result = self.maintain()?;
        if let Some(guard) = &self.guard {
            let mapped = guard.selection(&candidate.record)?;
            if mapped != (candidate.selection.clone(), candidate.file_selection) {
                return Err("persistence_selection_mismatch".into());
            }
        }
        if self.failed {
            result.push(self.emit(candidate, false)?);
            return Ok(result);
        }
        if self.anchors.contains_key(&candidate_key(&candidate)) {
            result.push(self.emit(candidate, true)?);
        } else if self.pending.len() >= self.capacity {
            self.fail("pending_capacity", None);
            while let Some((_, old)) = self.pending.pop_front() {
                result.push(self.emit(old, false)?);
            }
            result.push(self.emit(candidate, false)?);
        } else {
            self.pending.push_back((Instant::now(), candidate));
        }
        Ok(result)
    }
    pub(crate) fn canonical(&mut self, event: &Event) -> Result<Vec<Event>, String> {
        let mut result = self.maintain()?;
        let now = Instant::now();
        match event {
            Event::ProcessExit(exit)
                if exit.host.boot_session_id == self.boot
                    && !exit.process.generation_domain.is_legacy() =>
            {
                if let Some(time) = exit.timestamp.source_monotonic_ns {
                    if self.exits.len() >= self.capacity {
                        self.exits.pop_front();
                    }
                    self.exits.push_back((now, exit.process, time));
                    for anchor in self.anchors.values_mut() {
                        if anchor.event.process == exit.process
                            && anchor
                                .event
                                .timestamp
                                .source_monotonic_ns
                                .is_some_and(|t| t <= time)
                        {
                            anchor.exit_seen.get_or_insert(now);
                        }
                    }
                }
            }
            Event::ProcessExec(exec)
                if !self.failed
                    && exec.host.boot_session_id == self.boot
                    && !exec.process.generation_domain.is_legacy() =>
            {
                let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
                    return Ok(result);
                };
                if meta.cgroup_id.is_none_or(|id| {
                    self.guard
                        .as_ref()
                        .is_some_and(|g| !g.scope_ids().contains(&id))
                }) {
                    return Ok(result);
                }
                let Some(k) = key(exec) else {
                    return Ok(result);
                };
                if let Some(old) = self.anchors.get(&k) {
                    let mut same = exec.clone();
                    same.executable.arguments = None;
                    if old.event == same {
                        return Ok(result);
                    }
                    self.fail("ambiguous_canonical_execution", None);
                    return Err("persistence_ambiguous_canonical_exec".into());
                }
                let time = exec
                    .timestamp
                    .source_monotonic_ns
                    .ok_or("persistence_canonical_clock_missing")?;
                let exit_seen = self
                    .exits
                    .iter()
                    .filter(|(_, p, t)| *p == exec.process && *t >= time)
                    .map(|(at, _, _)| *at)
                    .min();
                let mut ended = None;
                for (old, anchor) in &mut self.anchors {
                    if old.0 != k.0 || old.1 != k.1 || old.2 == k.2 {
                        continue;
                    }
                    let old_time = anchor.event.timestamp.source_monotonic_ns.unwrap_or(0);
                    if old_time < time && anchor.ended.is_none_or(|(_, end)| time < end) {
                        anchor.ended = Some((now, time));
                    }
                    if old_time > time && ended.is_none_or(|(_, end)| old_time < end) {
                        ended = Some((now, old_time));
                    }
                }
                let lifetime = self
                    .anchors
                    .values()
                    .filter(|a| a.event.process == exec.process)
                    .find_map(|a| {
                        a.lifetime
                            .as_ref()
                            .filter(|fd| !whole_process_exited(fd))
                            .cloned()
                    })
                    .or_else(|| pin_lifetime(exec));
                // Keep the grace window for late evidence when there is space.
                // Under pressure, historical anchors can yield their slots
                // without revoking the source or displacing a live anchor.
                if self.anchors.len() >= self.capacity && !self.reclaim_historical_anchor() {
                    self.fail("anchor_capacity", None);
                    while let Some((_, candidate)) = self.pending.pop_front() {
                        result.push(self.emit(candidate, false)?);
                    }
                    return Ok(result);
                }
                let mut event = exec.clone();
                event.executable.arguments = None;
                self.anchors.insert(
                    k,
                    Anchor {
                        event,
                        ended,
                        exit_seen,
                        lifetime,
                    },
                );
                let mut remaining = VecDeque::new();
                while let Some((at, candidate)) = self.pending.pop_front() {
                    if candidate_key(&candidate) == k {
                        result.push(self.emit(candidate, true)?);
                    } else {
                        remaining.push_back((at, candidate));
                    }
                }
                self.pending = remaining;
            }
            _ => {}
        }
        Ok(result)
    }
    pub(crate) fn stop(&mut self) -> Result<Vec<Event>, String> {
        self.failed = true;
        if let Some(g) = &self.guard {
            g.invalidate();
        }
        let mut events = vec![];
        while let Some((_, candidate)) = self.pending.pop_front() {
            events.push(self.emit(candidate, false)?);
        }
        Ok(events)
    }
}
