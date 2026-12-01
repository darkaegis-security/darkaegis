//! Bounded two-sided exact canonical binding and volatile local observations.
use darkaegis_events::{
    Event, InterpreterActivityEvent, ProcessExecEvent, ProcessIdentity, ProcessPlatformMetadata,
};
use darkaegis_telemetry::linux::interpreter_evidence::{InterpreterCandidate, InterpreterServiceScopes};
use std::sync::Arc;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
type Key = (u32, u64, u64);
const GRACE: Duration = Duration::from_secs(5);
struct Anchor {
    at: Option<Instant>,
    event: ProcessExecEvent,
    seen: HashSet<(u8, u64)>,
}
pub(crate) struct Runtime {
    boot: String,
    scopes: HashSet<u64>,
    services: Option<Arc<InterpreterServiceScopes>>,
    capacity: usize,
    anchors: HashMap<Key, Anchor>,
    pending: VecDeque<(Instant, InterpreterCandidate)>,
    recent: VecDeque<InterpreterActivityEvent>,
    sequence: u64,
    pub(crate) expired: u64,
    pub(crate) failed: bool,
}
fn key(event: &ProcessExecEvent) -> Option<Key> {
    let ProcessPlatformMetadata::Linux(m) = event.platform.as_ref()? else {
        return None;
    };
    let p = m.kernel_exec_proof?;
    Some((event.process.pid, p.task_start_monotonic_ns, p.self_exec_id))
}
impl Runtime {
    pub(crate) fn new(
        boot: String, scopes: Vec<u64>, services: Option<Arc<InterpreterServiceScopes>>, capacity: usize,
    ) -> Self {
        Self {
            boot,
            scopes: scopes.into_iter().collect(),
            services,
            capacity,
            anchors: HashMap::new(),
            pending: VecDeque::new(),
            recent: VecDeque::new(),
            sequence: 0,
            expired: 0,
            failed: false,
        }
    }
    pub(crate) fn retains(&self, proof: &InterpreterActivityEvent) -> bool {
        !self.failed
            && self.boot == proof.host.boot_session_id
            && self.recent.iter().any(|original| original == proof)
            && proof
                .process
                .start_time_monotonic_ns
                .and_then(|birth| {
                    self.anchors
                        .get(&(proof.process.pid, birth, proof.execution_epoch))
                })
                .is_some_and(|anchor| anchor.event.event_id == proof.exec_event_id)
    }
    pub(crate) fn maintain(&mut self) {
        let now = Instant::now();
        self.anchors
            .retain(|_, a| a.at.is_none_or(|at| now.duration_since(at) < GRACE));
        while self
            .pending
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= GRACE)
        {
            self.pending.pop_front();
            self.expired = self.expired.saturating_add(1);
        }
    }
    fn bind(&mut self, candidate: InterpreterCandidate) -> Result<Event, String> {
        let k = candidate.key();
        let anchor = self.anchors.get_mut(&k).ok_or("missing canonical anchor")?;
        let identity = match &candidate {
            InterpreterCandidate::Kernel { .. } => (0, 0),
            InterpreterCandidate::Input(p) => (1, p.handle),
        };
        if anchor.seen.len() >= 65 || !anchor.seen.insert(identity) {
            return Err("duplicate or excessive interpreter proof".into());
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("interpreter sequence exhausted")?;
        let time = match &candidate {
            InterpreterCandidate::Kernel { launch, .. } => launch.success.timestamp_ns,
            InterpreterCandidate::Input(p) => p.source_times_ns[2],
        };
        let id = format!(
            "interpreter:{}:{}:{}:{}:{}",
            self.boot,
            time,
            k.0,
            std::process::id(),
            self.sequence
        );
        let event = candidate.bind(&anchor.event, &self.boot, id)?;
        if let Event::InterpreterActivity(e) = &event {
            if self.recent.len() == 128 {
                self.recent.pop_front();
            }
            self.recent.push_back(e.clone());
        }
        Ok(event)
    }
    pub(crate) fn candidate(
        &mut self,
        candidate: InterpreterCandidate,
    ) -> Result<Option<Event>, String> {
        if self.failed {
            return Err("interpreter binding stopped".into());
        }
        self.maintain();
        if self.anchors.contains_key(&candidate.key()) {
            return self.bind(candidate).map(Some);
        }
        if self.pending.len() >= self.capacity {
            self.failed = true;
            return Err("interpreter pending capacity exceeded".into());
        }
        self.pending.push_back((Instant::now(), candidate));
        Ok(None)
    }
    pub(crate) fn canonical(&mut self, event: &Event) -> Result<Vec<Event>, String> {
        if self.failed {
            return Ok(vec![]);
        }
        self.maintain();
        let now = Instant::now();
        match event {
            Event::ProcessExit(e) => {
                for (k, anchor) in &mut self.anchors {
                    if e.host.boot_session_id == self.boot
                        && e.process == anchor.event.process
                        && k.0 == e.process.pid
                    {
                        anchor.at = Some(now);
                    }
                }
                return Ok(vec![]);
            }
            Event::ProcessExec(e) => {
                let Some(ProcessPlatformMetadata::Linux(m)) = &e.platform else {
                    return Ok(vec![]);
                };
                if m.cgroup_id.is_none_or(|id| {
                    !self.scopes.contains(&id) && !self.services.as_ref().is_some_and(|s| s.contains(id))
                })
                    || e.host.boot_session_id != self.boot
                    || e.process.generation_domain.is_legacy()
                {
                    return Ok(vec![]);
                }
                let Some(k) = key(e) else {
                    return Ok(vec![]);
                };
                if let Some(old) = self.anchors.get(&k) {
                    if old.event.event_id == e.event_id {
                        return Ok(vec![]);
                    }
                    self.failed = true;
                    return Err("ambiguous canonical execution".into());
                }
                if self.anchors.len() >= self.capacity {
                    self.failed = true;
                    return Err("interpreter canonical capacity exceeded".into());
                }
                for (old, anchor) in &mut self.anchors {
                    if old.0 == k.0 && old.1 == k.1 {
                        anchor.at = Some(now);
                    }
                }
                self.anchors.insert(
                    k,
                    Anchor {
                        at: None,
                        event: e.clone(),
                        seen: HashSet::new(),
                    },
                );
                let mut matches = vec![];
                let mut remaining = VecDeque::new();
                while let Some((at, p)) = self.pending.pop_front() {
                    if p.key() == k {
                        matches.push(self.bind(p)?);
                    } else {
                        remaining.push_back((at, p));
                    }
                }
                self.pending = remaining;
                Ok(matches)
            }
            _ => Ok(vec![]),
        }
    }
    pub(crate) fn recent_pid(&self, pid: u32) -> Vec<InterpreterActivityEvent> {
        self.recent
            .iter()
            .rev()
            .find(|e| e.process.pid == pid)
            .map(|e| self.recent(Some(e.process)))
            .unwrap_or_default()
    }
    pub(crate) fn recent(&self, process: Option<ProcessIdentity>) -> Vec<InterpreterActivityEvent> {
        self.recent
            .iter()
            .rev()
            .filter(|e| process.is_none_or(|p| e.process == p))
            .take(4)
            .cloned()
            .collect()
    }
}
