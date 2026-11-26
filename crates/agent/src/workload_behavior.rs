//! Bounded metadata correlation rooted in an already verified service child.
//! No trust is inferred from a process name, a path, or network timing alone.
use super::{WorkloadAuditRecord, finding};
use darkaegis_detection::DetectionFinding;
use darkaegis_events::{
    AlertEvidenceStep, AlertEvidenceStepKind as Kind, AlertEvidenceStepRelation as Relation,
    AlertSeverity, Event, ExecutableImageEvent, ExecutableImagePlatformMetadata, FileActivityEvent,
    FileActivityPlatformMetadata, FileOperation, NetworkConnectionOutcome, NetworkDirection,
    ProcessExecEvent, ProcessExitEvent, ProcessIdentity, ProcessPlatformMetadata,
};
use std::{
    collections::{HashMap, VecDeque},
    os::fd::OwnedFd,
    sync::Arc,
    time::{Duration, Instant},
};

const CHAINS: usize = 32;
const MEMBERS: usize = 16;
const EXTRA_CLASSES: usize = 9;
const CONTEXTS: usize = 256;
const UNVERIFIED: usize = 32;
const WINDOW: Duration = Duration::from_secs(300);
const REORDER: Duration = Duration::from_secs(2);
// Covers independent collector reorder and the two-second image join window.
const CLOSED_GRACE: Duration = Duration::from_secs(5);
// Independent exec trace readers timestamp the same hook a few microseconds
// apart. Require a unique same-generation/path/inode image within this bound;
// this is a bounded cross-collector association, not timestamp equality.
const EXEC_SKEW_NS: u64 = 1_000_000;
pub(super) const RULE: &str = "DA-WORKLOAD-NETWORK-WRITE-EXECUTION";
type ProcessKey = (darkaegis_events::ProcessGenerationDomain, u32, u64);
type FileKey = (u64, u64);

struct Member {
    exec: ProcessExecEvent,
    record: WorkloadAuditRecord,
    image: ExecutableImageEvent,
    source: u64,
    end_source: Option<u64>,
    end_unix: Option<u64>,
    exited_at: Option<Instant>,
    lifetime: Option<Arc<OwnedFd>>,
    approved_network_root: bool,
    approved_interpreter_root: bool,
    approved_process_write_root: bool,
    approved_persistence_root: bool,
}
pub(super) struct ResponseCandidate {
    pub(super) rule_id: &'static str,
    pub(super) evidence_steps: Vec<AlertEvidenceStep>,
    pub(super) record: WorkloadAuditRecord,
    pub(super) exec: ProcessExecEvent,
    pub(super) image: ExecutableImageEvent,
    pub(super) interpreter: Option<darkaegis_events::InterpreterActivityEvent>,
    pub(super) mutation: Option<darkaegis_events::FileMutationEvent>,
}
struct Chain {
    root: WorkloadAuditRecord,
    started: Instant,
    members: Vec<Member>,
    emitted: bool,
    completed_at: u64,
    completed_epochs: Vec<(ProcessKey, u64)>,
    deviation_recorded: bool,
    extra_completed: Vec<(&'static str, ProcessKey, u64)>,
}
#[derive(Default)]
pub(super) struct Correlator {
    persistence_paths: Vec<darkaegis_events::FilePath>,
    chains: VecDeque<Chain>,
    context: VecDeque<(Instant, Event)>,
    unverified: VecDeque<(Instant, Event)>,
    unverified_floor: Option<(Instant, u64)>,
    exits: VecDeque<(Instant, ProcessExitEvent)>,
    anchor: Option<(String, String)>,
    pub(super) findings: u64,
    pub(super) expired: u64,
    pub(super) losses: u64,
}
impl Correlator {
    pub(super) fn configure_persistence(&mut self, paths: &[std::path::PathBuf]) {
        use std::os::unix::ffi::OsStrExt;
        self.persistence_paths = paths
            .iter()
            .filter_map(|p| {
                darkaegis_events::FilePath::from_unix_bytes(p.as_os_str().as_bytes().to_vec()).ok()
            })
            .collect();
    }
    pub(super) fn tracked(&self) -> u64 {
        self.chains.len() as u64
    }
    pub(super) fn synchronize(&mut self, anchor: Option<(&str, &str)>) {
        let next = anchor.map(|(boot, activation)| (boot.to_owned(), activation.to_owned()));
        if self.anchor != next {
            self.invalidate();
            self.anchor = next;
        }
    }
    pub(super) fn invalidate(&mut self) {
        if !self.chains.is_empty() {
            self.losses = self.losses.saturating_add(1);
        }
        self.chains.clear();
        self.context.clear();
        self.unverified.clear();
        self.unverified_floor = None;
        self.exits.clear();
    }
    pub(super) fn maintain(&mut self, now: Instant) {
        let old = self.chains.len();
        self.chains.retain(|c| {
            now.saturating_duration_since(c.started) < WINDOW
                && !c.members.iter().all(|m| {
                    m.exited_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= CLOSED_GRACE)
                        && m.lifetime
                            .as_ref()
                            .is_some_and(|fd| whole_process_exited(fd))
                })
        });
        self.expired = self
            .expired
            .saturating_add((old - self.chains.len()) as u64);
        let mut retired_members = false;
        for chain in &mut self.chains {
            let closed: Vec<bool> = chain
                .members
                .iter()
                .map(|m| {
                    m.exited_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= CLOSED_GRACE)
                        && m.lifetime
                            .as_ref()
                            .is_some_and(|fd| whole_process_exited(fd))
                })
                .collect();
            let keep: Vec<bool> = chain
                .members
                .iter()
                .enumerate()
                .map(|(index, m)| {
                    index == 0
                        || !closed[index]
                        || chain.members.iter().enumerate().any(|(child, descendant)| {
                            !closed[child] && descendant.record.ancestry.contains(&m.record.process)
                        })
                        || pending_network_writer(chain, m, &self.context)
                })
                .collect();
            if keep.iter().any(|retain| !*retain) {
                retired_members = true;
                let mut index = 0;
                chain.members.retain(|_| {
                    let retain = keep[index];
                    index += 1;
                    retain
                });
                let retained: Vec<_> = chain
                    .members
                    .iter()
                    .map(|m| (key(m.record.process), m.source))
                    .collect();
                chain
                    .completed_epochs
                    .retain(|epoch| retained.contains(epoch));
                chain
                    .extra_completed
                    .retain(|(_, process, source)| retained.contains(&(*process, *source)));
            }
        }
        if old != self.chains.len() || retired_members {
            // Retire closed observations, but preserve outside mutations that
            // could invalidate any still-tracked write. Fresh reordered input
            // keeps its existing short observation allowance.
            let active = |event: &Event| {
                actor(event).is_some_and(|(boot, p)| {
                    self.chains.iter().any(|c| {
                        c.root.boot_session_id == boot
                            && c.members.iter().any(|m| m.record.process == p)
                    })
                })
            };
            let writes: Vec<_> = self
                .context
                .iter()
                .filter_map(|(_, event)| match event {
                    Event::FileActivity(f)
                        if f.operation == FileOperation::ContentModified && active(event) =>
                    {
                        Some(f.clone())
                    }
                    _ => None,
                })
                .collect();
            self.context.retain(|(at, event)| {
                now.saturating_duration_since(*at) < REORDER
                    || active(event)
                    || writes.iter().any(|f| matching_mutation(f, event))
            });
        }
        self.exits
            .retain(|(at, _)| now.saturating_duration_since(*at) < CLOSED_GRACE);
        let ttl = if self.chains.is_empty() {
            REORDER
        } else {
            WINDOW
        };
        while self
            .context
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= ttl)
        {
            self.context.pop_front();
        }
        self.unverified
            .retain(|(at, _)| now.saturating_duration_since(*at) < REORDER);
        if self
            .unverified_floor
            .is_some_and(|(at, _)| now.saturating_duration_since(at) >= REORDER)
        {
            self.unverified_floor = None;
        }
    }
    /// An exec boundary invalidates the prior live image even before its new
    /// pinned image is available. Repeated or delayed old execs cannot revive it.
    pub(super) fn execution(&mut self, exec: &ProcessExecEvent) {
        for chain in &mut self.chains {
            if chain.root.boot_session_id != exec.host.boot_session_id {
                continue;
            }
            for member in &mut chain.members {
                if member.record.process == exec.process
                    && exec
                        .timestamp
                        .source_monotonic_ns
                        .is_some_and(|s| s > member.source)
                {
                    let source = exec.timestamp.source_monotonic_ns;
                    if member
                        .end_source
                        .is_none_or(|end| source.is_some_and(|s| s < end))
                    {
                        member.end_source = source;
                        member.end_unix = Some(exec.timestamp.observed_unix_ns);
                    }
                }
            }
        }
    }
    pub(super) fn exited(&mut self, exit: ProcessExitEvent, now: Instant) {
        if !matches!(&exit.platform,Some(ProcessPlatformMetadata::Linux(m)) if m.tid==exit.process.pid)
            || exit.process.start_time_monotonic_ns.is_none()
            || exit.timestamp.source_monotonic_ns.is_none()
        {
            return;
        }
        for chain in &mut self.chains {
            if chain.root.boot_session_id != exit.host.boot_session_id {
                continue;
            }
            for member in &mut chain.members {
                if exit_matches(&exit, member) {
                    member.exited_at.get_or_insert(now);
                }
            }
        }
        if self.exits.len() >= CONTEXTS {
            self.exits.pop_front();
        }
        self.exits.push_back((now, exit));
    }

    pub(super) fn register_selected(
        &mut self,
        record: WorkloadAuditRecord,
        exec: &ProcessExecEvent,
        image: ExecutableImageEvent,
        now: Instant,
        approved_network_root: bool,
        approved_interpreter_root: bool,
        approved_process_write_root: bool,
        approved_persistence_root: bool,
    ) -> bool {
        self.maintain(now);
        if self.anchor.as_ref()
            != Some(&(record.boot_session_id.clone(), record.invocation_id.clone()))
        {
            return false;
        }
        let Some(source) = exec.timestamp.source_monotonic_ns else {
            return false;
        };
        let existing = self.chains.iter().position(|chain| {
            chain.root.boot_session_id == record.boot_session_id
                && chain.root.invocation_id == record.invocation_id
                && record.ancestry.contains(&chain.root.process)
        });
        let lifetime = self
            .chains
            .iter()
            .filter(|c| c.root.boot_session_id == record.boot_session_id)
            .flat_map(|c| &c.members)
            .find(|m| m.record.process == record.process)
            .and_then(|m| m.lifetime.clone())
            .filter(|fd| !whole_process_exited(fd))
            .or_else(|| pin_lifetime(&record));
        let mut member = Member {
            exec: exec.clone(),
            record: record.clone(),
            image: image.clone(),
            source,
            end_source: None,
            end_unix: None,
            exited_at: None,
            lifetime,
            approved_network_root,
            approved_interpreter_root,
            approved_process_write_root,
            approved_persistence_root,
        };
        member.exited_at = self
            .exits
            .iter()
            .filter(|(_, exit)| exit_matches(exit, &member))
            .map(|(at, _)| *at)
            .min();
        if let Some(index) = existing {
            let chain = &mut self.chains[index];
            let first_deviation = record.outcome == "violation" && !chain.deviation_recorded;
            chain.deviation_recorded |= first_deviation;
            if !chain
                .members
                .iter()
                .any(|m| m.record.process == record.process && m.source == source)
            {
                if chain.members.len() >= MEMBERS {
                    let removed = chain.members.remove(1);
                    chain
                        .completed_epochs
                        .retain(|(p, s)| *p != key(removed.record.process) || *s != removed.source);
                    chain.extra_completed.retain(|(_, p, s)| {
                        *p != key(removed.record.process) || *s != removed.source
                    });
                    self.losses = self.losses.saturating_add(1);
                }
                chain.members.push(member);
                // A new verified execution is a new response opportunity,
                // even when an earlier payload in this branch was handled.
                chain.emitted = false;
            }
            if !chain.emitted {
                self.promote_context(&record, now);
            }
            return first_deviation;
        }
        if record.outcome != "violation"
            && !(record.outcome == "allowed"
                && (approved_network_root
                    || approved_interpreter_root
                    || approved_process_write_root
                    || approved_persistence_root))
        {
            return false;
        }
        if self.chains.len() >= CHAINS {
            self.chains.pop_front();
            self.losses = self.losses.saturating_add(1);
        }
        self.chains.push_back(Chain {
            deviation_recorded: record.outcome == "violation",
            root: record.clone(),
            started: now,
            members: vec![member],
            emitted: false,
            completed_at: 0,
            completed_epochs: vec![],
            extra_completed: vec![],
        });
        self.promote_context(&record, now);
        true
    }
    fn promote_context(&mut self, record: &WorkloadAuditRecord, now: Instant) {
        let mut remaining = VecDeque::new();
        let mut admitted = Vec::new();
        while let Some((at, event)) = self.unverified.pop_front() {
            if now.saturating_duration_since(at) >= REORDER {
                continue;
            }
            if actor(&event)
                .is_some_and(|(boot, p)| boot == record.boot_session_id && p == record.process)
            {
                admitted.push((at, event));
            } else {
                remaining.push_back((at, event));
            }
        }
        self.unverified = remaining;
        for (at, event) in admitted {
            self.push_context(at, event);
        }
    }
    pub(super) fn observe(&mut self, event: Event, now: Instant, pending_service_exec: bool) {
        self.maintain(now);
        if self.anchor.is_none() {
            return;
        }
        if matches!(&event, Event::NetworkConnect(n) if n.direction != NetworkDirection::Outbound || n.outcome != NetworkConnectionOutcome::Succeeded)
        {
            return;
        }
        let known = actor(&event).is_some_and(|(boot, p)| {
            self.chains.iter().any(|c| {
                c.root.boot_session_id == boot && c.members.iter().any(|m| m.record.process == p)
            })
        });
        let invalidates = matches!(&event, Event::FileActivity(file) if !matches!(file.operation,FileOperation::Executed|FileOperation::Accessed)
            && self.context.iter().any(|(_,e)|matches!(e,Event::FileActivity(old)
                if old.host.boot_session_id==file.host.boot_session_id
                && (old.path==file.path || file_key(file).is_some_and(|id|file_key(old)==Some(id))))));
        if !known && !pending_service_exec && !invalidates {
            // Unattributed activity has its own short reorder cache. Its normal
            // turnover is not a loss of already verified workload evidence.
            if self.unverified.len() >= UNVERIFIED {
                if let Some((_, old)) = self.unverified.pop_front() {
                    let floor = self
                        .unverified_floor
                        .map_or(0, |(_, t)| t)
                        .max(timestamp(&old));
                    self.unverified_floor = Some((now, floor));
                }
            }
            self.unverified.push_back((now, event));
            return;
        }
        self.push_context(now, event);
    }
    fn push_context(&mut self, at: Instant, event: Event) {
        if let Event::FileActivity(file) = &event {
            if file.operation == FileOperation::ContentModified
                && self
                    .unverified_floor
                    .is_some_and(|(_, floor)| file.timestamp.observed_unix_ns <= floor)
            {
                // A delayed newly attributed write must not bridge a mutation
                // lost while that file/process was still outside verified scope.
                self.context.clear();
                self.losses = self.losses.saturating_add(1);
                return;
            }
            let mut remaining = VecDeque::new();
            while let Some((old_at, old)) = self.unverified.pop_front() {
                if matching_mutation(file, &old) {
                    self.store_context(old_at, old);
                } else {
                    remaining.push_back((old_at, old));
                }
            }
            self.unverified = remaining;
        }
        self.store_context(at, event);
    }
    fn store_context(&mut self, at: Instant, event: Event) {
        if self.context.len() >= CONTEXTS {
            self.context.pop_front();
            self.losses = self.losses.saturating_add(1);
            // A missing mutation may invalidate a file link. Refuse to bridge
            // the missing prefix instead of retaining a partial proof.
            self.context.clear();
        }
        self.context.push_back((at, event));
    }
    pub(super) fn evaluate(&mut self) -> Vec<(Event, DetectionFinding, ResponseCandidate)> {
        let mut context: Vec<&Event> = self.context.iter().map(|(_, e)| e).collect();
        // Independent collectors can deliver out of order. File write clocks
        // are observation clocks, not invented kernel operation timestamps.
        context.sort_by_key(|e| timestamp(e));
        let mut result = vec![];
        for chain in &mut self.chains {
            for event in &context {
                let Some((rule_id, name, kind, process, source)) = additional_behavior(event)
                else {
                    continue;
                };
                let mutation = if let Event::FileMutation(mutation) = event {
                    if !self.persistence_paths.contains(&mutation.selection) {
                        continue;
                    }
                    Some(mutation)
                } else {
                    None
                };
                let Some(leaf) = member(
                    chain,
                    &event.host().boot_session_id,
                    process,
                    timestamp(event),
                    source,
                ) else {
                    continue;
                };
                if mutation
                    .is_some_and(|m| !super::persistence::qualifies(&leaf.exec, &leaf.image, m))
                {
                    continue;
                }
                let approved_network = if leaf.record.outcome == "allowed"
                    && leaf.approved_network_root
                    && rule_id == darkaegis_protocol::BEHAVIOR_PROCESS_WRITE
                {
                    context
                        .iter()
                        .filter_map(|event| match event {
                            Event::NetworkConnect(n) => Some(n),
                            _ => None,
                        })
                        .find(|n| {
                            n.direction == NetworkDirection::Outbound
                                && n.outcome == NetworkConnectionOutcome::Succeeded
                                && n.timestamp
                                    .source_monotonic_ns
                                    .zip(source)
                                    .is_some_and(|(network, write)| network < write)
                                && n.timestamp.observed_unix_ns <= timestamp(event)
                                && member(
                                    chain,
                                    &n.host.boot_session_id,
                                    n.process,
                                    n.timestamp.observed_unix_ns,
                                    n.timestamp.source_monotonic_ns,
                                )
                                .is_some_and(|m| {
                                    m.record.process == leaf.record.process
                                        && m.source == leaf.source
                                })
                        })
                } else {
                    None
                };
                let approved_input = if leaf.record.outcome == "allowed"
                    && leaf.approved_interpreter_root
                    && rule_id == darkaegis_protocol::BEHAVIOR_PROCESS_WRITE
                {
                    let Event::ProcessAccess(write) = event else {
                        continue;
                    };
                    context
                        .iter()
                        .filter_map(|event| match event {
                            Event::InterpreterActivity(input) => Some(input),
                            _ => None,
                        })
                        .find(|input| {
                            super::interpreter::qualifies(&leaf.exec, &leaf.image, input, write)
                        })
                } else {
                    None
                };
                let mut variants = vec![];
                if leaf.record.outcome == "violation" {
                    variants.push((rule_id, name, None, None));
                } else {
                    if mutation.is_some()
                        && leaf.record.outcome == "allowed"
                        && leaf.approved_persistence_root
                    {
                        variants.push((
                            rule_id,
                            if rule_id == darkaegis_protocol::BEHAVIOR_FILE_TAMPERING {
                                name
                            } else {
                                "Selected approved service program modified protected persistence"
                            },
                            None,
                            None,
                        ));
                    }
                    if let Some(network) = approved_network {
                        variants.push((darkaegis_protocol::BEHAVIOR_APPROVED_PROCESS_WRITE,"Selected approved service program connected outbound and wrote another process",Some(network),None));
                    }
                    if leaf.record.outcome == "allowed"
                        && leaf.approved_process_write_root
                        && rule_id == darkaegis_protocol::BEHAVIOR_PROCESS_WRITE
                    {
                        variants.push((
                            darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE,
                            "Selected approved program wrote another process",
                            None,
                            None,
                        ));
                    }
                    if let Some(input) = approved_input {
                        variants.push((
                            darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE,
                            "Selected approved interpreter wrote another process",
                            None,
                            Some(input),
                        ));
                    }
                }
                let mut newly_completed = vec![];
                for (rule_id, name, approved_network, approved_input) in variants {
                    let completed = (rule_id, key(leaf.record.process), leaf.source);
                    if chain.extra_completed.contains(&completed)
                        || chain.extra_completed.len() + newly_completed.len()
                            >= MEMBERS * EXTRA_CLASSES
                    {
                        continue;
                    }
                    let mut finding = finding(&chain.root);
                    finding.rule_id = rule_id;
                    finding.rule_name = name;
                    finding.severity = AlertSeverity::High;
                    finding.behavior_category =
                        if rule_id == darkaegis_protocol::BEHAVIOR_FILE_TAMPERING {
                            darkaegis_events::BehaviorCategory::Impact
                        } else if matches!(
                            rule_id,
                            darkaegis_protocol::BEHAVIOR_PERSISTENCE_WRITE
                                | darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION
                        ) {
                            darkaegis_events::BehaviorCategory::Persistence
                        } else {
                            darkaegis_events::BehaviorCategory::ExploitationAndMemoryAbuse
                        };
                    finding.event_id = event_id(event).unwrap_or("").into();
                    finding.process = leaf.record.process;
                    finding.process_executable = Some(leaf.record.executable.clone());
                    finding.description = if mutation.is_some() {
                        "A verified service child completed a selected protected-file change with exact operation-time execution and file-object proof. Any response is actor-only and occurs after the change."
                    } else if rule_id == darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE {
                        "An explicitly selected approved service program completed a confirmed cross-process write in the same execution. Input source and malicious intent are not established. Only the actor is a response candidate; the write was already observed."
                    } else if approved_input.is_some() {
                        "An explicitly selected approved service interpreter had qualified script/input evidence and subsequently completed a confirmed cross-process write in the same execution. Only the actor is a response candidate; the write was already observed."
                    } else if approved_network.is_some() {
                        "An explicitly selected approved service execution connected outbound and subsequently performed a confirmed cross-process write. Only the actor is a response candidate; the write was already observed."
                    } else {
                        "A verified service child outside the configured executable identities performed an additional security-relevant operation."
                    };
                    for step in &mut finding.evidence_steps {
                        step.relation = Relation::Correlated;
                    }
                    add(&mut finding, &leaf.record.exec_event_id, Kind::FileExecuted);
                    add(
                        &mut finding,
                        &leaf.record.image_event_id,
                        Kind::ExecutableImagePosture,
                    );
                    if let Some(network) = approved_network {
                        add(&mut finding, &network.event_id, Kind::OutboundConnection);
                    }
                    if let Some(input) = approved_input {
                        add(
                            &mut finding,
                            &input.event_id,
                            super::interpreter::step(input),
                        );
                    }
                    add(&mut finding, event_id(event).unwrap_or(""), kind);
                    for step in &mut finding.evidence_steps {
                        step.relation = if step.event_id == finding.event_id {
                            Relation::Trigger
                        } else {
                            Relation::Correlated
                        };
                    }
                    finding.timestamp_unix_ms = timestamp(event) / 1_000_000;
                    let detail = match event {
                        Event::ProcessAccess(access) => format!(
                            "A kernel-confirmed write names target PID {} in correlated generation {}; only the actor is a response candidate. Bytes, exact target-operation binding and malicious intent are not established.",
                            access.target.pid,
                            access.target.start_time_monotonic_ns.unwrap_or(0)
                        ),
                        Event::MemoryActivity(memory) => format!(
                            "A direct executable mapping has backing {} and writable={}. JITs and other legitimate tools may perform this operation; executable policy and explicit response selection remain necessary.",
                            memory.backing, memory.protection.writable
                        ),
                        Event::FileMutation(file) => {
                            format!("{}; {}", file.summary(), file.limitation())
                        }
                        Event::FileActivity(file) => format!(
                            "Persistence-capable path {} was modified. File contents, activation and operation-time execution epoch are not established; automatic persistence response is unavailable.",
                            file.path
                                .escaped_display()
                                .chars()
                                .take(1024)
                                .collect::<String>()
                        ),
                        Event::ExecutableImage(image) => format!(
                            "The pinned executable {} has zero directory links. This includes anonymous or deleted images; filenames do not establish origin or maliciousness. Current link count and the exact execution epoch are checked again before response.",
                            image
                                .path
                                .escaped_display()
                                .chars()
                                .take(1024)
                                .collect::<String>()
                        ),
                        _ => String::new(),
                    };
                    let input_note = approved_input.map_or("", super::interpreter::description);
                    let assessment = if mutation.is_some() && leaf.record.outcome == "allowed" {
                        "is an explicitly selected approved persistence writer restricted by this independent policy; the completed operation matches its exact execution and installed image"
                    } else if rule_id == darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE {
                        "is explicitly selected for a separate confirmed-write restriction. No script, argument, stdin or import provenance is inferred"
                    } else if approved_input.is_some() {
                        "is an explicitly selected approved interpreter; qualified input evidence and the subsequent confirmed cross-process write match this same canonical execution, kernel epoch and installed image. The input is not established as the cause of the write"
                    } else if approved_network.is_some() {
                        "is an explicitly selected approved network-chain image; outbound activity and the subsequent confirmed cross-process write belong to this same execution epoch. Remote byte provenance is not established"
                    } else {
                        "is outside allowed and exception executable identities"
                    };
                    finding.rationale = format!(
                        "{} policy v{}: PID {} in verified activation {} {}. {} This post-execution finding retains original policy evidence; separate durable decisions record any response. {}",
                        chain.root.service_unit,
                        chain.root.policy_version,
                        leaf.record.process.pid,
                        chain.root.invocation_id,
                        assessment,
                        detail,
                        input_note
                    );
                    let candidate = ResponseCandidate {
                        rule_id,
                        evidence_steps: finding.evidence_steps.clone(),
                        record: leaf.record.clone(),
                        exec: leaf.exec.clone(),
                        image: leaf.image.clone(),
                        interpreter: approved_input.cloned(),
                        mutation: mutation.cloned(),
                    };
                    newly_completed.push(completed);
                    self.findings = self.findings.saturating_add(1);
                    result.push(((*event).clone(), finding, candidate));
                }
                chain.extra_completed.extend(newly_completed);
            }
            if chain.emitted {
                continue;
            }
            let mut network = HashMap::new();
            let mut writes: HashMap<
                FileKey,
                (
                    &FileActivityEvent,
                    Option<&darkaegis_events::NetworkConnectEvent>,
                ),
            > = HashMap::new();
            for event in &context {
                match event {
                    Event::NetworkConnect(n)
                        if member(
                            chain,
                            &n.host.boot_session_id,
                            n.process,
                            n.timestamp.observed_unix_ns,
                            n.timestamp.source_monotonic_ns,
                        )
                        .is_some() =>
                    {
                        if !member(
                            chain,
                            &n.host.boot_session_id,
                            n.process,
                            n.timestamp.observed_unix_ns,
                            n.timestamp.source_monotonic_ns,
                        )
                        .is_some_and(|m| m.record.outcome == "violation" || m.approved_network_root)
                        {
                            continue;
                        }
                        network.insert(key(n.process), n);
                    }
                    Event::FileActivity(f)
                        if f.host.boot_session_id == chain.root.boot_session_id
                            && f.operation != FileOperation::Accessed =>
                    {
                        let Some(id) = file_key(f) else {
                            if f.operation != FileOperation::Executed {
                                writes.retain(|_, (write, _)| write.path != f.path);
                            }
                            continue;
                        };
                        if f.operation == FileOperation::ContentModified {
                            // Includes writes by unrelated processes: a later
                            // outside writer must displace the old candidate.
                            let n = network.get(&key(f.process)).copied();
                            writes.insert(id, (f, n));
                        } else if f.operation != FileOperation::Executed {
                            writes.remove(&id);
                        } else if let Some((write, Some(n))) = writes.get(&id) {
                            let Some(writer) = member(
                                chain,
                                &write.host.boot_session_id,
                                write.process,
                                write.timestamp.observed_unix_ns,
                                write.timestamp.source_monotonic_ns,
                            ) else {
                                continue;
                            };
                            if writer.record.outcome != "violation" && !writer.approved_network_root
                            {
                                continue;
                            }
                            let Some(leaf) = execution_member(chain, f) else {
                                continue;
                            };
                            // An approved root supplies provenance only. It and
                            // approved/excepted descendants never become targets.
                            if leaf.record.outcome != "violation" {
                                continue;
                            }
                            if chain
                                .completed_epochs
                                .contains(&(key(leaf.record.process), leaf.source))
                            {
                                continue;
                            }
                            let Some(ExecutableImagePlatformMetadata::Linux(image)) =
                                &leaf.image.platform
                            else {
                                continue;
                            };
                            if write.path != f.path
                                || id != (image.device_id, image.inode)
                                || n.timestamp
                                    .source_monotonic_ns
                                    .is_none_or(|s| s > leaf.source)
                                || write.timestamp.observed_unix_ns >= f.timestamp.observed_unix_ns
                                || n.timestamp.observed_unix_ns >= write.timestamp.observed_unix_ns
                            {
                                continue;
                            }
                            let mut finding = finding(&chain.root);
                            finding.rule_id = RULE;
                            finding.rule_name =
                                "Service child connected out, wrote and executed a file";
                            finding.description = "A verified service execution chain connected outbound, wrote a file, and executed the same observed file identity as an unapproved payload.";
                            finding.severity = AlertSeverity::High;
                            finding.event_id = f.event_id.clone();
                            finding.process = leaf.record.process;
                            finding.process_executable = Some(leaf.record.executable.clone());
                            for step in &mut finding.evidence_steps {
                                step.relation = Relation::Correlated;
                            }
                            add(
                                &mut finding,
                                &writer.record.exec_event_id,
                                Kind::FileExecuted,
                            );
                            add(
                                &mut finding,
                                &writer.record.image_event_id,
                                Kind::ExecutableImagePosture,
                            );
                            add(&mut finding, &n.event_id, Kind::OutboundConnection);
                            add(&mut finding, &write.event_id, Kind::FileWritten);
                            add(&mut finding, &leaf.record.exec_event_id, Kind::FileExecuted);
                            add(
                                &mut finding,
                                &leaf.record.image_event_id,
                                Kind::ExecutableImagePosture,
                            );
                            add(&mut finding, &f.event_id, Kind::FileExecuted);
                            if let Some(step) = finding.evidence_steps.last_mut() {
                                step.relation = Relation::Trigger;
                            }
                            finding.timestamp_unix_ms = f.timestamp.observed_unix_ns / 1_000_000;
                            let root_description = if chain.root.outcome == "allowed" {
                                "explicitly selected allowed network-chain root"
                            } else {
                                "unapproved child"
                            };
                            finding.rationale = format!(
                                "{} policy v{}: {} PID {} and verified descendants in activation {} connect the outbound socket of PID {} to its later file-write observation and successful execution by unapproved PID {}. Write and execution cite the same path, device {} and inode {}. The exec/image association is unique within 1 ms across independent collectors. Executable approval and network-chain provenance are distinct; only the verified unapproved payload is a response candidate. File writes use observation time; transferred bytes, file contents and remote origin are not established. This is a post-execution finding; separate behavior policy decisions record any response.",
                                chain.root.service_unit,
                                chain.root.policy_version,
                                root_description,
                                chain.root.process.pid,
                                chain.root.invocation_id,
                                write.process.pid,
                                f.process.pid,
                                id.0,
                                id.1
                            );
                            let evidence_steps = finding.evidence_steps.clone();
                            result.push((
                                Event::FileActivity(f.clone()),
                                finding,
                                ResponseCandidate {
                                    rule_id: RULE,
                                    evidence_steps,
                                    record: leaf.record.clone(),
                                    exec: leaf.exec.clone(),
                                    image: leaf.image.clone(),
                                    interpreter: None,
                                    mutation: None,
                                },
                            ));
                            let completed_epoch = (key(leaf.record.process), leaf.source);
                            chain.emitted = true;
                            chain.completed_at = f.timestamp.observed_unix_ns;
                            chain.completed_epochs.push(completed_epoch);
                            self.findings = self.findings.saturating_add(1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !self.chains.is_empty() && self.chains.iter().all(|c| c.emitted) {
            // Release old proof while retaining fresh scoped observations for
            // a later execution. Known outside mutations must remain with it.
            // With no assessed chain, the short reorder cache can still hold
            // activity for an independently observed exec awaiting its image.
            let floor = self
                .chains
                .iter()
                .map(|c| c.completed_at)
                .min()
                .unwrap_or(u64::MAX);
            self.context.retain(|(_, event)| timestamp(event) > floor);
        }
        result
    }
}
fn key(p: ProcessIdentity) -> ProcessKey {
    (
        p.generation_domain,
        p.pid,
        p.start_time_monotonic_ns.unwrap_or(0),
    )
}
fn exit_matches(exit: &ProcessExitEvent, member: &Member) -> bool {
    exit.host.boot_session_id == member.record.boot_session_id
        && exit.process == member.record.process
        && exit
            .timestamp
            .source_monotonic_ns
            .is_some_and(|at| at >= member.source)
}
fn pin_lifetime(record: &WorkloadAuditRecord) -> Option<Arc<OwnedFd>> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(record.process.pid).ok()?)?;
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
    let current = darkaegis_response::process::target_for_pid(record.process.pid).ok()?;
    if current.boot_session_id != record.boot_session_id
        || current.generation_domain != record.process.generation_domain
        || Some(current.start_time_monotonic_ns) != record.process.start_time_monotonic_ns
    {
        return None;
    }
    Some(Arc::new(fd))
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
/// A completed sibling may have downloaded a file for a later execution. Its
/// network/write prefix stays bounded by the existing window, even without a
/// live descendant. Ordinary file-only workers do not need that live cache.
fn pending_network_writer(
    chain: &Chain,
    candidate: &Member,
    context: &VecDeque<(Instant, Event)>,
) -> bool {
    if candidate.record.outcome != "violation" && !candidate.approved_network_root {
        return false;
    }
    context.iter().any(|(_,event)|match event {
        Event::FileActivity(write) if write.operation==FileOperation::ContentModified
            && member(chain,&write.host.boot_session_id,write.process,write.timestamp.observed_unix_ns,write.timestamp.source_monotonic_ns)
                .is_some_and(|writer|std::ptr::eq(writer,candidate))=>{
            context.iter().any(|(_,event)|matches!(event,Event::NetworkConnect(network)
                if network.direction==NetworkDirection::Outbound && network.outcome==NetworkConnectionOutcome::Succeeded
                && network.timestamp.observed_unix_ns<write.timestamp.observed_unix_ns
                && member(chain,&network.host.boot_session_id,network.process,network.timestamp.observed_unix_ns,network.timestamp.source_monotonic_ns)
                    .is_some_and(|writer|std::ptr::eq(writer,candidate))))
        },_=>false,
    })
}
fn member<'a>(
    chain: &'a Chain,
    boot: &str,
    process: ProcessIdentity,
    unix: u64,
    source: Option<u64>,
) -> Option<&'a Member> {
    if boot != chain.root.boot_session_id || process.start_time_monotonic_ns.is_none() {
        return None;
    }
    chain.members.iter().rev().find(|m| {
        m.record.process == process
            && unix >= m.image.timestamp.observed_unix_ns
            && source.is_none_or(|s| s >= m.source)
            && m.end_unix.is_none_or(|end| unix < end)
            && m.end_source
                .is_none_or(|end| source.is_none_or(|s| s < end))
    })
}
fn file_key(file: &FileActivityEvent) -> Option<FileKey> {
    if let Some(FileActivityPlatformMetadata::Linux(m)) = &file.platform {
        Some((m.device_id?, m.inode?))
    } else {
        None
    }
}
fn execution_member<'a>(chain: &'a Chain, file: &FileActivityEvent) -> Option<&'a Member> {
    if file.host.boot_session_id != chain.root.boot_session_id {
        return None;
    }
    let source = file.timestamp.source_monotonic_ns?;
    let id = file_key(file)?;
    let mut candidates = chain.members.iter().filter(|m| {
        m.record.process == file.process && m.image.path == file.path
            && source.abs_diff(m.source) <= EXEC_SKEW_NS
            && matches!(&m.image.platform, Some(ExecutableImagePlatformMetadata::Linux(meta)) if (meta.device_id,meta.inode)==id)
    });
    let result = candidates.next()?;
    if candidates.next().is_some()
        || result
            .end_source
            .is_some_and(|end| end <= source.saturating_add(EXEC_SKEW_NS))
    {
        return None;
    }
    Some(result)
}
pub(super) fn timestamp(event: &Event) -> u64 {
    match event {
        Event::NetworkConnect(n) => n.timestamp.observed_unix_ns,
        Event::FileActivity(f) => f.timestamp.observed_unix_ns,
        Event::ProcessAccess(e) => e.timestamp.observed_unix_ns,
        Event::MemoryActivity(e) => e.timestamp.observed_unix_ns,
        Event::ExecutableImage(e) => e.timestamp.observed_unix_ns,
        Event::InterpreterActivity(e) => e.timestamp.observed_unix_ns,
        Event::FileMutation(e) => e.timestamp.observed_unix_ns,
        _ => u64::MAX,
    }
}
pub(super) fn actor(event: &Event) -> Option<(&str, ProcessIdentity)> {
    match event {
        Event::NetworkConnect(n) => Some((&n.host.boot_session_id, n.process)),
        Event::FileActivity(f) => Some((&f.host.boot_session_id, f.process)),
        Event::ProcessAccess(e) => Some((&e.host.boot_session_id, e.actor)),
        Event::MemoryActivity(e) => Some((&e.host.boot_session_id, e.process)),
        Event::ExecutableImage(e) => Some((&e.host.boot_session_id, e.process)),
        Event::InterpreterActivity(e) => Some((&e.host.boot_session_id, e.process)),
        Event::FileMutation(e) => Some((&e.host.boot_session_id, e.process)),
        Event::ProcessExit(e) => Some((&e.host.boot_session_id, e.process)),
        _ => None,
    }
}
pub(super) fn event_id(event: &Event) -> Option<&str> {
    match event {
        Event::FileMutation(e) => Some(&e.event_id),
        Event::FileActivity(e) => Some(&e.event_id),
        Event::ProcessAccess(e) => Some(&e.event_id),
        Event::MemoryActivity(e) => Some(&e.event_id),
        Event::ExecutableImage(e) => Some(&e.event_id),
        Event::InterpreterActivity(e) => Some(&e.event_id),
        _ => None,
    }
}
pub(super) fn additional_behavior(
    event: &Event,
) -> Option<(
    &'static str,
    &'static str,
    Kind,
    ProcessIdentity,
    Option<u64>,
)> {
    use darkaegis_events::{
        FilePath, FilePathKind, MemoryBacking, MemoryEvidenceKind, ProcessAccessOperation,
    };
    use darkaegis_protocol::{
        BEHAVIOR_EXECUTABLE_MEMORY, BEHAVIOR_PERSISTENCE_WRITE, BEHAVIOR_PROCESS_WRITE,
        BEHAVIOR_UNLINKED_EXECUTION,
    };
    match event {
        Event::FileMutation(e)
            if e.exec_event_id().is_some() && e.mutation.response_operation_qualified() =>
        {
            let (rule, name, kind) = match e.mutation {
                darkaegis_events::FileMutationOperation::Truncate { .. } => (
                    darkaegis_protocol::BEHAVIOR_FILE_TAMPERING,
                    "Service program changed protected file size",
                    Kind::FileSizeChanged,
                ),
                darkaegis_events::FileMutationOperation::Unlink { .. } => (
                    darkaegis_protocol::BEHAVIOR_FILE_TAMPERING,
                    "Service program removed protected file entry",
                    Kind::FileEntryRemoved,
                ),
                _ => (
                    darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION,
                    "Unapproved service child modified protected persistence",
                    Kind::PersistenceFileWrite,
                ),
            };
            Some((rule, name, kind, e.process, e.timestamp.source_monotonic_ns))
        }
        Event::ProcessAccess(e)
            if e.operation == ProcessAccessOperation::Write
                && e.actor != e.target
                && matches!(&e.platform,Some(darkaegis_events::ProcessAccessPlatformMetadata::Linux(meta)) if meta.write_confirmed)
                && !e.actor.generation_domain.is_legacy()
                && e.target.generation_domain == e.actor.generation_domain
                && e.actor.start_time_monotonic_ns.is_some()
                && e.target.start_time_monotonic_ns.is_some()
                && e.timestamp.source_monotonic_ns.is_some() =>
        {
            Some((
                BEHAVIOR_PROCESS_WRITE,
                "Unapproved service child wrote another process",
                Kind::CrossProcessAccess,
                e.actor,
                e.timestamp.source_monotonic_ns,
            ))
        }
        Event::MemoryActivity(e)
            if e.evidence == MemoryEvidenceKind::DirectObservation
                && e.protection.executable
                && !e.process.generation_domain.is_legacy()
                && e.timestamp.source_monotonic_ns.is_some()
                && e.backing == MemoryBacking::Anonymous
                && e.protection.writable =>
        {
            Some((
                BEHAVIOR_EXECUTABLE_MEMORY,
                "Unapproved service child created executable memory",
                Kind::ExecutableMemoryOperation,
                e.process,
                e.timestamp.source_monotonic_ns,
            ))
        }
        Event::ExecutableImage(e)
            if !e.process.generation_domain.is_legacy()
                && e.timestamp.source_monotonic_ns.is_some()
                && matches!(&e.platform,Some(ExecutableImagePlatformMetadata::Linux(meta)) if meta.link_count==Some(0)) =>
        {
            Some((
                BEHAVIOR_UNLINKED_EXECUTION,
                "Unapproved service child executed an unlinked image",
                Kind::ExecutableImagePosture,
                e.process,
                e.timestamp.source_monotonic_ns,
            ))
        }
        Event::FileActivity(e) if e.operation == FileOperation::ContentModified => {
            let FilePath::UnixBytes {
                kind: FilePathKind::Absolute,
                value,
            } = &e.path
            else {
                return None;
            };
            (darkaegis_detection::is_systemd_service_path(value)
                || darkaegis_detection::is_cron_path(value)
                || darkaegis_detection::is_authorized_keys_path(value))
            .then_some((
                BEHAVIOR_PERSISTENCE_WRITE,
                "Unapproved service child modified persistence configuration",
                Kind::PersistenceFileWrite,
                e.process,
                e.timestamp.source_monotonic_ns,
            ))
        }
        _ => None,
    }
}
fn matching_mutation(file: &FileActivityEvent, event: &Event) -> bool {
    matches!(event,Event::FileActivity(old) if !matches!(old.operation,FileOperation::Executed|FileOperation::Accessed)
        && old.host.boot_session_id==file.host.boot_session_id
        && (old.path==file.path || file_key(file).is_some_and(|id|file_key(old)==Some(id))))
}
fn add(finding: &mut DetectionFinding, id: &str, kind: Kind) {
    if !finding.supporting_event_ids.iter().any(|e| e == id) {
        finding.supporting_event_ids.push(id.into());
        finding.evidence_steps.push(AlertEvidenceStep {
            event_id: id.into(),
            kind,
            relation: Relation::Correlated,
        });
    }
}
