//! Bounded, post-execution service policy audit. No permission hook or response.
use super::RuntimeStatus;
use darkaegis_common::config::{WorkloadAuditConfig, WorkloadAuditMode};
use darkaegis_detection::DetectionFinding;
use darkaegis_events::{
    AlertConfidence, AlertEvidenceStep, AlertEvidenceStepKind, AlertEvidenceStepRelation,
    AlertSeverity, BehaviorCategory, Event, ExecutableImageEvent, ExecutableImagePlatformMetadata,
    FileObjectType, FileOperation, NetworkConnectionOutcome, NetworkDirection, ProcessExecEvent,
    ProcessIdentity, ProcessPlatformMetadata,
};
use darkaegis_protocol::{
    PROTOCOL_VERSION, WorkloadAuditRecord, WorkloadAuditResponse, WorkloadAuditStatus,
    WorkloadBehaviorReview,
};
use darkaegis_response::process::{now_ms, target_for_pid};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    os::fd::{AsFd, BorrowedFd},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

#[path = "workload_behavior.rs"]
mod behavior;
#[path = "workload_catalog.rs"]
pub(super) mod catalog;
#[path = "workload_interpreter.rs"]
mod interpreter;
#[path = "workload_manager.rs"]
mod manager;
#[path = "workload_persistence.rs"]
mod persistence;
#[path = "workload_recovery.rs"]
mod recovery;

const JOIN_LIMIT: usize = 256;
type Key = (String, u32, Option<u64>, Option<u64>);
type Pending = (
    Instant,
    Option<ProcessExecEvent>,
    Option<ExecutableImageEvent>,
);

pub(super) struct WorkloadAuditor {
    runtime: OnceLock<Weak<RuntimeStatus>>,
    policy: Option<Arc<darkaegis_response::behavior_policy::BehaviorPolicyController>>,
    owner_uid: u32,
    profile_id: Option<String>,
    sender: Option<SyncSender<Event>>,
    receiver: Mutex<Option<mpsc::Receiver<Event>>>,
    view: Mutex<WorkloadAuditResponse>,
    dropped: AtomicU64,
    scope_cgroup: AtomicU64,
    verified_anchor: Mutex<Option<(Arc<Anchor>, FileIdentity)>>,
    config: WorkloadAuditConfig,
    persistence_paths: Vec<PathBuf>,
}

impl WorkloadAuditor {
    pub(super) fn new(config: &WorkloadAuditConfig, behavior_sources_available: bool) -> Arc<Self> {
        let enabled = config.mode == WorkloadAuditMode::Audit;
        let (sender, receiver) = mpsc::sync_channel(64);
        Arc::new(Self {
            runtime: OnceLock::new(),
            policy: None,
            owner_uid: 0,
            profile_id: None,
            sender: enabled.then_some(sender),
            receiver: Mutex::new(enabled.then_some(receiver)),
            view: Mutex::new(WorkloadAuditResponse {
                profile_id: None,
                profiles: vec![],
                protocol_version: PROTOCOL_VERSION,
                recent: vec![],
                behavior_decisions: vec![],
                response_reviews: vec![],
                status: WorkloadAuditStatus {
                    mode: if enabled { "audit" } else { "off" }.into(),
                    service_unit: config.service_unit.clone(),
                    policy_version: config.policy_version,
                    approved_network_roots: config.network_chain_executables.len() as u16,
                    ssh_payload_response_opt_in: config.allow_ssh_payload_response,
                    behavior_sources_available,
                    degraded_reason: enabled.then(|| "service_identity_pending".into()),
                    ..WorkloadAuditStatus::default()
                },
            }),
            dropped: AtomicU64::new(0),
            scope_cgroup: AtomicU64::new(0),
            verified_anchor: Mutex::new(None),
            config: config.clone(),
            persistence_paths: vec![],
        })
    }
    pub(super) fn new_configured(
        config: &darkaegis_common::config::Config,
        owner_uid: u32,
        behavior_sources_available: bool,
    ) -> Arc<Self> {
        let mut worker = Self::new(&config.prevention.workload, behavior_sources_available);
        if let Some(inner) = Arc::get_mut(&mut worker) {
            inner.persistence_paths = config
                .prevention
                .behavior_response
                .persistence_paths
                .clone();
            inner.owner_uid = owner_uid;
            inner.policy = Some(Arc::new(
                darkaegis_response::behavior_policy::BehaviorPolicyController::new(
                    config, owner_uid,
                ),
            ));
        }
        worker
    }
    pub(super) fn set_policy_mode(
        &self,
        mode: darkaegis_protocol::ProtectionMode,
        version: u64,
        generation: u64,
        sha: &str,
    ) -> Result<(), String> {
        self.policy
            .as_ref()
            .ok_or("behavior_policy_unavailable")?
            .set_mode(mode, version, generation, sha)
    }
    pub(super) fn observe(&self, event: &Event) {
        let Some(sender) = &self.sender else { return };
        if let Event::ProcessExit(exit) = event {
            if !matches!(&exit.platform,Some(ProcessPlatformMetadata::Linux(m)) if m.tid==exit.process.pid && m.cgroup_id.is_none_or(|id|id==self.scope_cgroup.load(Ordering::Relaxed)))
            {
                return;
            }
        }
        if !matches!(
            event,
            Event::ProcessExec(_) | Event::ExecutableImage(_) | Event::ProcessExit(_)
        ) && behavior::additional_behavior(event).is_none()
            && !matches!(event, Event::InterpreterActivity(_))
            && !matches!(event, Event::NetworkConnect(n) if n.direction == NetworkDirection::Outbound && n.outcome == NetworkConnectionOutcome::Succeeded)
            && !matches!(event, Event::FileActivity(f) if f.object_type == FileObjectType::RegularFile
                && matches!(f.operation, FileOperation::ContentModified | FileOperation::Executed | FileOperation::Renamed | FileOperation::Deleted | FileOperation::MetadataChanged))
        {
            return;
        }
        let mut event = event.clone();
        if let Event::ProcessExec(exec) = &mut event {
            exec.executable.arguments = None;
        }
        if sender.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub(super) fn snapshot(&self) -> WorkloadAuditResponse {
        let mut result = self.view.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if result.status.active {
            let verified = self
                .verified_anchor
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if !verified.is_some_and(|(anchor, root)| anchor.recheck_root(&root).is_ok()) {
                result.status.active = false;
                result.status.degraded_reason = Some("service_identity_pending".into());
            }
        }
        result.status.dropped = self.dropped.load(Ordering::Relaxed);
        if let Some(policy) = &self.policy {
            let (mut status, decisions) = policy.snapshot();
            if status.active && !result.status.active {
                status.degraded_reason = result.status.degraded_reason.clone();
            }
            status.active &= result.status.active && result.status.behavior_sources_available;
            if status.active
                && !self
                    .runtime
                    .get()
                    .and_then(Weak::upgrade)
                    .is_some_and(|runtime| self.sources_clean(&runtime))
            {
                status.active = false;
                status.degraded_reason = Some("behavior_sources_degraded".into());
            }
            if result.status.dropped != 0 {
                status.active = false;
                status.degraded_reason = Some("behavior_observation_lost".into());
            }
            result.status.behavior_policy = Some(status);
            result.behavior_decisions = decisions;
        }

        while serde_json::to_vec(&result).is_ok_and(|body| body.len() > 60_000) {
            if result.behavior_decisions.pop().is_none() && result.recent.pop().is_none() {
                break;
            }
        }
        result
    }
    pub(super) fn start(self: &Arc<Self>, runtime: Weak<RuntimeStatus>) {
        let _installed = self.runtime.set(runtime.clone());
        let Some(receiver) = self
            .receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        let manager_runtime = tokio::runtime::Handle::current();
        let this = Arc::clone(self);
        let failure_view = Arc::clone(self);
        if thread::Builder::new()
            .name("workload-audit".into())
            .spawn(move || {
                let mut manager = manager::Manager::new(manager_runtime);
                let mut pins = None;
                let mut anchor = None;
                let mut deferred = recovery::Deferred::default();
                let mut pending: HashMap<Key, Pending> = HashMap::new();
                let mut order = VecDeque::new();
                let mut refresh = Instant::now() - Duration::from_secs(2);
                let mut behavior = behavior::Correlator::default();
                behavior.configure_persistence(&this.persistence_paths);
                let mut previous_dropped = 0;
                while runtime.strong_count() > 0 {
                    let now = Instant::now();
                    behavior.maintain(now);
                    let dropped = this.dropped.load(Ordering::Relaxed);
                    if dropped != previous_dropped {
                        behavior.invalidate();
                        this.unavailable("behavior_observation_lost");
                        previous_dropped = dropped;
                    }
                    if refresh.elapsed() >= Duration::from_secs(1) {
                        let verified = (|| {
                            let active_runtime=runtime.upgrade().ok_or("agent_runtime_unavailable")?;
                            if darkaegis_linux_fanotify::exact_process_birth_enabled()
                                && !active_runtime.task_birth_health.as_ref().is_some_and(|h|h.counters().is_ok_and(darkaegis_telemetry::linux::task_birth_source::lifecycle_source_clean)) {
                                return Err("process_identity_source_lost".into());
                            }
                            if pins.is_none() {
                                pins = Some(PolicyPins::load(&this.config)?);
                            }
                            let p = pins.as_ref().ok_or("policy_identity_unavailable")?;
                            p.recheck()?;
                            Anchor::load(&this.config, p, manager.read(&this.config.service_unit)?)
                                .map(|anchor|(anchor,p.root.clone()))
                        })();
                        let mut view = this.view.lock().unwrap_or_else(|e| e.into_inner());
                        match verified {
                            Ok((value,root)) => {
                                let value=Arc::new(value);
                                this.scope_cgroup.store(value.cgroup_inode,Ordering::Relaxed);
                                behavior.synchronize(Some((&value.boot, &value.invocation)));
                                *this.verified_anchor.lock().unwrap_or_else(|e|e.into_inner())=
                                    Some((Arc::clone(&value),root));
                                anchor = Some(value);
                                view.status.active = true;
                                view.status.degraded_reason = None;
                            }
                            Err(reason) => {
                                this.scope_cgroup.store(0,Ordering::Relaxed);
                                *this.verified_anchor.lock().unwrap_or_else(|e|e.into_inner())=None;
                                behavior.synchronize(None);
                                anchor = None;
                                view.status.active = false;
                                view.status.degraded_reason = Some(reason);
                            }
                        }
                        refresh = Instant::now();
                    }
                    {
                        let mut view = this.view.lock().unwrap_or_else(|e| e.into_inner());
                        view.status.behavior_tracked = behavior.tracked();
                        view.status.behavior_findings = behavior.findings;
                        view.status.behavior_expired = behavior.expired;
                        view.status.behavior_losses = behavior.losses;
                        view.status.service_verification=Some(manager.diagnostics());
                    }
                    // Expire unmatched observations; only verified-service execs count as gaps.
                    while let Some(key) = order.front() {
                        if pending
                            .get(key)
                            .is_some_and(|p| p.0.elapsed() < Duration::from_secs(2))
                        {
                            break;
                        }
                        let Some(key) = order.pop_front() else { break };
                        if let Some((_, Some(_), _)) = pending.remove(&key) {
                            this.unavailable("matching_image_observation_missing");
                        }
                    }
                    for _ in 0..deferred.expire(Instant::now()) {
                        this.unavailable("service_verification_observation_expired");
                    }
                    let (received,event) = match anchor.as_ref().and_then(|_|deferred.pop()) {
                        Some(value)=>value,
                        None=>match receiver.recv_timeout(Duration::from_millis(50)) {
                            Ok(event) => (Instant::now(),event),
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(_) => break,
                        },
                    };
                    let ready=match (&anchor,&pins) {
                        (Some(a),Some(p))=>a.recheck(p),
                        _=>Err("service_identity_pending".into()),
                    };
                    if let Err(reason)=ready {
                        if anchor.take().is_some() {
                            this.scope_cgroup.store(0,Ordering::Relaxed);
                            *this.verified_anchor.lock().unwrap_or_else(|e|e.into_inner())=None;
                            behavior.synchronize(None);
                            let mut view=this.view.lock().unwrap_or_else(|e|e.into_inner());
                            view.status.active=false;view.status.degraded_reason=Some(reason);
                            refresh=Instant::now()-Duration::from_secs(1);
                        }
                        if !deferred.push(received,event) {this.dropped.fetch_add(1,Ordering::Relaxed);}
                        continue;
                    }
                    let Some(a) = &anchor else { continue };
                    if let Event::ProcessExit(exit)=event{behavior.exited(exit,Instant::now());continue;}
                    if matches!(&event, Event::NetworkConnect(_) | Event::FileActivity(_) | Event::ProcessAccess(_) | Event::MemoryActivity(_) | Event::InterpreterActivity(_) | Event::FileMutation(_)) {
                        let candidate = behavior::actor(&event).is_some_and(|(boot, p)| {
                            pending.values().any(|(_, exec, _)| {
                                exec.as_ref().is_some_and(|e| {
                                    e.host.boot_session_id == boot && e.process == p
                                })
                            })
                        });
                        behavior.observe(event, Instant::now(), candidate);
                        if let Some(runtime) = runtime.upgrade() {
                            for (event, finding,candidate) in behavior.evaluate() {
                                runtime.emit_local_finding( finding);
                                this.review_response(&runtime,&mut manager,pins.as_ref(),a,&event,&candidate);
                            }
                        }
                        continue;
                    }
                    let key = match &event {
                        Event::ProcessExec(exec) => {
                            behavior.execution(exec);
                            let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
                                continue;
                            };
                            if meta.cgroup_id != Some(a.cgroup_inode)
                                || exec.process.pid == a.main.pid
                            {
                                continue;
                            }
                            (
                                exec.host.boot_session_id.clone(),
                                exec.process.pid,
                                exec.process.start_time_monotonic_ns,
                                exec.timestamp.source_monotonic_ns,
                            )
                        }
                        Event::ExecutableImage(image) => (
                            image.host.boot_session_id.clone(),
                            image.process.pid,
                            image.process.start_time_monotonic_ns,
                            image.timestamp.source_monotonic_ns,
                        ),
                        _ => continue,
                    };
                    if !pending.contains_key(&key) {
                        if pending.len() >= JOIN_LIMIT {
                            if let Some(old) = order.pop_front() {
                                pending.remove(&old);
                                this.dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        order.push_back(key.clone());
                        pending.insert(key.clone(), (Instant::now(), None, None));
                    }
                    let Some(p) = pending.get_mut(&key) else {
                        continue;
                    };
                    match event {
                        Event::ProcessExec(exec) => p.1 = Some(exec),
                        Event::ExecutableImage(image) => p.2 = Some(image),
                        _ => {}
                    }
                    if p.1.is_none() || p.2.is_none() {
                        continue;
                    }
                    let Some((_, Some(exec), Some(image))) = pending.remove(&key) else {
                        continue;
                    };
                    order.retain(|k| k != &key);
                    let Some(pins) = &pins else { continue };
                    match assess(&this.config, pins, a, &exec, &image) {
                        Ok(record) => {
                            let violation = record.outcome == "violation";
                            let new_root = behavior.register_selected(
                                record.clone(),
                                &exec,
                                image.clone(),
                                Instant::now(),
                                record.outcome=="allowed" && pins.network_root(&image),
                                record.outcome=="allowed" && pins.interpreter_root(&image),
                                record.outcome=="allowed" && pins.process_write_root(&image),
                                record.outcome=="allowed" && pins.persistence_root(&image),
                            );
                            behavior.observe(Event::ExecutableImage(image.clone()),Instant::now(),false);
                            {
                                let mut view = this.view.lock().unwrap_or_else(|e| e.into_inner());
                                view.status.assessed += 1;
                                match record.outcome.as_str() {
                                    "allowed" => view.status.allowed += 1,
                                    "exception" => view.status.excepted += 1,
                                    _ => view.status.violations += 1,
                                }
                                view.recent.insert(0, record.clone());
                                view.recent.truncate(8);
                            }
                            if violation && new_root {
                                if let Some(runtime) = runtime.upgrade() {
                                    runtime.emit_local_finding(
                                        finding(&record),
                                    );
                                }
                            }
                            if let Some(runtime) = runtime.upgrade() {
                                for (event, finding,candidate) in behavior.evaluate() {
                                    runtime.emit_local_finding( finding);
                                    this.review_response(&runtime,&mut manager,Some(pins),a,&event,&candidate);
                                }
                            }
                        }
                        Err(reason) => this.unavailable(&reason),
                    }
                }
            })
            .is_err()
        {
            let mut view = failure_view.view.lock().unwrap_or_else(|e| e.into_inner());
            view.status.active = false;
            view.status.degraded_reason = Some("audit_worker_unavailable".into());
        }
    }
    fn unavailable(&self, reason: &str) {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.status.unavailable += 1;
        view.status.last_unavailable_reason = Some(reason.into());
    }
    fn configuration_current(&self, runtime: &RuntimeStatus) -> Result<(), String> {
        let path = Path::new(&runtime.config_source);
        if !path.is_absolute() {
            return Err("behavior_configuration_source_unavailable".into());
        }
        let current = darkaegis_common::config::Config::load(Some(path))
            .map_err(|_| "behavior_configuration_unavailable")?
            .config;
        let expected = match self.profile_id.as_deref() {
            Some(id) => darkaegis_common::config::workload_profile_sha256(&current, id)?,
            None => darkaegis_common::config::behavior_policy_sha256(&current)
                .map_err(|_| "behavior_configuration_unavailable")?,
        };
        let actual = self
            .policy
            .as_ref()
            .ok_or("behavior_policy_unavailable")?
            .snapshot()
            .0
            .policy_fingerprint;
        if expected != actual {
            return Err("behavior_configuration_changed".into());
        }
        Ok(())
    }
    fn review_response(
        &self,
        runtime: &RuntimeStatus,
        manager: &mut manager::Manager,
        pins: Option<&PolicyPins>,
        anchor: &Anchor,
        event: &Event,
        candidate: &behavior::ResponseCandidate,
    ) {
        let reviewed = now_ms();
        let result = (|| {
            self.configuration_current(runtime)?;
            if candidate.record.process.generation_domain.is_legacy() {
                return Err("exact_process_identity_required".into());
            }
            if !self.sources_clean(runtime) || self.dropped.load(Ordering::Relaxed) != 0 {
                return Err("behavior_source_loss".into());
            }
            if behavior::event_id(event).is_none() {
                return Err("behavior_trigger_unavailable".into());
            }
            if candidate.rule_id == darkaegis_protocol::BEHAVIOR_PERSISTENCE_WRITE {
                return Err("persistence_operation_epoch_unverifiable".into());
            }
            if !additional_sources_clean(runtime, candidate.rule_id) {
                return Err("behavior_source_loss".into());
            }
            let observed = behavior::timestamp(event) / 1_000_000;
            if !review_trigger_is_fresh(observed, reviewed) {
                return Err("behavior_trigger_stale_or_clock_changed".into());
            }
            let pins = pins.ok_or("policy_identity_unavailable")?;
            pins.recheck()?;
            anchor.recheck(pins)?;
            let fresh = Anchor::load(&self.config, pins, manager.read(&self.config.service_unit)?)?;
            if fresh.boot != anchor.boot
                || fresh.invocation != anchor.invocation
                || fresh.main != anchor.main
                || fresh.cgroup_inode != anchor.cgroup_inode
                || fresh.unit_files != anchor.unit_files
            {
                return Err("service_instance_changed".into());
            }
            let checked = assess(
                &self.config,
                pins,
                &fresh,
                &candidate.exec,
                &candidate.image,
            )?;
            additional_target_current(candidate)?;
            interpreter_proof_current(runtime, candidate)?;
            persistence_proof_current(runtime, candidate, &self.persistence_paths)?;
            if checked.process != candidate.record.process
                || checked.invocation_id != candidate.record.invocation_id
                || checked.policy_version != candidate.record.policy_version
                || !response_image_eligible(candidate, &checked, pins)
            {
                return Err("behavior_target_policy_changed".into());
            }
            let target = darkaegis_protocol::ProcessResponseTarget {
                boot_session_id: checked.boot_session_id.clone(),
                generation_domain: checked.process.generation_domain,
                pid: checked.process.pid,
                start_time_monotonic_ns: checked
                    .process
                    .start_time_monotonic_ns
                    .ok_or("exact_process_identity_required")?,
            };
            let fd = pidfd_open(
                Pid::from_raw(checked.process.pid as i32).ok_or("process_unavailable")?,
                PidfdFlags::empty(),
            )
            .map_err(|_| "process_unavailable")?;
            check_exec_epoch(&candidate.exec, fd.as_fd())?;
            let scope = if self.config.allow_ssh_payload_response
                && candidate.rule_id == darkaegis_protocol::BEHAVIOR_NETWORK_EXECUTION
            {
                let Some(ProcessPlatformMetadata::Linux(meta)) = &candidate.exec.platform else {
                    return Err("exec_epoch_unavailable".into());
                };
                let epoch = meta
                    .kernel_exec_proof
                    .ok_or("exec_epoch_unavailable")?
                    .self_exec_id;
                let main = darkaegis_protocol::ProcessResponseTarget {
                    boot_session_id: fresh.boot.clone(),
                    generation_domain: fresh.main.generation_domain,
                    pid: fresh.main.pid,
                    start_time_monotonic_ns: fresh
                        .main
                        .start_time_monotonic_ns
                        .ok_or("exact_process_identity_required")?,
                };
                Some(
                    darkaegis_response::process::SshPayloadScope::verified_network_payload(
                        candidate.rule_id,
                        &self.config,
                        &checked,
                        &fresh.cgroup,
                        fresh.cgroup_inode,
                        main,
                        epoch,
                    )?,
                )
            } else {
                None
            };
            let response = match &scope {
                Some(scope) => runtime
                    .process_responder
                    .inspect_ssh_payload(scope, std::process::id()),
                None => runtime
                    .process_responder
                    .inspect(target, std::process::id()),
            };
            let preview = response.preview.ok_or("response_preview_unavailable")?;
            if !preview.ready {
                return Err(preview
                    .refusal
                    .unwrap_or_else(|| "response_target_refused".into()));
            }
            // Preserve the original finding generation through the responder,
            // and refuse even a same-image re-exec during the live checks.
            if preview.target.boot_session_id != candidate.record.boot_session_id
                || preview.target.generation_domain != candidate.record.process.generation_domain
                || preview.target.pid != candidate.record.process.pid
                || Some(preview.target.start_time_monotonic_ns)
                    != candidate.record.process.start_time_monotonic_ns
            {
                return Err("response_target_changed".into());
            }
            pins.recheck()?;
            fresh.recheck(pins)?;
            check_exec_epoch(&candidate.exec, fd.as_fd())?;
            // This is a finding-time observation. A separately enabled policy
            // needs durable intent and another held-pidfd guard before dispatch.
            if !self.sources_clean(runtime) || self.dropped.load(Ordering::Relaxed) != 0 {
                return Err("behavior_source_loss".into());
            }
            if !review_trigger_is_fresh(observed, now_ms()) {
                return Err("behavior_trigger_stale_or_clock_changed".into());
            }
            Ok::<_, String>((preview, scope))
        })();
        let reason = match &result {
            Err(reason) => reason.clone(),
            Ok((_, Some(_))) => "ssh_network_payload_policy_checks_passed".into(),
            Ok((_, None)) => "live_checks_passed_at_finding".into(),
        };
        let trigger_event_id = behavior::event_id(event).unwrap_or("").to_owned();
        let review = WorkloadBehaviorReview {
            trigger_event_id,
            exec_event_id: candidate.exec.event_id.clone(),
            boot_session_id: candidate.record.boot_session_id.clone(),
            process: candidate.record.process,
            policy_version: candidate.record.policy_version,
            invocation_id: candidate.record.invocation_id.clone(),
            observed_unix_ms: now_ms(),
            outcome: if result.is_ok() {
                "reviewable_at_finding"
            } else {
                "refused"
            }
            .into(),
            reason: reason.clone(),
        };
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.status.behavior_response_reviews =
            view.status.behavior_response_reviews.saturating_add(1);
        if result.is_ok() {
            view.status.behavior_response_reviewable =
                view.status.behavior_response_reviewable.saturating_add(1);
        } else {
            view.status.behavior_response_refused =
                view.status.behavior_response_refused.saturating_add(1);
        }
        view.status.last_behavior_response_reason = Some(reason);
        view.status.service_verification = Some(manager.diagnostics());
        view.response_reviews.insert(0, review.clone());
        view.response_reviews.truncate(8);
        drop(view);
        let Some(policy) = &self.policy else {
            return;
        };
        let epoch = match &candidate.exec.platform {
            Some(ProcessPlatformMetadata::Linux(meta)) => {
                meta.kernel_exec_proof.map(|p| p.self_exec_id).unwrap_or(0)
            }
            _ => 0,
        };
        let authorization = result.ok();
        let facts = darkaegis_response::behavior_policy::BehaviorDecisionFacts {
            rule_id: candidate.rule_id.into(),
            review,
            exec_epoch: epoch,
            service_unit: candidate.record.service_unit.clone(),
            evidence_steps: candidate.evidence_steps.clone(),
        };
        if let Err(reason) = policy.decide(facts, |id| {
            let (preview, scope) = authorization.ok_or("behavior_live_preview_unavailable")?;
            let request = darkaegis_protocol::ProcessTerminationRequest {
                action: policy.action(),
                id: id.into(),
                preview,
                reason: format!(
                    "Behavior policy v{}; rule {}; exec {}{}",
                    policy.policy_version(),
                    candidate.rule_id,
                    candidate.exec.event_id,
                    if scope.is_some() {
                        "; verified SSH network-payload permission"
                    } else {
                        ""
                    }
                ),
                origin: darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy,
                expires_unix_ms: now_ms() + 5000,
            };
            let guard = |fd: BorrowedFd<'_>| {
                self.configuration_current(runtime)?;
                if policy.stopping() {
                    return Err("behavior_off_requested".into());
                }
                if !additional_sources_clean(runtime, candidate.rule_id) {
                    return Err("behavior_source_loss".into());
                }
                if !self.sources_clean(runtime) || self.dropped.load(Ordering::Relaxed) != 0 {
                    return Err("behavior_source_loss".into());
                }
                let pins = pins.ok_or("policy_identity_unavailable")?;
                pins.recheck()?;
                let fresh =
                    Anchor::load(&self.config, pins, manager.read(&self.config.service_unit)?)?;
                if fresh.boot != anchor.boot
                    || fresh.invocation != anchor.invocation
                    || fresh.main != anchor.main
                    || fresh.cgroup_inode != anchor.cgroup_inode
                    || fresh.unit_files != anchor.unit_files
                {
                    return Err("service_instance_changed".into());
                }
                let checked = assess(
                    &self.config,
                    pins,
                    &fresh,
                    &candidate.exec,
                    &candidate.image,
                )?;
                additional_target_current(candidate)?;
                interpreter_proof_current(runtime, candidate)?;
                persistence_proof_current(runtime, candidate, &self.persistence_paths)?;
                if !response_image_eligible(candidate, &checked, pins)
                    || checked.process != candidate.record.process
                {
                    return Err("behavior_target_policy_changed".into());
                }
                check_exec_epoch(&candidate.exec, fd)?;
                let observed = behavior::timestamp(event) / 1_000_000;
                if !review_trigger_is_fresh(observed, now_ms()) {
                    return Err("behavior_trigger_stale_or_clock_changed".into());
                }
                if policy.stopping() {
                    return Err("behavior_off_requested".into());
                }
                if !additional_sources_clean(runtime, candidate.rule_id) {
                    return Err("behavior_source_loss".into());
                }
                if !self.sources_clean(runtime) || self.dropped.load(Ordering::Relaxed) != 0 {
                    return Err("behavior_source_loss".into());
                }
                Ok(())
            };
            let response = match &scope {
                Some(scope) => runtime.process_responder.terminate_ssh_payload_guarded(
                    request,
                    self.owner_uid,
                    std::process::id(),
                    scope,
                    guard,
                ),
                None => runtime.process_responder.terminate_guarded(
                    request,
                    self.owner_uid,
                    std::process::id(),
                    guard,
                ),
            }?;
            response
                .record
                .ok_or_else(|| "behavior_process_receipt_missing".to_owned())
        }) {
            tracing::warn!(event="behavior_policy_unavailable",reason=%reason,"behavior policy declined dispatch; detection continues");
        }
    }
    fn sources_clean(&self, runtime: &RuntimeStatus) -> bool {
        identity_sources_clean(runtime)
            && self.policy.as_ref().map_or_else(
                || behavior_sources_clean(runtime),
                |policy| {
                    (!policy.requires_network_execution()
                        || network_execution_sources_clean(runtime))
                        && (!policy.requires_network_activity()
                            || network_activity_sources_clean(runtime))
                        && (!policy.requires_process_access()
                            || additional_sources_clean(
                                runtime,
                                darkaegis_protocol::BEHAVIOR_PROCESS_WRITE,
                            ))
                        && (!policy.requires_memory_activity()
                            || additional_sources_clean(
                                runtime,
                                darkaegis_protocol::BEHAVIOR_EXECUTABLE_MEMORY,
                            ))
                        && (!policy.requires_interpreter_evidence()
                            || interpreter_sources_clean(runtime))
                        && (!policy.requires_persistence_evidence()
                            || persistence_sources_clean(runtime))
                },
            )
    }
}

fn review_trigger_is_fresh(observed: u64, reviewed: u64) -> bool {
    observed != 0
        && reviewed
            .checked_sub(observed)
            .is_some_and(|age| age <= 5000)
}

fn behavior_sources_clean(runtime: &RuntimeStatus) -> bool {
    identity_sources_clean(runtime) && network_execution_sources_clean(runtime)
}
fn identity_sources_clean(runtime: &RuntimeStatus) -> bool {
    runtime
        .signal_context_collector_active
        .load(Ordering::Relaxed)
        && runtime
            .signal_context_executable_image_active
            .load(Ordering::Relaxed)
        && runtime.task_birth_health.as_ref().is_some_and(|h| {
            h.counters()
                .is_ok_and(darkaegis_telemetry::linux::task_birth_source::lifecycle_source_clean)
        })
        && [
            &runtime.process_events_dropped,
            &runtime.signal_context_executable_image_queue_events_dropped,
        ]
        .iter()
        .all(|counter| counter.load(Ordering::Relaxed) == 0)
}
fn network_activity_sources_clean(runtime: &RuntimeStatus) -> bool {
    runtime.network_collector_active.load(Ordering::Relaxed)
        && [
            &runtime.network_kernel_events_dropped,
            &runtime.network_kernel_correlation_failures,
            &runtime.network_queue_events_dropped,
        ]
        .iter()
        .all(|counter| counter.load(Ordering::Relaxed) == 0)
}
fn network_execution_sources_clean(runtime: &RuntimeStatus) -> bool {
    runtime.network_collector_active.load(Ordering::Relaxed)
        && runtime.filesystem_collector_active.load(Ordering::Relaxed)
        && [
            &runtime.network_kernel_events_dropped,
            &runtime.network_kernel_correlation_failures,
            &runtime.network_queue_events_dropped,
            &runtime.filesystem_kernel_queue_overflows,
            &runtime.filesystem_path_resolution_losses,
            &runtime.filesystem_attribution_losses,
            &runtime.filesystem_queue_events_dropped,
            &runtime.filesystem_temporary_execution_process_events_dropped,
            &runtime.filesystem_temporary_execution_correlation_losses,
        ]
        .iter()
        .all(|counter| counter.load(Ordering::Relaxed) == 0)
}
fn additional_sources_clean(runtime: &RuntimeStatus, rule: &str) -> bool {
    let relevant = match rule {
        darkaegis_protocol::BEHAVIOR_APPROVED_PROCESS_WRITE => {
            runtime.signal_context.effective_capture.process_access
                && network_activity_sources_clean(runtime)
        }
        darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE => {
            runtime.signal_context.effective_capture.process_access
                && interpreter_sources_clean(runtime)
        }
        darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION
        | darkaegis_protocol::BEHAVIOR_FILE_TAMPERING => return persistence_sources_clean(runtime),
        darkaegis_protocol::BEHAVIOR_PROCESS_WRITE
        | darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE => {
            runtime.signal_context.effective_capture.process_access
        }
        darkaegis_protocol::BEHAVIOR_EXECUTABLE_MEMORY => {
            runtime.signal_context.effective_capture.memory_activity
        }
        _ => return true,
    };
    relevant
        && runtime
            .signal_context_collector_active
            .load(Ordering::Relaxed)
        && [
            &runtime.signal_context_kernel_events_dropped,
            &runtime.signal_context_attribution_losses,
            &runtime.signal_context_memory_events_dropped,
            &runtime.signal_context_memory_correlation_failures,
        ]
        .iter()
        .all(|c| c.load(Ordering::Relaxed) == 0)
}
fn response_image_eligible(
    candidate: &behavior::ResponseCandidate,
    checked: &WorkloadAuditRecord,
    pins: &PolicyPins,
) -> bool {
    if candidate.rule_id == darkaegis_protocol::BEHAVIOR_APPROVED_PROCESS_WRITE {
        candidate.record.outcome == "allowed"
            && checked.outcome == "allowed"
            && pins.network_root(&candidate.image)
    } else if candidate.rule_id == darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE {
        candidate.record.outcome == "allowed"
            && checked.outcome == "allowed"
            && pins.process_write_root(&candidate.image)
    } else if candidate.rule_id == darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE {
        candidate.record.outcome == "allowed"
            && checked.outcome == "allowed"
            && pins.interpreter_root(&candidate.image)
    } else if matches!(
        candidate.rule_id,
        darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION
            | darkaegis_protocol::BEHAVIOR_FILE_TAMPERING
    ) {
        checked.outcome == "violation" && candidate.record.outcome == "violation"
            || checked.outcome == "allowed"
                && candidate.record.outcome == "allowed"
                && pins.persistence_root(&candidate.image)
    } else {
        checked.outcome == "violation"
    }
}
fn persistence_sources_clean(runtime: &RuntimeStatus) -> bool {
    runtime
        .persistence_health
        .lock()
        .is_ok_and(|h| h.configured && h.active && !h.waiting_for_scope && !h.failure_latched)
        && runtime
            .persistence_runtime
            .lock()
            .is_ok_and(|r| r.as_ref().is_some_and(|r| r.guard_current().is_ok()))
}
fn persistence_proof_current(
    runtime: &RuntimeStatus,
    candidate: &behavior::ResponseCandidate,
    paths: &[PathBuf],
) -> Result<(), String> {
    if !matches!(
        candidate.rule_id,
        darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION
            | darkaegis_protocol::BEHAVIOR_FILE_TAMPERING
    ) {
        return Ok(());
    }
    if !persistence_sources_clean(runtime) {
        return Err("persistence_source_unavailable".into());
    }
    let proof = candidate
        .mutation
        .as_ref()
        .ok_or("persistence_native_proof_missing")?;
    if (candidate.rule_id == darkaegis_protocol::BEHAVIOR_FILE_TAMPERING)
        != proof.mutation.is_file_tampering()
    {
        return Err("file_mutation_rule_mismatch".into());
    }
    if !paths.iter().any(|p| {
        darkaegis_events::FilePath::from_unix_bytes(p.as_os_str().as_bytes().to_vec())
            .is_ok_and(|p| p == proof.selection)
    }) {
        return Err("persistence_path_not_selected".into());
    }
    if !persistence::qualifies(&candidate.exec, &candidate.image, proof) {
        return Err("persistence_execution_binding_changed".into());
    }
    let lock = runtime
        .persistence_runtime
        .lock()
        .map_err(|_| "persistence_native_proof_unavailable")?;
    let source = lock
        .as_ref()
        .ok_or("persistence_native_proof_unavailable")?;
    source.guard_current()?;
    if !source.retains(proof) {
        return Err("persistence_original_proof_not_retained".into());
    }
    Ok(())
}
fn interpreter_sources_clean(runtime: &RuntimeStatus) -> bool {
    runtime.interpreter_health.lock().is_ok_and(|s| {
        s.configured
            && s.active
            && s.runtime_checks.iter().all(|check| check.verified)
            && s.source_failures == 0
            && s.ring_drops == 0
            && s.queue_events_dropped == 0
            && s.binding_refusals == 0
    }) && runtime
        .interpreter_runtime
        .lock()
        .is_ok_and(|r| r.as_ref().is_some_and(|r| !r.failed))
}
fn interpreter_proof_current(
    runtime: &RuntimeStatus,
    candidate: &behavior::ResponseCandidate,
) -> Result<(), String> {
    if candidate.rule_id != darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE {
        return Ok(());
    }
    if !interpreter_sources_clean(runtime) {
        return Err("interpreter_source_unavailable".into());
    }
    let proof = candidate
        .interpreter
        .as_ref()
        .ok_or("interpreter_evidence_unavailable")?;
    if !runtime
        .interpreter_runtime
        .lock()
        .is_ok_and(|r| r.as_ref().is_some_and(|r| r.retains(proof)))
    {
        return Err("interpreter_evidence_no_longer_retained".into());
    }
    Ok(())
}
fn additional_target_current(candidate: &behavior::ResponseCandidate) -> Result<(), String> {
    if candidate.rule_id == darkaegis_protocol::BEHAVIOR_UNLINKED_EXECUTION {
        let metadata = fs::metadata(format!("/proc/{}/exe", candidate.record.process.pid))
            .map_err(|_| "executable_identity_unavailable")?;
        if metadata.nlink() != 0 {
            return Err("unlinked_image_posture_changed".into());
        }
    }
    Ok(())
}

fn check_exec_epoch(exec: &ProcessExecEvent, fd: BorrowedFd<'_>) -> Result<(), String> {
    if exec.process.generation_domain.is_legacy() {
        return Ok(());
    }
    let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
        return Err("exec_epoch_unavailable".into());
    };
    let proof = meta.kernel_exec_proof.ok_or("exec_epoch_unavailable")?;
    let current = darkaegis_linux_fanotify::pinned_exact_task_identity(exec.process.pid, fd)
        .map_err(|_| "exec_epoch_unavailable")?;
    if !same_exec_epoch(exec.process, proof, current) {
        return Err("execution_epoch_changed".into());
    }
    Ok(())
}
fn same_exec_epoch(
    process: ProcessIdentity,
    proof: darkaegis_events::LinuxKernelExecProof,
    current: darkaegis_linux_fanotify::task_identity::KernelTaskIdentity,
) -> bool {
    !process.generation_domain.is_legacy()
        && current.pid == process.pid
        && current.tid == process.pid
        && Some(current.start_monotonic_ns) == process.start_time_monotonic_ns
        && current.start_monotonic_ns == proof.task_start_monotonic_ns
        && proof.self_exec_id != 0
        && current.self_exec_id == proof.self_exec_id
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
impl FileIdentity {
    fn read(path: &Path) -> Result<Self, String> {
        let m = fs::metadata(path).map_err(|_| "file_identity_unavailable")?;
        if !m.is_file() {
            return Err("file_identity_unavailable".into());
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
        })
    }
}
fn trusted(path: &Path) -> Result<(PathBuf, FileIdentity), String> {
    let resolved = root_controlled(path)?;
    Ok((resolved.clone(), FileIdentity::read(&resolved)?))
}
fn root_controlled(path: &Path) -> Result<PathBuf, String> {
    let resolved = fs::canonicalize(path).map_err(|_| "policy_file_unavailable")?;
    // Check lexical ancestors as well as resolved ancestors (including symlink parents).
    for candidate in [path, resolved.as_path()] {
        for ancestor in candidate.ancestors() {
            let m = fs::metadata(ancestor).map_err(|_| "policy_file_unavailable")?;
            if m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err("policy_file_not_root_controlled".into());
            }
        }
    }
    Ok(resolved)
}
fn cgroup_inode(cgroup: &str) -> Result<u64, String> {
    let path = root_controlled(Path::new(&format!("/sys/fs/cgroup{cgroup}")))?;
    fs::metadata(path)
        .map(|m| m.ino())
        .map_err(|_| "service_cgroup_unavailable".into())
}
struct PolicyPins {
    files: Vec<(PathBuf, FileIdentity)>,
    allowed: Vec<FileIdentity>,
    exceptions: Vec<FileIdentity>,
    network_roots: Vec<FileIdentity>,
    interpreter_roots: Vec<FileIdentity>,
    process_write_roots: Vec<FileIdentity>,
    persistence_roots: Vec<FileIdentity>,
    root: FileIdentity,
}
impl PolicyPins {
    fn load(config: &WorkloadAuditConfig) -> Result<Self, String> {
        let mut files = vec![];
        let mut pin = |path: &Path| {
            let (_, id) = trusted(path)?;
            files.push((path.to_owned(), id.clone()));
            Ok::<_, String>(id)
        };
        let root = pin(&config.root_executable)?;
        let allowed: Vec<FileIdentity> = config
            .allowed_executables
            .iter()
            .map(|p| pin(p))
            .collect::<Result<_, _>>()?;
        let exceptions: Vec<FileIdentity> = config
            .exception_executables
            .iter()
            .map(|p| pin(p))
            .collect::<Result<_, _>>()?;
        let network_roots = selected_network_roots(config, &allowed, &exceptions)?;
        let interpreter_roots = selected_roots(
            &config.interpreter_executables,
            &config.allowed_executables,
            &allowed,
            &exceptions,
            "interpreter_root",
        )?;
        let process_write_roots = selected_roots(
            &config.process_write_executables,
            &config.allowed_executables,
            &allowed,
            &exceptions,
            "process_write_root",
        )?;
        let persistence_roots = selected_roots(
            &config.persistence_executables,
            &config.allowed_executables,
            &allowed,
            &exceptions,
            "persistence_root",
        )?;
        Ok(Self {
            files,
            allowed,
            exceptions,
            network_roots,
            interpreter_roots,
            process_write_roots,
            persistence_roots,
            root,
        })
    }
    fn network_root(&self, image: &ExecutableImageEvent) -> bool {
        matches!(&image.platform,Some(ExecutableImagePlatformMetadata::Linux(meta)) if self.network_roots.iter().any(|id|id.dev==meta.device_id && id.ino==meta.inode))
    }
    fn persistence_root(&self, image: &ExecutableImageEvent) -> bool {
        matches!(&image.platform,Some(ExecutableImagePlatformMetadata::Linux(meta)) if self.persistence_roots.iter().any(|id|id.dev==meta.device_id && id.ino==meta.inode))
    }
    fn process_write_root(&self, image: &ExecutableImageEvent) -> bool {
        matches!(&image.platform,Some(ExecutableImagePlatformMetadata::Linux(meta)) if self.process_write_roots.iter().any(|id|id.dev==meta.device_id && id.ino==meta.inode))
    }
    fn interpreter_root(&self, image: &ExecutableImageEvent) -> bool {
        matches!(&image.platform,Some(ExecutableImagePlatformMetadata::Linux(meta)) if self.interpreter_roots.iter().any(|id|id.dev==meta.device_id && id.ino==meta.inode))
    }
    fn recheck(&self) -> Result<(), String> {
        for (path, old) in &self.files {
            if trusted(path)?.1 != *old {
                return Err("policy_file_changed_restart_required".into());
            }
        }
        Ok(())
    }
}
fn selected_network_roots(
    config: &WorkloadAuditConfig,
    allowed: &[FileIdentity],
    exceptions: &[FileIdentity],
) -> Result<Vec<FileIdentity>, String> {
    config
        .network_chain_executables
        .iter()
        .map(|path| {
            let index = config
                .allowed_executables
                .iter()
                .position(|allowed| allowed == path)
                .ok_or("network_root_not_allowed")?;
            let identity = allowed.get(index).ok_or("network_root_not_allowed")?;
            if exceptions.contains(identity) {
                return Err("network_root_exception_identity_overlap".into());
            }
            Ok(identity.clone())
        })
        .collect()
}
fn selected_roots(
    selected: &[PathBuf],
    paths: &[PathBuf],
    allowed: &[FileIdentity],
    exceptions: &[FileIdentity],
    label: &str,
) -> Result<Vec<FileIdentity>, String> {
    selected
        .iter()
        .map(|path| {
            let index = paths
                .iter()
                .position(|p| p == path)
                .ok_or_else(|| format!("{label}_not_allowed"))?;
            let identity = allowed
                .get(index)
                .ok_or_else(|| format!("{label}_not_allowed"))?;
            if exceptions.contains(identity) {
                return Err(format!("{label}_exception_identity_overlap"));
            }
            Ok(identity.clone())
        })
        .collect()
}
struct Anchor {
    main: ProcessIdentity,
    boot: String,
    invocation: String,
    cgroup: String,
    cgroup_inode: u64,
    unit_files: Vec<(PathBuf, FileIdentity)>,
}
impl Anchor {
    fn load(
        config: &WorkloadAuditConfig,
        pins: &PolicyPins,
        state: manager::UnitState,
    ) -> Result<Self, String> {
        let p = state.values;
        if p.get("Id") != Some(&config.service_unit)
            || p.get("LoadState").map(String::as_str) != Some("loaded")
            || p.get("ActiveState").map(String::as_str) != Some("active")
            || p.get("Delegate").map(String::as_str) != Some("no")
        {
            return Err("service_not_active_nondelegated_system_unit".into());
        }
        let expected = p
            .get("ControlGroup")
            .filter(|group| {
                darkaegis_common::config::workload_service_cgroup(&config.service_unit, group)
            })
            .cloned()
            .ok_or("service_cgroup_unsupported")?;
        let invocation = p
            .get("InvocationID")
            .filter(|v| {
                v.len() == 32
                    && v.bytes().all(|b| b.is_ascii_hexdigit())
                    && v.bytes().any(|b| b != b'0')
            })
            .ok_or("service_activation_unavailable")?
            .clone();
        let fragment = p
            .get("FragmentPath")
            .filter(|s| !s.is_empty())
            .ok_or("service_fragment_unavailable")?;
        let unit_files = std::iter::once(PathBuf::from(fragment))
            .chain(state.dropins)
            .map(|path| trusted(&path))
            .collect::<Result<Vec<_>, _>>()?;
        let pid = p
            .get("MainPID")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|p| *p > 1)
            .ok_or("service_main_unavailable")?;
        let live = target_for_pid(pid)?;
        let _fd = pidfd_open(
            Pid::from_raw(pid as i32).ok_or("service_main_unavailable")?,
            PidfdFlags::empty(),
        )
        .map_err(|_| "service_main_unavailable")?;
        if FileIdentity::read(Path::new(&format!("/proc/{pid}/exe")))? != pins.root
            || cgroup(pid)? != expected
            || target_for_pid(pid)? != live
        {
            return Err("service_main_identity_mismatch".into());
        }
        let cgroup_inode = cgroup_inode(&expected)?;
        Ok(Self {
            main: ProcessIdentity {
                generation_domain: live.generation_domain,
                pid,
                start_time_monotonic_ns: Some(live.start_time_monotonic_ns),
            },
            boot: live.boot_session_id,
            invocation,
            cgroup: expected,
            cgroup_inode,
            unit_files,
        })
    }
    fn recheck(&self, pins: &PolicyPins) -> Result<(), String> {
        self.recheck_root(&pins.root)
    }
    fn recheck_root(&self, root: &FileIdentity) -> Result<(), String> {
        let live = target_for_pid(self.main.pid)?;
        if live.boot_session_id != self.boot
            || live.generation_domain != self.main.generation_domain
            || Some(live.start_time_monotonic_ns) != self.main.start_time_monotonic_ns
            || cgroup(self.main.pid)? != self.cgroup
            || FileIdentity::read(Path::new(&format!("/proc/{}/exe", self.main.pid)))? != *root
            || cgroup_inode(&self.cgroup)? != self.cgroup_inode
        {
            return Err("service_instance_changed".into());
        }
        for (p, id) in &self.unit_files {
            if trusted(p)?.1 != *id {
                return Err("service_definition_changed".into());
            }
        }
        Ok(())
    }
}
fn cgroup(pid: u32) -> Result<String, String> {
    let value = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| "process_cgroup_unavailable")?;
    value
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "unified_cgroup_required".into())
}
fn parent(pid: u32) -> Result<u32, String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "parent_unavailable")?;
    stat.rsplit_once(") ")
        .and_then(|(_, s)| s.split_whitespace().nth(1))
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| "parent_unavailable".into())
}
fn assess(
    config: &WorkloadAuditConfig,
    pins: &PolicyPins,
    anchor: &Anchor,
    exec: &ProcessExecEvent,
    image: &ExecutableImageEvent,
) -> Result<WorkloadAuditRecord, String> {
    pins.recheck()?;
    anchor.recheck(pins)?;
    if image.host.boot_session_id != anchor.boot
        || exec.host.boot_session_id != anchor.boot
        || image.process != exec.process
        || exec.timestamp.source_monotonic_ns.is_none()
        || exec.timestamp.source_monotonic_ns != image.timestamp.source_monotonic_ns
    {
        return Err("source_identity_unavailable".into());
    }
    let live = target_for_pid(exec.process.pid)?;
    let fd = pidfd_open(
        Pid::from_raw(exec.process.pid as i32).ok_or("process_unavailable")?,
        PidfdFlags::empty(),
    )
    .map_err(|_| "process_unavailable")?;
    check_exec_epoch(exec, fd.as_fd())?;
    if Some(live.start_time_monotonic_ns) != exec.process.start_time_monotonic_ns
        || live.generation_domain != exec.process.generation_domain
        || live.boot_session_id != anchor.boot
    {
        return Err("source_generation_unverifiable".into());
    }
    let id = FileIdentity::read(Path::new(&format!("/proc/{}/exe", exec.process.pid)))?;
    let Some(ExecutableImagePlatformMetadata::Linux(meta)) = image.platform else {
        return Err("image_identity_unavailable".into());
    };
    if meta.device_id != id.dev || meta.inode != id.ino {
        return Err("source_image_identity_mismatch".into());
    }
    let mut ancestry = vec![];
    let mut pid = exec.process.pid;
    let mut held = vec![];
    for _ in 0..16 {
        if cgroup(pid)? != anchor.cgroup {
            return Err("service_ancestry_unverifiable".into());
        }
        let target = target_for_pid(pid)?;
        let process = ProcessIdentity {
            generation_domain: target.generation_domain,
            pid,
            start_time_monotonic_ns: Some(target.start_time_monotonic_ns),
        };
        held.push(
            pidfd_open(
                Pid::from_raw(pid as i32).ok_or("parent_unavailable")?,
                PidfdFlags::empty(),
            )
            .map_err(|_| "parent_unavailable")?,
        );
        ancestry.push(process);
        if process == anchor.main {
            break;
        }
        let next = parent(pid)?;
        if next <= 1 || next == pid {
            return Err("service_ancestry_unverifiable".into());
        }
        pid = next;
    }
    if ancestry.last() != Some(&anchor.main) {
        return Err("service_ancestry_limit".into());
    }
    for pair in ancestry.windows(2) {
        if parent(pair[0].pid)? != pair[1].pid
            || Some(target_for_pid(pair[0].pid)?.start_time_monotonic_ns)
                != pair[0].start_time_monotonic_ns
            || cgroup(pair[0].pid)? != anchor.cgroup
        {
            return Err("service_ancestry_changed".into());
        }
    }
    if target_for_pid(exec.process.pid)? != live
        || FileIdentity::read(Path::new(&format!("/proc/{}/exe", exec.process.pid)))? != id
    {
        return Err("live_image_changed".into());
    }
    anchor.recheck(pins)?;
    check_exec_epoch(exec, fd.as_fd())?;
    let outcome = classify(&id, &pins.allowed, &pins.exceptions);
    let executable = fs::read_link(format!("/proc/{}/exe", exec.process.pid))
        .map_err(|_| "image_path_unavailable")?
        .to_string_lossy()
        .chars()
        .take(1024)
        .collect();
    Ok(WorkloadAuditRecord {
        image_event_id: image.event_id.clone(),
        exec_event_id: exec.event_id.clone(),
        boot_session_id: anchor.boot.clone(),
        process: exec.process,
        ancestry,
        service_unit: config.service_unit.clone(),
        invocation_id: anchor.invocation.clone(),
        policy_version: config.policy_version,
        executable,
        outcome: outcome.into(),
        exception_reason: (outcome == "exception")
            .then(|| config.exception_reason.clone())
            .flatten(),
        observed_unix_ms: now_ms(),
    })
}
fn classify(
    id: &FileIdentity,
    allowed: &[FileIdentity],
    exceptions: &[FileIdentity],
) -> &'static str {
    if allowed.contains(id) {
        "allowed"
    } else if exceptions.contains(id) {
        "exception"
    } else {
        "violation"
    }
}
fn finding(record: &WorkloadAuditRecord) -> DetectionFinding {
    DetectionFinding {
        rule_id: "DA-WORKLOAD-UNAPPROVED-EXECUTION",
        rule_name: "Service executed an unapproved child image",
        description: "A verified service child executed an image outside its configured allow and exception identities.",
        behavior_category: BehaviorCategory::Execution,
        severity: AlertSeverity::Medium,
        confidence: AlertConfidence::High,
        process: record.process,
        process_executable: Some(record.executable.clone()),
        event_id: record.image_event_id.clone(),
        supporting_event_ids: vec![record.image_event_id.clone(), record.exec_event_id.clone()],
        evidence_steps: vec![
            AlertEvidenceStep {
                event_id: record.exec_event_id.clone(),
                kind: AlertEvidenceStepKind::FileExecuted,
                relation: AlertEvidenceStepRelation::Correlated,
            },
            AlertEvidenceStep {
                event_id: record.image_event_id.clone(),
                kind: AlertEvidenceStepKind::ExecutableImagePosture,
                relation: AlertEvidenceStepRelation::Trigger,
            },
        ],
        source_process_fault: None,
        timestamp_unix_ms: record.observed_unix_ms,
        rationale: format!(
            "{} policy v{}: {} (PID {}) is outside the allowed and exception file identities. Verified live ancestry reaches main PID {} in activation {}. Audit permitted execution; this is a policy deviation, not proof of malware. Post-execution assessment; no arguments or file contents inspected.",
            record.service_unit,
            record.policy_version,
            record.executable,
            record.process.pid,
            record.ancestry.last().map_or(0, |p| p.pid),
            record.invocation_id
        ),
    }
}
