//! Bounded local policy decisions. Only a caller-supplied fresh guard dispatches.
use darkaegis_common::config::{
    BehaviorResponseConfig, Config, ExecutionPreventionMode, WorkloadAuditMode,
    behavior_policy_sha256,
};
use darkaegis_protocol::{
    BehaviorPolicyDecision, BehaviorPolicyStatus, ProcessResponseRecord, ProtectionMode,
    WorkloadBehaviorReview,
};
use darkaegis_storage::{load_protected_json, store_protected_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const MAX_BYTES: usize = 4 * 1024 * 1024;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeState {
    schema_version: u32,
    kind: String,
    policy_sha256: String,
    configured_mode: ProtectionMode,
    mode: ProtectionMode,
    mode_generation: u64,
    changed_unix_ms: u64,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    kind: String,
    sequence: u64,
    last_wall_unix_ms: u64,
    records: Vec<BehaviorPolicyDecision>,
}
impl Journal {
    fn empty() -> Self {
        Self {
            schema_version: 1,
            kind: "darkaegis_behavior_response".into(),
            ..Default::default()
        }
    }
    fn valid(&self) -> bool {
        let mut previous = 0;
        let mut ids = std::collections::HashSet::new();
        self.schema_version == 1
            && self.kind == "darkaegis_behavior_response"
            && self.records.len() <= 1024
            && self.records.iter().all(|r| {
                let ordered = r.sequence > previous && r.sequence <= self.sequence;
                previous = r.sequence;
                ordered
                    && ids.insert(&r.id)
                    && r.id.len() == 64
                    && r.id.bytes().all(|b| b.is_ascii_hexdigit())
                    && matches!(
                        r.rule_id.as_str(),
                        darkaegis_protocol::BEHAVIOR_NETWORK_EXECUTION
                            | darkaegis_protocol::BEHAVIOR_APPROVED_PROCESS_WRITE
                            | darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE
                            | darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE
                            | darkaegis_protocol::BEHAVIOR_FILE_TAMPERING
                            | darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION
                            | darkaegis_protocol::BEHAVIOR_PROCESS_WRITE
                            | darkaegis_protocol::BEHAVIOR_EXECUTABLE_MEMORY
                            | darkaegis_protocol::BEHAVIOR_UNLINKED_EXECUTION
                            | darkaegis_protocol::BEHAVIOR_PERSISTENCE_WRITE
                    )
                    && !r.service_unit.is_empty()
                    && r.service_unit.len() <= 128
                    && !r.evidence_steps.is_empty()
                    && r.evidence_steps.len() <= 16
                    && r.evidence_steps
                        .iter()
                        .all(|s| !s.event_id.is_empty() && s.event_id.len() <= 192)
                    && r.process.pid > 1
                    && r.process.start_time_monotonic_ns.is_some_and(|n| n > 0)
                    && !r.boot_session_id.is_empty()
                    && r.boot_session_id.len() <= 64
                    && !r.trigger_event_id.is_empty()
                    && r.trigger_event_id.len() <= 192
                    && !r.exec_event_id.is_empty()
                    && r.exec_event_id.len() <= 192
                    && r.invocation_id.len() == 32
                    && r.invocation_id.bytes().all(|b| b.is_ascii_hexdigit())
                    && r.policy_sha256.len() == 64
                    && r.policy_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    && r.policy_version > 0
                    && r.observed_unix_ms > 0
                    && r.updated_unix_ms >= r.observed_unix_ms
                    && r.updated_unix_ms <= self.last_wall_unix_ms
                    && matches!(
                        r.outcome.as_str(),
                        "audit"
                            | "excepted"
                            | "refused"
                            | "requested"
                            | "exited"
                            | "exit_unconfirmed"
                            | "rejected"
                            | "already_exited"
                    )
                    && r.reason.len() <= 160
                    && !r.reason.chars().any(char::is_control)
                    && r.exception_reason
                        .as_ref()
                        .is_none_or(|s| s.len() <= 500 && !s.chars().any(char::is_control))
                    && r.response_id.as_ref().is_none_or(|s| {
                        s.len() <= 64
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    })
            })
    }
}

struct State {
    mode: ProtectionMode,
    generation: u64,
    journal: Journal,
    error: Option<String>,
    lock: Option<fs::File>,
}
/// Only a completed native finding supplies these facts; they are not IPC input.
pub struct BehaviorDecisionFacts {
    /// Native matched rule; unknown rules cannot authorize response.
    pub rule_id: String,
    /// Original verified service and the completed rule's typed causal citations.
    pub service_unit: String,
    /// Existing canonical references; no content or arguments are added.
    pub evidence_steps: Vec<darkaegis_events::AlertEvidenceStep>,
    /// Fresh finding-time review retaining original boot/process/activation.
    pub review: WorkloadBehaviorReview,
    /// Kernel self_exec_id of the cited execution.
    pub exec_epoch: u64,
}
/// Local authority, mode ordering and durable intent; never a background scanner.
pub struct BehaviorPolicyController {
    config: BehaviorResponseConfig,
    uid: u32,
    sha: String,
    profile_ready: bool,
    termination_enabled: bool,
    force_enabled: bool,
    stopped: AtomicBool,
    generation: AtomicU64,
    state: Mutex<State>,
    view: Mutex<(BehaviorPolicyStatus, Vec<BehaviorPolicyDecision>, u64)>,
}
fn mode(config: ExecutionPreventionMode) -> ProtectionMode {
    match config {
        ExecutionPreventionMode::Off => ProtectionMode::Off,
        ExecutionPreventionMode::Audit => ProtectionMode::Audit,
        ExecutionPreventionMode::Enforce => ProtectionMode::Enforce,
    }
}
fn private_parent(path: &Path, uid: u32) -> Result<(), String> {
    let root_uid = fs::metadata("/")
        .map_err(|_| "policy_directory_unavailable")?
        .uid();
    let parent = path.parent().ok_or("policy_path_invalid")?;
    let mut current = PathBuf::from("/");
    for part in parent.components() {
        match part {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(p) => current.push(p),
            _ => return Err("policy_path_invalid".into()),
        };
        match fs::symlink_metadata(&current) {
            Ok(m) => {
                if !m.is_dir()
                    || m.file_type().is_symlink()
                    || (m.uid() != uid && m.uid() != root_uid)
                    || (m.mode() & 0o022 != 0 && !(m.uid() == root_uid && m.mode() & 0o1000 != 0))
                {
                    return Err("policy_directory_untrusted".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::DirBuilder::new()
                .mode(0o700)
                .create(&current)
                .map_err(|_| "policy_directory_unavailable")?,
            Err(_) => return Err("policy_directory_unavailable".into()),
        }
    }
    let m = fs::symlink_metadata(parent).map_err(|_| "policy_directory_unavailable")?;
    if m.uid() != uid || m.mode() & 0o777 != 0o700 {
        return Err("policy_directory_not_owner_only".into());
    }
    Ok(())
}
pub(crate) fn journal_lock(path: &Path, uid: u32) -> Result<fs::File, String> {
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
    private_parent(path, uid)?;
    let path = PathBuf::from(format!("{}.lock", path.display()));
    let fd = open(
        &path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| "behavior_journal_lock_unavailable")?;
    let file = fs::File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|_| "behavior_journal_lock_unavailable")?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err("behavior_journal_lock_untrusted".into());
    }
    // A concurrently spawned child can briefly retain the previous writer's
    // close-on-exec descriptor during fork/exec. Bound startup acquisition;
    // never bypass a live writer and never poll the journal while idle.
    for attempt in 0..6 {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(file),
            Err(error) if error == rustix::io::Errno::AGAIN && attempt < 5 => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            Err(_) => return Err("behavior_journal_in_use".into()),
        }
    }
    Err("behavior_journal_in_use".into())
}
impl BehaviorPolicyController {
    /// Failure degrades this optional policy while the agent keeps detecting.
    pub fn new(config: &Config, uid: u32) -> Self {
        Self::with_fingerprint(
            config,
            uid,
            behavior_policy_sha256(config).unwrap_or_default(),
        )
    }
    /// Named controls cannot inherit another ID's persisted authorization.
    pub fn for_profile(config: &Config, uid: u32, id: &str) -> Result<Self, String> {
        let selected = config
            .scoped_workload(id)
            .ok_or("unknown_workload_profile")?;
        Ok(Self::with_fingerprint(
            &selected,
            uid,
            darkaegis_common::config::workload_profile_sha256(config, id)?,
        ))
    }
    fn with_fingerprint(config: &Config, uid: u32, sha: String) -> Self {
        let cfg = config.prevention.behavior_response.clone();
        let mut effective = mode(cfg.mode);
        let mut generation = 0;
        let mut error = None;
        if cfg.mode_state_path.exists() || cfg.mode_state_path.is_symlink() {
            match load_protected_json::<ModeState>(&cfg.mode_state_path, 4096, uid) {
                Ok(Some(saved))
                    if saved.schema_version == 1
                        && saved.kind == "darkaegis_behavior_mode"
                        && saved.policy_sha256 == sha =>
                {
                    effective = saved.mode;
                    generation = saved.mode_generation;
                }
                Ok(Some(saved))
                    if saved.schema_version == 1
                        && saved.kind == "darkaegis_behavior_mode"
                        && saved.policy_sha256.len() == 64 =>
                {
                    generation = saved.mode_generation;
                    // An emergency Off survives unrelated policy edits. A
                    // changed policy cannot inherit an old Enforce override.
                    if saved.configured_mode == mode(cfg.mode) {
                        effective = match saved.mode {
                            ProtectionMode::Off => ProtectionMode::Off,
                            ProtectionMode::Audit => ProtectionMode::Audit,
                            ProtectionMode::Enforce => {
                                if effective == ProtectionMode::Enforce {
                                    ProtectionMode::Audit
                                } else {
                                    effective
                                }
                            }
                        };
                    }
                }
                _ => {
                    error = Some("behavior_mode_state_unavailable".into());
                    effective = ProtectionMode::Off;
                }
            }
        }
        if effective != ProtectionMode::Off && private_parent(&cfg.mode_state_path, uid).is_err() {
            error = Some("behavior_mode_state_unavailable".into());
        }
        let mut journal = Journal::empty();
        let mut lock = None;
        if cfg.decision_store_path.exists()
            || cfg.decision_store_path.is_symlink()
            || effective != ProtectionMode::Off
        {
            let loaded = journal_lock(&cfg.decision_store_path, uid).and_then(|file| {
                lock = Some(file);
                load_protected_json::<Journal>(&cfg.decision_store_path, MAX_BYTES, uid)
                    .map_err(|_| "behavior_journal_unavailable".into())
            });
            match loaded {
                Ok(Some(saved)) if saved.valid() => journal = saved,
                Ok(None) => {}
                Ok(Some(_)) => error = Some("behavior_journal_invalid".into()),
                Err(reason) => error = Some(reason),
            }
        }
        let ready = config.prevention.workload.mode == WorkloadAuditMode::Audit
            && darkaegis_common::config::behavior_response_sources_configured(config);
        let controller = Self {
            config: cfg,
            uid,
            sha,
            profile_ready: ready,
            termination_enabled: config.agent.process_termination_enabled,
            force_enabled: config.agent.process_force_termination_enabled,
            stopped: AtomicBool::new(effective == ProtectionMode::Off),
            generation: AtomicU64::new(generation),
            state: Mutex::new(State {
                mode: effective,
                generation,
                journal,
                error,
                lock,
            }),
            view: Mutex::new((BehaviorPolicyStatus::default(), vec![], 0)),
        };
        {
            let state = controller.state.lock().unwrap_or_else(|p| p.into_inner());
            controller.publish(&state);
        }
        controller
    }
    /// A pending Off request cancels a dispatch guard before Off is acknowledged.
    pub fn stopping(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    /// Configured revision used to explain an internal action receipt.
    pub fn policy_version(&self) -> u64 {
        self.config.policy_version
    }
    /// Required sources are a property of the explicitly selected profile.
    pub fn requires_process_access(&self) -> bool {
        self.config.respond_to_process_write
            || self.config.respond_to_approved_network_process_write
            || self.config.respond_to_interpreter_process_write
            || self.config.respond_to_selected_process_write
    }
    /// Selected approved-image response needs outbound evidence without requiring filesystem collection.
    pub fn requires_network_activity(&self) -> bool {
        self.config.respond_to_approved_network_process_write
    }
    /// Qualified interpreter evidence is required only by this independent class.
    pub fn requires_interpreter_evidence(&self) -> bool {
        self.config.respond_to_interpreter_process_write
    }
    /// Exact selected mutation evidence is independent of existing file-change alerts.
    pub fn requires_persistence_evidence(&self) -> bool {
        self.config.respond_to_persistence_mutation || self.config.respond_to_file_tampering
    }
    /// Network/file sources can be omitted when that response class is off.
    pub fn requires_network_execution(&self) -> bool {
        self.config.respond_to_network_execution
    }
    /// Anonymous executable-memory response requires its own collector.
    pub fn requires_memory_activity(&self) -> bool {
        self.config.respond_to_executable_memory
    }
    /// Independently configured signal; no automatic escalation.
    pub fn action(&self) -> darkaegis_protocol::ProcessTerminationAction {
        match self.config.action {
            darkaegis_common::config::BehaviorResponseAction::Terminate => {
                darkaegis_protocol::ProcessTerminationAction::Terminate
            }
            darkaegis_common::config::BehaviorResponseAction::Kill => {
                darkaegis_protocol::ProcessTerminationAction::Kill
            }
        }
    }
    /// Cheap in-memory health and owner-only bounded history; no disk scans.
    fn publish(&self, state: &State) {
        let now = super::process::now_ms();
        let floor = now.saturating_sub(u64::from(self.config.retention_days) * 86_400_000);
        let rows = state
            .journal
            .records
            .iter()
            .filter(|r| r.updated_unix_ms >= floor)
            .collect::<Vec<_>>();
        let error = if self.state.is_poisoned() {
            Some("behavior_policy_lock_unavailable".into())
        } else {
            state.error.clone()
        };
        let mut status = BehaviorPolicyStatus {
            file_tampering_enabled: self.config.respond_to_file_tampering,
            persistence_mutation_enabled: self.config.respond_to_persistence_mutation,
            network_execution_enabled: self.config.respond_to_network_execution,
            process_write_enabled: self.config.respond_to_process_write,
            executable_memory_enabled: self.config.respond_to_executable_memory,
            unlinked_execution_enabled: self.config.respond_to_unlinked_execution,
            approved_process_write_enabled: self.config.respond_to_approved_network_process_write,
            interpreter_process_write_enabled: self.config.respond_to_interpreter_process_write,
            selected_process_write_enabled: self.config.respond_to_selected_process_write,
            action: self.action(),
            policy_fingerprint: self.sha.clone(),
            mode: state.mode,
            policy_version: self.config.policy_version,
            mode_generation: state.generation,
            control_available: self.profile_ready,
            active: state.mode != ProtectionMode::Off
                && error.is_none()
                && !self.stopping()
                && self.profile_ready,
            degraded_reason: error,
            exception_expires_unix_ms: self.config.exception_expires_unix_ms,
            exception_active: self
                .config
                .exception_expires_unix_ms
                .is_some_and(|until| now.max(state.journal.last_wall_unix_ms) < until),
            retained_decisions: rows.len() as u64,
            total_decisions: state.journal.sequence,
            ..Default::default()
        };
        for r in &rows {
            match r.outcome.as_str() {
                "audit" => status.would_terminate += 1,
                "excepted" => status.excepted += 1,
                "refused" | "rejected" => status.refused += 1,
                _ => {}
            }
            status.signal_sent += u64::from(r.signal_sent);
            status.exit_confirmed += u64::from(r.signal_sent && r.exit_confirmed);
            status.unconfirmed +=
                u64::from(r.outcome == "requested" || (r.signal_sent && !r.exit_confirmed));
        }
        if let Some(last) = rows.last() {
            status.last_outcome = Some(last.outcome.clone());
            status.last_reason = Some(last.reason.clone());
        }
        let recent = rows.into_iter().rev().take(8).cloned().collect();
        *self.view.lock().unwrap_or_else(|p| p.into_inner()) =
            (status, recent, state.journal.last_wall_unix_ms);
    }
    /// Snapshot never waits for fsync, process checks or an exit timeout.
    pub fn snapshot(&self) -> (BehaviorPolicyStatus, Vec<BehaviorPolicyDecision>) {
        let (mut status, recent, last_wall) =
            self.view.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let now = super::process::now_ms();
        status.exception_active = self
            .config
            .exception_expires_unix_ms
            .is_some_and(|until| now.max(last_wall) < until);
        if self.stopping() || self.state.is_poisoned() {
            status.active = false;
        }
        if self.state.is_poisoned() {
            status.degraded_reason = Some("behavior_policy_lock_unavailable".into());
        }
        if status.mode != ProtectionMode::Off && self.stopping() && status.degraded_reason.is_none()
        {
            status.degraded_reason = Some("behavior_mode_change_pending".into());
        }
        (status, recent)
    }
    /// Persist mode before acknowledgement. Off serializes after in-flight work
    /// and its cancellation flag is visible inside a final dispatch guard.
    pub fn set_mode(
        &self,
        requested: ProtectionMode,
        version: u64,
        generation: u64,
        fingerprint: &str,
    ) -> Result<(), String> {
        if fingerprint != self.sha
            || version != self.config.policy_version
            || generation != self.generation.load(Ordering::Acquire)
        {
            return Err("behavior_mode_revision_changed".into());
        }
        if requested != ProtectionMode::Enforce {
            self.stopped.store(true, Ordering::Release);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "behavior_policy_lock_unavailable")?;
        if generation != state.generation {
            return Err("behavior_mode_revision_changed".into());
        }
        if requested != ProtectionMode::Off && (!self.profile_ready || state.error.is_some()) {
            return Err("behavior_policy_unavailable".into());
        }
        if requested == ProtectionMode::Enforce && !self.termination_enabled {
            return Err("process_termination_disabled".into());
        }
        if requested == ProtectionMode::Enforce
            && self.action() == darkaegis_protocol::ProcessTerminationAction::Kill
            && !self.force_enabled
        {
            return Err("process_force_termination_disabled".into());
        }
        if self.config.mode_state_path.exists() || self.config.mode_state_path.is_symlink() {
            match load_protected_json::<ModeState>(&self.config.mode_state_path, 4096, self.uid) {
                Ok(Some(saved))
                    if saved.schema_version == 1 && saved.kind == "darkaegis_behavior_mode" => {}
                _ => return Err("behavior_mode_path_contains_other_data".into()),
            }
        }
        if requested != ProtectionMode::Off && state.lock.is_none() {
            let lock = journal_lock(&self.config.decision_store_path, self.uid)?;
            if let Some(journal) = load_protected_json::<Journal>(
                &self.config.decision_store_path,
                MAX_BYTES,
                self.uid,
            )
            .map_err(|_| "behavior_journal_unavailable")?
            {
                if !journal.valid() {
                    return Err("behavior_journal_unavailable".into());
                }
                state.journal = journal;
            }
            state.lock = Some(lock);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or("behavior_mode_generation_exhausted")?;
        let saved = ModeState {
            schema_version: 1,
            kind: "darkaegis_behavior_mode".into(),
            configured_mode: mode(self.config.mode),
            policy_sha256: self.sha.clone(),
            mode: requested,
            mode_generation: next,
            changed_unix_ms: super::process::now_ms(),
        };
        let persisted = private_parent(&self.config.mode_state_path, self.uid).and_then(|()| {
            store_protected_json(&self.config.mode_state_path, &saved, 4096, self.uid)
                .map(|_| ())
                .map_err(|_| "behavior_mode_not_durable".into())
        });
        if requested == ProtectionMode::Off {
            state.mode = ProtectionMode::Off;
        }
        if let Err(error) = persisted {
            if requested == ProtectionMode::Off {
                state.error = Some(error.clone());
                self.publish(&state);
            }
            return Err(error);
        }
        state.mode = requested;
        state.generation = next;
        self.generation.store(next, Ordering::Release);
        self.stopped
            .store(requested == ProtectionMode::Off, Ordering::Release);
        self.publish(&state);
        Ok(())
    }
    /// Record one completed execution epoch. Enforce intent is durable before
    /// the callback; duplicate or interrupted intents can never be replayed.
    pub fn decide<F>(
        &self,
        facts: BehaviorDecisionFacts,
        dispatch: F,
    ) -> Result<Option<BehaviorPolicyDecision>, String>
    where
        F: FnOnce(&str) -> Result<ProcessResponseRecord, String>,
    {
        self.decide_at(facts, dispatch, super::process::now_ms())
    }
    fn decide_at<F>(
        &self,
        facts: BehaviorDecisionFacts,
        dispatch: F,
        now: u64,
    ) -> Result<Option<BehaviorPolicyDecision>, String>
    where
        F: FnOnce(&str) -> Result<ProcessResponseRecord, String>,
    {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "behavior_policy_lock_unavailable")?;
        if state.mode == ProtectionMode::Off || self.stopping() {
            return Ok(None);
        }
        if state.error.is_some() || !self.profile_ready {
            return Err("behavior_policy_unavailable".into());
        }
        let r = facts.review;
        // Historical explanation only. Dispatch still requires the agent's
        // opaque scope and fresh guard; this string grants no authority.
        let ssh_payload_review = r.reason == "ssh_network_payload_policy_checks_passed"
            && facts.rule_id == darkaegis_protocol::BEHAVIOR_NETWORK_EXECUTION;
        let id: String = Sha256::digest(
            serde_json::to_vec(&(
                &facts.rule_id,
                &r.boot_session_id,
                r.process,
                facts.exec_epoch,
            ))
            .map_err(|_| "behavior_fact_invalid")?,
        )
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
        // Match semantic identity as well as the key, preserving deduplication
        // for protocol-93 keys when the policy catalog grows.
        if let Some(old) = state.journal.records.iter().find(|old| {
            old.rule_id == facts.rule_id
                && old.boot_session_id == r.boot_session_id
                && old.process == r.process
                && old.exec_epoch == facts.exec_epoch
        }) {
            return Ok(Some(old.clone()));
        }
        if now < state.journal.last_wall_unix_ms {
            state.error = Some("behavior_clock_regressed".into());
            self.publish(&state);
            return Err("behavior_clock_regressed".into());
        }
        let floor = now.saturating_sub(u64::from(self.config.retention_days) * 86_400_000);
        state.journal.records.retain(|r| r.updated_unix_ms >= floor);
        if state.journal.records.len() >= usize::from(self.config.max_records) {
            state.error = Some("behavior_journal_capacity".into());
            self.publish(&state);
            return Err("behavior_journal_capacity".into());
        }
        let mut decision = BehaviorPolicyDecision {
            action: self.action(),
            rule_id: facts.rule_id,
            service_unit: facts.service_unit,
            evidence_steps: facts.evidence_steps,
            sequence: state
                .journal
                .sequence
                .checked_add(1)
                .ok_or("behavior_sequence_exhausted")?,
            id,
            trigger_event_id: r.trigger_event_id,
            exec_event_id: r.exec_event_id,
            boot_session_id: r.boot_session_id,
            process: r.process,
            exec_epoch: facts.exec_epoch,
            invocation_id: r.invocation_id,
            policy_version: self.config.policy_version,
            policy_sha256: self.sha.clone(),
            mode_generation: state.generation,
            mode: state.mode,
            observed_unix_ms: now,
            updated_unix_ms: now,
            outcome: "refused".into(),
            reason: r.reason,
            exception_reason: None,
            signal_sent: false,
            exit_confirmed: false,
            dispatch_attempted: false,
            response_id: None,
        };
        let eligible = r.outcome == "reviewable_at_finding"
            && !decision.process.generation_domain.is_legacy()
            && facts.exec_epoch > 0
            && now
                .checked_sub(r.observed_unix_ms)
                .is_some_and(|age| age <= 5000);
        let enabled = match decision.rule_id.as_str() {
            darkaegis_protocol::BEHAVIOR_NETWORK_EXECUTION => {
                self.config.respond_to_network_execution
            }
            darkaegis_protocol::BEHAVIOR_APPROVED_PROCESS_WRITE => {
                self.config.respond_to_approved_network_process_write
            }
            darkaegis_protocol::BEHAVIOR_INTERPRETER_PROCESS_WRITE => {
                self.config.respond_to_interpreter_process_write
            }
            darkaegis_protocol::BEHAVIOR_SELECTED_PROCESS_WRITE => {
                self.config.respond_to_selected_process_write
            }
            darkaegis_protocol::BEHAVIOR_PERSISTENCE_MUTATION => {
                self.config.respond_to_persistence_mutation
            }
            darkaegis_protocol::BEHAVIOR_FILE_TAMPERING => self.config.respond_to_file_tampering,
            darkaegis_protocol::BEHAVIOR_PROCESS_WRITE => self.config.respond_to_process_write,
            darkaegis_protocol::BEHAVIOR_EXECUTABLE_MEMORY => {
                self.config.respond_to_executable_memory
            }
            _ => false,
        };
        let enabled = enabled
            || decision.rule_id == darkaegis_protocol::BEHAVIOR_UNLINKED_EXECUTION
                && self.config.respond_to_unlinked_execution;
        if !enabled {
            decision.reason = if decision.rule_id == darkaegis_protocol::BEHAVIOR_PERSISTENCE_WRITE
            {
                "persistence_operation_epoch_unverifiable"
            } else {
                "behavior_rule_not_enabled"
            }
            .into();
        } else if !eligible {
            if r.outcome == "reviewable_at_finding" {
                decision.reason = "behavior_review_stale_or_unverifiable".into();
            }
        } else if self
            .config
            .exception_expires_unix_ms
            .is_some_and(|until| now < until)
        {
            decision.outcome = "excepted".into();
            decision.reason = "maintenance_exception_active".into();
            decision.exception_reason = self.config.exception_reason.clone();
        } else if state.mode == ProtectionMode::Audit {
            decision.outcome = "audit".into();
            decision.reason = match (ssh_payload_review, decision.action) {
                (true, darkaegis_protocol::ProcessTerminationAction::Kill) => {
                    "would_force_terminate_verified_ssh_payload"
                }
                (true, _) => "would_terminate_verified_ssh_payload",
                (false, darkaegis_protocol::ProcessTerminationAction::Kill) => {
                    "would_force_terminate_exact_payload"
                }
                (false, _) => "would_terminate_exact_payload",
            }
            .into();
        } else if !self.termination_enabled {
            decision.reason = "process_termination_disabled".into();
        } else if decision.action == darkaegis_protocol::ProcessTerminationAction::Kill
            && !self.force_enabled
        {
            decision.reason = "process_force_termination_disabled".into();
        } else {
            let recent = state
                .journal
                .records
                .iter()
                .filter(|r| r.dispatch_attempted && r.observed_unix_ms > now.saturating_sub(60_000))
                .count();
            let activation = state
                .journal
                .records
                .iter()
                .filter(|r| {
                    r.dispatch_attempted
                        && r.boot_session_id == decision.boot_session_id
                        && r.invocation_id == decision.invocation_id
                })
                .count();
            let already_responded = state.journal.records.iter().any(|old| {
                old.dispatch_attempted
                    && old.boot_session_id == decision.boot_session_id
                    && old.process == decision.process
                    && old.exec_epoch == decision.exec_epoch
            });
            if already_responded {
                decision.reason = "behavior_execution_already_responded".into();
            } else if recent >= usize::from(self.config.max_actions_per_minute)
                || activation >= usize::from(self.config.max_actions_per_activation)
            {
                decision.reason = "behavior_action_rate_limited".into();
            } else {
                decision.outcome = "requested".into();
                decision.reason =
                    if decision.action == darkaegis_protocol::ProcessTerminationAction::Kill {
                        "durable_intent_before_sigkill"
                    } else {
                        "durable_intent_before_sigterm"
                    }
                    .into();
                decision.dispatch_attempted = true;
                decision.response_id = Some(format!("br-{}", &decision.id[..56]));
            }
        }
        let previous_sequence = state.journal.sequence;
        let previous_wall = state.journal.last_wall_unix_ms;
        state.journal.sequence = decision.sequence;
        state.journal.last_wall_unix_ms = now;
        state.journal.records.push(decision.clone());
        if !state.journal.valid() {
            state.error = Some("behavior_fact_invalid".into());
            self.publish(&state);
            return Err("behavior_fact_invalid".into());
        }
        if store_protected_json(
            &self.config.decision_store_path,
            &state.journal,
            MAX_BYTES,
            self.uid,
        )
        .is_err()
        {
            state.journal.records.pop();
            state.journal.sequence = previous_sequence;
            state.journal.last_wall_unix_ms = previous_wall;
            state.error = Some("behavior_intent_not_durable".into());
            self.publish(&state);
            return Err("behavior_intent_not_durable".into());
        }
        self.publish(&state);
        if decision.dispatch_attempted {
            let response = if self.stopping() {
                Err("behavior_off_requested".into())
            } else {
                dispatch(
                    decision
                        .response_id
                        .as_deref()
                        .ok_or("behavior_response_id_missing")?,
                )
            };
            match response {
                Ok(record)
                    if record.request.id == decision.response_id.as_deref().unwrap_or("")
                        && record.request.action == decision.action
                        && record.request.origin
                            == darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy
                        && record.request.preview.target.boot_session_id
                            == decision.boot_session_id
                        && record.request.preview.target.pid == decision.process.pid
                        && Some(record.request.preview.target.start_time_monotonic_ns)
                            == decision.process.start_time_monotonic_ns
                        && record.request.preview.target.generation_domain
                            == decision.process.generation_domain =>
                {
                    decision.signal_sent = record.signal_sent;
                    decision.exit_confirmed = record.exit_confirmed;
                    decision.outcome = record.outcome;
                    decision.reason = record.detail.unwrap_or_else(|| {
                        if record.exit_confirmed {
                            if ssh_payload_review {
                                "verified_ssh_payload_exit_observed"
                            } else {
                                "exact_payload_exit_observed"
                            }
                        } else if decision.action
                            == darkaegis_protocol::ProcessTerminationAction::Kill
                        {
                            "sigkill_exit_unconfirmed"
                        } else {
                            "sigterm_exit_unconfirmed"
                        }
                        .into()
                    });
                }
                Ok(_) => {
                    decision.reason = "response_receipt_mismatch_outcome_unknown".into();
                    state.error = Some(decision.reason.clone());
                }
                Err(reason) => {
                    decision.outcome = "rejected".into();
                    decision.reason = reason;
                }
            }
            decision.updated_unix_ms = super::process::now_ms().max(now);
            state.journal.last_wall_unix_ms = decision.updated_unix_ms;
            *state
                .journal
                .records
                .last_mut()
                .ok_or("behavior_record_missing")? = decision.clone();
            if !state.journal.valid()
                || store_protected_json(
                    &self.config.decision_store_path,
                    &state.journal,
                    MAX_BYTES,
                    self.uid,
                )
                .is_err()
            {
                state.error = Some("behavior_outcome_not_durable".into());
                self.publish(&state);
                return Err("behavior_outcome_not_durable_no_retry".into());
            }
            self.publish(&state);
        }
        Ok(Some(decision))
    }
}
