//! Default-off, host-local execution permission worker.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use darkaegis_common::config::{ExecutionPreventionConfig, ExecutionPreventionMode};
use darkaegis_linux_fanotify::{ExecPermissionRecord, ExecPermissionWatcher};
use darkaegis_protocol::{PROTOCOL_VERSION, ProtectionDecision, ProtectionResponse};
use darkaegis_protocol::{
    ProtectionAction, ProtectionKernelResponse, ProtectionMode, ProtectionVerdict,
};
use darkaegis_response::inspection::BoundedInspector;
use darkaegis_response::{ExecutionDisposition, ExecutionMode, ExecutionPolicy};
use darkaegis_storage::{load_protected_json, store_protected_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;

mod ledger;
mod path_policy;
use ledger::DecisionLedger;

pub(crate) struct ProtectionRuntime {
    state: Mutex<ProtectionResponse>,
    stop: AtomicBool,
    activated: AtomicBool,
    ledger: Arc<DecisionLedger>,
    denial_identity: crate::identity_context::DenialIdentity,
    path_approvals: darkaegis_common::config::ExecutionPathApprovals,
    block_reasons: darkaegis_common::config::ExecutionBlockReasons,
}

pub(crate) struct ProtectionWorker {
    runtime: Arc<ProtectionRuntime>,
    thread: JoinHandle<()>,
}

/// Owns mode changes and the protected restart state independently of any
/// The current permission group remains in place if a
/// replacement cannot attach or its new mode cannot be committed.
pub(crate) struct ProtectionController {
    state: Mutex<ControllerState>,
}

struct ControllerState {
    config: ExecutionPreventionConfig,
    owner_uid: u32,
    policy_sha256: String,
    mode_generation: u64,
    runtime: Arc<ProtectionRuntime>,
    worker: Option<ProtectionWorker>,
    ledger: Arc<DecisionLedger>,
    inspector: Option<Arc<Mutex<BoundedInspector>>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeState {
    schema_version: u32,
    policy_sha256: String,
    mode: ProtectionMode,
    #[serde(default)]
    mode_generation: u64,
    changed_unix_ms: u64,
}

impl ProtectionController {
    pub(crate) fn new(
        config: &ExecutionPreventionConfig,
        owner_uid: u32,
        denial_identity: crate::identity_context::DenialIdentity,
    ) -> Result<Self, String> {
        let policy_sha256 = policy_sha256(config)?;
        let mut effective = config.clone();
        let mut mode_generation = 0;
        if let Some(path) = &config.mode_state_path {
            let saved: Option<ModeState> = load_protected_json(path, 4096, owner_uid)
                .map_err(|error| format!("cannot load execution mode state: {error}"))?;
            if let Some(saved) = saved {
                if saved.schema_version != 1 || saved.policy_sha256 != policy_sha256 {
                    return Err("execution mode state does not match the configured policy; resolve the protected state before startup".to_owned());
                }
                effective.mode = config_mode(saved.mode);
                mode_generation = saved.mode_generation;
            }
        }
        // One inspector per controller/policy, even across Off/Audit/Enforce.
        // A stuck read cannot accumulate new threads through repeated toggles.
        let inspector = if config.content_hashing_enabled {
            let policy = ExecutionPolicy::with_path_pins(
                ExecutionMode::Audit,
                &config.blocked_sha256,
                config.max_inspection_bytes,
                !config.path_approvals.is_empty(),
            )?;
            Some(Arc::new(Mutex::new(
                BoundedInspector::new(policy)
                    .map_err(|_| "cannot start local file inspection worker")?,
            )))
        } else {
            None
        };
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|value| value.trim().to_owned());
        let instance = format!(
            "{}:{}:{}",
            boot.as_deref().unwrap_or("boot-unavailable"),
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let ledger = DecisionLedger::start(config.decision_store_path.clone(), owner_uid, instance);
        let (runtime, worker) = match ProtectionRuntime::start(
            &effective,
            Arc::clone(&ledger),
            denial_identity,
            inspector.clone(),
            policy_sha256.clone(),
            boot,
        ) {
            Ok(started) => started,
            Err(error) => {
                let _ = ledger.stop();
                return Err(error);
            }
        };
        runtime.activated.store(true, Ordering::Release);
        runtime.with_state(|status| status.control_available = config.mode_state_path.is_some());
        runtime.with_state(|status| status.mode_generation = mode_generation);
        Ok(Self {
            state: Mutex::new(ControllerState {
                config: config.clone(),
                owner_uid,
                policy_sha256,
                mode_generation,
                runtime,
                worker,
                ledger,
                inspector,
            }),
        })
    }

    pub(crate) fn snapshot(&self) -> ProtectionResponse {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.runtime.snapshot()
    }

    pub(crate) fn details(
        &self,
        before_sequence: Option<u64>,
        include_reason: bool,
        include_approval: bool,
    ) -> ProtectionResponse {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut response = state.runtime.snapshot();
        if let Some(before) = before_sequence {
            response.recent.retain(|d| d.sequence < before);
        }
        state.ledger.add_context(&mut response.recent);
        if !include_approval {
            for c in response
                .recent
                .iter_mut()
                .filter_map(|d| d.context.as_mut())
            {
                c.path_approval = None;
            }
        }
        if !include_reason {
            for c in response
                .recent
                .iter_mut()
                .filter_map(|d| d.context.as_mut())
            {
                c.policy_reason = None;
            }
        }
        Self::fit_frame(response)
    }

    pub(crate) fn digests(
        &self,
        query: &darkaegis_protocol::DigestQuery,
    ) -> (Vec<darkaegis_protocol::ProtectionDecision>, u32, u32, bool) {
        let ledger = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ledger
            .clone();
        ledger.digests(query)
    }

    fn fit_frame(mut response: ProtectionResponse) -> ProtectionResponse {
        // Leave room for the response tag and continuation. One pair of complete
        // Linux paths always fits. A busy host can return several pages.
        let mut size = serde_json::to_vec(&response).map_or(usize::MAX, |v| v.len());
        while size > darkaegis_protocol::MAX_FRAME_BYTES - 256 && response.recent.len() > 1 {
            let first = response.recent.remove(0);
            size = size.saturating_sub(serde_json::to_vec(&first).map_or(0, |v| v.len()));
            response.next_before_sequence = response.recent.first().map(|d| d.sequence);
        }
        response
    }

    pub(crate) fn set_mode(
        &self,
        mode: ProtectionMode,
        expected_policy_version: u64,
        expected_mode_generation: u64,
    ) -> Result<ProtectionResponse, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "protection control lock was poisoned".to_owned())?;
        if state.config.policy_version != expected_policy_version {
            return Err(
                "protection policy version changed; refresh before changing mode".to_owned(),
            );
        }
        if state.mode_generation != expected_mode_generation {
            return Err("protection mode changed; refresh before changing mode".to_owned());
        }
        let path: PathBuf = state
            .config
            .mode_state_path
            .clone()
            .ok_or("persistent protection mode control is not configured")?;
        if state.runtime.snapshot().mode == mode.as_str() {
            return Ok(state.runtime.snapshot());
        }
        let mut replacement = state.config.clone();
        replacement.mode = config_mode(mode);
        let next_generation = state
            .mode_generation
            .checked_add(1)
            .ok_or("protection mode generation exhausted")?;
        let saved = ModeState {
            schema_version: 1,
            policy_sha256: state.policy_sha256.clone(),
            mode,
            mode_generation: next_generation,
            changed_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .min(u64::MAX as u128) as u64,
        };
        if mode != ProtectionMode::Off && state.runtime.snapshot().active {
            store_protected_json(&path, &saved, 4096, state.owner_uid)
                .map_err(|error| format!("cannot persist execution mode: {error}"))?;
            state.runtime.with_state(|status| {
                status.mode = mode.as_str().to_owned();
                status.mode_generation = next_generation;
            });
            state.mode_generation = next_generation;
            return Ok(state.runtime.snapshot());
        }
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|value| value.trim().to_owned());
        let (new_runtime, new_worker) = ProtectionRuntime::start(
            &replacement,
            Arc::clone(&state.ledger),
            state.runtime.denial_identity.clone(),
            state.inspector.clone(),
            state.policy_sha256.clone(),
            boot,
        )?;
        new_runtime.with_state(|status| status.control_available = true);
        new_runtime.with_state(|status| status.mode_generation = next_generation);
        if let Err(error) = store_protected_json(&path, &saved, 4096, state.owner_uid) {
            if let Some(worker) = new_worker {
                let _ = worker.stop();
            }
            return Err(format!("cannot persist execution mode: {error}"));
        }
        new_runtime.activated.store(true, Ordering::Release);
        let old_worker = state.worker.take();
        state.runtime = Arc::clone(&new_runtime);
        state.worker = new_worker;
        state.mode_generation = next_generation;
        if let Some(worker) = old_worker {
            worker.stop()?;
        }
        info!(
            event = "execution_protection_mode_changed",
            mode = mode.as_str(),
            policy_version = expected_policy_version,
            "local protection mode changed and persisted"
        );
        Ok(new_runtime.snapshot())
    }

    pub(crate) fn stop(&self) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "protection control lock was poisoned".to_owned())?;
        let result = state
            .worker
            .take()
            .map(ProtectionWorker::stop)
            .unwrap_or(Ok(()));
        let persisted = state.ledger.stop();
        result.and(persisted)
    }
}

fn config_mode(mode: ProtectionMode) -> ExecutionPreventionMode {
    match mode {
        ProtectionMode::Off => ExecutionPreventionMode::Off,
        ProtectionMode::Audit => ExecutionPreventionMode::Audit,
        ProtectionMode::Enforce => ExecutionPreventionMode::Enforce,
    }
}

fn policy_sha256(config: &ExecutionPreventionConfig) -> Result<String, String> {
    let paths: Vec<_> = config
        .mount_paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let digests: Vec<_> = config
        .blocked_sha256
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    let mut fields = serde_json::json!([
        config.policy_version,
        paths,
        digests,
        config.max_inspection_bytes,
        config.content_hashing_enabled,
    ]);
    if !config.path_approvals.is_empty() {
        let pins: Vec<_> = config
            .path_approvals
            .iter()
            .map(|(path, p)| {
                (
                    path,
                    &p.sha256,
                    p.expires_unix_ms,
                    &p.approved_by,
                    &p.reason,
                    &p.source_receipt,
                )
            })
            .collect();
        fields
            .as_array_mut()
            .ok_or("invalid fingerprint input")?
            .push(serde_json::json!(pins));
    }
    let bytes = serde_json::to_vec(&fields)
        .map_err(|error| format!("cannot fingerprint execution policy: {error}"))?;
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    Ok(encoded)
}

impl ProtectionRuntime {
    fn start(
        config: &ExecutionPreventionConfig,
        ledger: Arc<DecisionLedger>,
        denial_identity: crate::identity_context::DenialIdentity,
        inspector: Option<Arc<Mutex<BoundedInspector>>>,
        policy_sha256: String,
        boot_session_id: Option<String>,
    ) -> Result<(Arc<Self>, Option<ProtectionWorker>), String> {
        let response = ProtectionResponse {
            file_write:None,
            protocol_version: PROTOCOL_VERSION,
            mode: match config.mode {
                ExecutionPreventionMode::Off => "off",
                ExecutionPreventionMode::Audit => "audit",
                ExecutionPreventionMode::Enforce => "enforce",
            }
            .to_owned(),
            active: false,
            degraded_reason: None,
            policy_version: config.policy_version,
            policy_label: config.policy_label.clone(),
            mode_generation: 0,
            control_available: false,
            mount_paths: config
                .mount_paths
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            allowed: 0,
            would_block: 0,
            blocked: 0,
            unavailable: 0,
            queue_overflows: 0,
            max_decision_latency_us: 0,
            next_before_sequence: None,
            recent: Vec::new(),
            inspection_timeout_ms: config.inspection_timeout_ms,
            decision_store: Default::default(),
        };
        let runtime = Arc::new(Self {
            state: Mutex::new(response),
            stop: AtomicBool::new(false),
            activated: AtomicBool::new(false),
            ledger,
            denial_identity,
            path_approvals: config.path_approvals.clone(),
            block_reasons: config.blocked_sha256_reasons.clone(),
        });
        if config.mode == ExecutionPreventionMode::Off {
            return Ok((runtime, None));
        }
        let inspector = inspector.ok_or("local file inspection is not configured")?;
        let timeout = Duration::from_millis(config.inspection_timeout_ms);
        let policy_version = config.policy_version;
        path_policy::validate_scope(&config.path_approvals, &config.mount_paths)?;
        // Attach synchronously: a requested mode must never appear active if
        // the kernel refuses the permission group or any mount mark.
        let watcher = ExecPermissionWatcher::watch_mounts(&config.mount_paths)
            .map_err(|error| format!("cannot attach execution permission scope: {error}"))?;
        runtime.with_state(|state| state.active = true);
        let worker_runtime = Arc::clone(&runtime);
        let thread = thread::Builder::new()
            .name("darkaegis-prevention".to_owned())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker_runtime.run(
                        watcher,
                        inspector,
                        timeout,
                        policy_version,
                        policy_sha256,
                        boot_session_id,
                    )
                }));
                worker_runtime.with_state(|state| {
                    state.active = false;
                    if !worker_runtime.stop.load(Ordering::Acquire) {
                        state.degraded_reason = Some(match result {
                            Ok(Ok(())) => "permission_worker_stopped".to_owned(),
                            Ok(Err(error)) => format!("permission_worker_failed: {error}"),
                            Err(_) => "permission_worker_panicked".to_owned(),
                        });
                    }
                });
            })
            .map_err(|error| format!("cannot start execution permission worker: {error}"))?;
        info!(event = "execution_prevention_attached", mode = %runtime.snapshot().mode,
            policy_version = config.policy_version, mounts = ?config.mount_paths,
            "local execution permission policy attached");
        Ok((
            Arc::clone(&runtime),
            Some(ProtectionWorker { runtime, thread }),
        ))
    }

    pub(crate) fn snapshot(&self) -> ProtectionResponse {
        let mut response = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.ledger.apply(&mut response);
        response
    }

    fn with_state(&self, update: impl FnOnce(&mut ProtectionResponse)) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut state);
    }

    fn run(
        &self,
        mut watcher: ExecPermissionWatcher,
        inspector: Arc<Mutex<BoundedInspector>>,
        timeout: Duration,
        policy_version: u64,
        policy_sha256: String,
        boot_session_id: Option<String>,
    ) -> io::Result<()> {
        while !self.stop.load(Ordering::Acquire) {
            let records = match watcher.read_events() {
                Ok(records) => records,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => return Err(error),
            };
            // Every event in this batch shares a deadline. A slow first event
            // must not impose a fresh full timeout on every following event.
            let dequeued = Instant::now();
            for record in records {
                match record {
                    ExecPermissionRecord::QueueOverflow => {
                        self.with_state(|state| {
                            state.queue_overflows = state.queue_overflows.saturating_add(1)
                        });
                    }
                    ExecPermissionRecord::Request(event) => {
                        let start = dequeued;
                        let reported_pid = event.reported_pid();
                        let activated = self.activated.load(Ordering::Acquire);
                        let mode = if activated {
                            self.state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .mode
                                .clone()
                        } else {
                            "off".to_owned()
                        };
                        let pinned = activated && !self.path_approvals.is_empty();
                        let path_before = pinned
                            .then(|| path_policy::descriptor_path(event.file()))
                            .flatten();
                        let mut decision = if !activated {
                            unavailable_decision("policy_activation_pending")
                        } else if let Ok(mut inspector) = inspector.try_lock() {
                            inspector.inspect(event.file(), start + timeout, || {
                                self.stop.load(Ordering::Acquire)
                            })
                        } else {
                            unavailable_decision("inspection_worker_busy")
                        };
                        let path_after = pinned
                            .then(|| path_policy::descriptor_path(event.file()))
                            .flatten();
                        let approval = if pinned {
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64;
                            path_policy::evaluate(
                                &self.path_approvals,
                                path_before.as_deref(),
                                path_after.as_deref(),
                                now_ms,
                                &mut decision,
                            )
                        } else {
                            None
                        };
                        if decision.disposition == ExecutionDisposition::WouldBlock
                            && mode == "enforce"
                        {
                            decision.disposition = ExecutionDisposition::Blocked;
                        }
                        self.with_state(|status| {
                            status.degraded_reason = (decision.disposition
                                == ExecutionDisposition::Unavailable)
                                .then(|| decision.reason.to_owned());
                        });
                        let verdict = match decision.disposition {
                            ExecutionDisposition::Allowed if approval.is_some() => {
                                ProtectionVerdict::PolicyMatch
                            }
                            ExecutionDisposition::Allowed => ProtectionVerdict::NoPolicyMatch,
                            ExecutionDisposition::WouldBlock | ExecutionDisposition::Blocked => {
                                ProtectionVerdict::PolicyMatch
                            }
                            ExecutionDisposition::Unavailable => ProtectionVerdict::Unavailable,
                        };
                        let requested_action = if decision.allows_execution() {
                            ProtectionAction::Allow
                        } else {
                            ProtectionAction::Deny
                        };
                        let requested_disposition = match decision.disposition {
                            ExecutionDisposition::Allowed => "allowed",
                            ExecutionDisposition::WouldBlock => "would_block",
                            ExecutionDisposition::Blocked => "blocked",
                            ExecutionDisposition::Unavailable => "unavailable",
                        };
                        let mut context = (requested_disposition == "blocked"
                            || approval.is_some())
                        .then(|| self.denial_identity.capture(&event));
                        if let Some(c) = &mut context {
                            c.path_approval = approval.cloned();
                        }
                        let response = event.respond(decision.allows_execution());
                        // A failed write cannot be reported as a confirmed deny.
                        let disposition = if response.is_ok() {
                            requested_disposition
                        } else {
                            "unavailable"
                        };
                        let reason = if response.is_ok() {
                            decision.reason
                        } else {
                            "kernel_response_unconfirmed"
                        };
                        let latency_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                        if let (Some(c), Some(digest)) =
                            (context.as_mut(), decision.sha256.as_ref())
                        {
                            if decision.reason == "blocked_digest_match" {
                                c.policy_reason = self.block_reasons.get(digest).cloned();
                            }
                        }
                        let record = ProtectionDecision {
                            schema_version: 1,
                            decision_id: String::new(),
                            sequence: 0,
                            boot_session_id: boot_session_id.clone(),
                            policy_version,
                            policy_sha256: policy_sha256.clone(),
                            mode,
                            verdict,
                            requested_action,
                            kernel_response: if response.is_ok() {
                                ProtectionKernelResponse::Confirmed
                            } else {
                                ProtectionKernelResponse::Unconfirmed
                            },
                            observed_unix_ms: SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis()
                                .min(u64::MAX as u128)
                                as u64,
                            reported_pid,
                            context: context.filter(|_| response.is_ok()),
                            file_device: decision.identity.as_ref().map(|identity| identity.device),
                            file_inode: decision.identity.as_ref().map(|identity| identity.inode),
                            sha256: decision.sha256,
                            disposition: disposition.to_owned(),
                            reason: reason.to_owned(),
                            latency_us,
                        };
                        self.ledger.record(record);
                        response?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl ProtectionWorker {
    pub(crate) fn stop(self) -> Result<(), String> {
        self.runtime.stop.store(true, Ordering::Release);
        self.thread
            .join()
            .map_err(|_| "execution permission worker panicked".to_owned())
    }
}

fn unavailable_decision(reason: &'static str) -> darkaegis_response::ExecutionDecision {
    darkaegis_response::ExecutionDecision {
        disposition: ExecutionDisposition::Unavailable,
        sha256: None,
        reason,
        identity: None,
    }
}
