//! Owner-authorized SIGTERM with stable kernel references and durable outcomes.
use darkaegis_protocol::{
    PROTOCOL_VERSION, ProcessResponse, ProcessResponsePreview, ProcessResponseRecord,
    ProcessResponseTarget, ProcessTerminationAction, ProcessTerminationRequest,
};
use darkaegis_storage::{load_protected_json, store_protected_json};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use std::{
    fs,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt},
    },
    path::PathBuf,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_RECORDS: usize = 128;
const MAX_BYTES: usize = 1024 * 1024;

mod ssh;
pub use ssh::SshPayloadScope;

/// Returns a wall-clock timestamp for bounded command validity.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Kernel boot identity used by local response targets.
pub fn boot_id() -> Result<String, String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .map_err(|_| "boot_identity_unavailable".to_owned())
}

fn stat_fields(pid: u32) -> Result<Vec<String>, String> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| "process_unavailable".to_owned())?;
    let end = s.rfind(") ").ok_or("process_identity_unavailable")?;
    Ok(s[end + 2..].split_whitespace().map(str::to_owned).collect())
}

/// Reads a live generation under a pidfd in the immutable selected domain.
pub fn target_for_pid(pid: u32) -> Result<ProcessResponseTarget, String> {
    let fd = open_pidfd(pid)?;
    if exited(&fd, 0)? {
        return Err("process_already_exited".into());
    }
    let start = darkaegis_linux_fanotify::pinned_process_start_time_ns(pid, fd.as_fd())
        .map_err(|_| "process_identity_unavailable")?;
    if exited(&fd, 0)? {
        return Err("process_already_exited".into());
    }
    Ok(ProcessResponseTarget {
        generation_domain: if darkaegis_linux_fanotify::exact_process_birth_enabled() {
            darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        } else {
            darkaegis_events::ProcessGenerationDomain::Legacy
        },
        boot_session_id: boot_id()?,
        pid,
        start_time_monotonic_ns: start,
    })
}

fn open_pidfd(pid: u32) -> Result<OwnedFd, String> {
    let pid = Pid::from_raw(i32::try_from(pid).map_err(|_| "invalid_process_id")?)
        .ok_or("invalid_process_id")?;
    pidfd_open(pid, PidfdFlags::empty()).map_err(|error| {
        if error == rustix::io::Errno::SRCH {
            "process_unavailable"
        } else {
            "pidfd_unavailable"
        }
        .into()
    })
}
fn exited(fd: &OwnedFd, wait_ms: i32) -> Result<bool, String> {
    let mut p = [PollFd::new(fd, PollFlags::IN)];
    poll(&mut p, wait_ms).map_err(|_| "exit_observation_unavailable")?;
    if p[0].revents().intersects(PollFlags::ERR | PollFlags::NVAL) {
        return Err("exit_observation_unavailable".into());
    }
    Ok(p[0].revents().contains(PollFlags::IN))
}

fn ancestors(mut pid: u32) -> Vec<u32> {
    let mut result = Vec::new();
    for _ in 0..64 {
        if pid < 2 || result.contains(&pid) {
            break;
        }
        result.push(pid);
        let Ok(fields) = stat_fields(pid) else {
            break;
        };
        pid = fields.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    }
    result
}
fn protected_system_unit(groups: &str) -> bool {
    groups
        .lines()
        .filter_map(|line| line.splitn(3, ':').nth(2))
        .filter_map(|path| path.strip_prefix("/system.slice/"))
        // Instantiated services normally live beneath a per-template slice.
        // Only the enclosing unit can grant protection: a delegated child must
        // not obtain an exemption by naming its own subgroup "ssh.service".
        .filter_map(|path| path.split('/').find(|part| !part.ends_with(".slice")))
        .any(|unit| {
            [
                "darkaegis-agent.service",
                "ssh.service",
                "sshd.service",
                "caddy.service",
                "postgresql.service",
                "dbus.service",
                "NetworkManager.service",
                "systemd-journald.service",
                "systemd-logind.service",
                "systemd-udevd.service",
                "systemd-resolved.service",
                "systemd-networkd.service",
            ]
            .contains(&unit)
                || (unit.starts_with("postgresql@") || unit.starts_with("sshd@"))
                    && unit.ends_with(".service")
        })
}
const SSH_IMAGES: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/lib/ssh/sshd-session",
    "/usr/lib/ssh/sshd-auth",
    "/usr/libexec/sshd-session",
    "/usr/libexec/sshd-auth",
];
const MANAGEMENT_IMAGES: &[&str] = &[
    "/usr/bin/darkaegis-agent",
    "/usr/bin/dactl",
    "/usr/lib/systemd/systemd",
    "/usr/bin/caddy",
    "/usr/sbin/caddy",
    "/usr/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/sbin/NetworkManager",
    "/usr/bin/NetworkManager",
];
fn trusted_image_matches(actual: &fs::Metadata, paths: &[&str]) -> bool {
    paths.iter().any(|path| {
        fs::metadata(path).is_ok_and(|trusted| {
            trusted.uid() == 0
                && trusted.mode() & 0o022 == 0
                && (trusted.dev(), trusted.ino()) == (actual.dev(), actual.ino())
        })
    })
}
fn protected_image(
    actual: &fs::Metadata,
    root_process: bool,
    ssh: &[&str],
    management: &[&str],
) -> bool {
    // SSH authentication/session helpers drop privileges during normal work.
    // Protect their trusted executable identity regardless of the process UID.
    trusted_image_matches(actual, ssh) || root_process && trusted_image_matches(actual, management)
}
fn protected(pid: u32, peer_pid: u32, scope: Option<&SshPayloadScope>) -> Result<(), String> {
    if pid < 2 || ancestors(std::process::id()).contains(&pid) || ancestors(peer_pid).contains(&pid)
    {
        return Err("protected_management_process".into());
    }
    let groups = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| "workload_identity_unavailable")?;
    if let Some(scope) = scope {
        scope.check_groups(pid, &groups)?;
    }
    if protected_system_unit(&groups) && scope.is_none() {
        return Err("protected_management_workload".into());
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| "process_identity_unavailable")?;
    let root_process = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        == Some("0");
    let actual =
        fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| "executable_identity_unavailable")?;
    if protected_image(&actual, root_process, SSH_IMAGES, MANAGEMENT_IMAGES) {
        return Err("protected_management_process".into());
    }
    if status
        .lines()
        .find(|s| s.starts_with("Tgid:"))
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())
        != Some(pid)
    {
        return Err("process_leader_required".into());
    }
    Ok(())
}

fn execution_epoch(
    target: &ProcessResponseTarget,
    fd: std::os::fd::BorrowedFd<'_>,
) -> Result<Option<String>, String> {
    if target.generation_domain.is_legacy() {
        return Ok(None);
    }
    let identity = darkaegis_linux_fanotify::pinned_exact_task_identity(target.pid, fd)
        .map_err(|_| "execution_epoch_unavailable")?;
    if identity.pid != target.pid
        || identity.tid != target.pid
        || identity.start_monotonic_ns != target.start_time_monotonic_ns
        || identity.self_exec_id == 0
    {
        return Err("execution_epoch_unverifiable".into());
    }
    Ok(Some(identity.self_exec_id.to_string()))
}

fn inspect_live(
    target: &ProcessResponseTarget,
    peer_pid: u32,
    scope: Option<&SshPayloadScope>,
) -> Result<(OwnedFd, ProcessResponsePreview), String> {
    if target.pid < 2 || target.start_time_monotonic_ns == 0 || target.boot_session_id != boot_id()?
    {
        return Err("target_identity_mismatch".into());
    }
    let fd = open_pidfd(target.pid)?;
    if exited(&fd, 0)? {
        return Err("process_already_exited".into());
    }
    if target_for_pid(target.pid)? != *target {
        return Err("process_generation_unverifiable".into());
    }
    let epoch = execution_epoch(target, fd.as_fd())?;
    protected(target.pid, peer_pid, scope)?;
    let executable = fs::File::open(format!("/proc/{}/exe", target.pid))
        .map_err(|_| "executable_identity_unavailable")?;
    let metadata = executable
        .metadata()
        .map_err(|_| "executable_identity_unavailable")?;
    let path = fs::read_link(format!("/proc/{}/exe", target.pid))
        .map_err(|_| "executable_identity_unavailable")?
        .to_string_lossy()
        .into_owned();
    if path.len() > 4096 {
        return Err("executable_path_too_long".into());
    }
    let status = fs::read_to_string(format!("/proc/{}/status", target.pid))
        .map_err(|_| "process_identity_unavailable")?;
    let uid = status
        .lines()
        .find(|s| s.starts_with("Uid:"))
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("user_identity_unavailable")?;
    if target_for_pid(target.pid)? != *target
        || exited(&fd, 0)?
        || execution_epoch(target, fd.as_fd())? != epoch
    {
        return Err("process_changed_during_inspection".into());
    }
    let at = now_ms();
    Ok((
        fd,
        ProcessResponsePreview {
            execution_epoch: epoch,
            force_termination_available: false,
            target: target.clone(),
            ready: true,
            refusal: None,
            observed_unix_ms: at,
            expires_unix_ms: at + 60_000,
            executable: Some(path),
            user_id: Some(uid),
            executable_device: metadata.dev(),
            executable_inode: metadata.ino(),
        },
    ))
}

/// Serializes response actions and protects bounded, crash-visible local receipts.
pub struct ProcessResponder {
    enabled: bool,
    force_enabled: bool,
    path: PathBuf,
    uid: u32,
    records: Mutex<Result<Vec<ProcessResponseRecord>, String>>,
}
impl ProcessResponder {
    /// Reads existing protected history. Storage failure disables actions only.
    pub fn new(enabled: bool, path: PathBuf, uid: u32) -> Self {
        let records = (|| {
            let Some(parent) = path.parent() else {
                return Err("response_state_path_invalid".into());
            };
            if enabled && !parent.exists() {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(parent)
                    .map_err(|_| "response_state_directory_unavailable")?;
            }
            if !parent.exists() {
                return Ok(Vec::new());
            }
            let mut records =
                load_protected_json::<Vec<ProcessResponseRecord>>(&path, MAX_BYTES, uid)
                    .map_err(|_| "response_history_unavailable")?
                    .unwrap_or_default();
            if records.len() > MAX_RECORDS {
                return Err("response_history_invalid".into());
            }
            let mut changed = false;
            for r in &mut records {
                if matches!(r.outcome.as_str(), "requested" | "signal_sent") {
                    r.outcome = "interrupted_unknown".into();
                    r.detail = Some("agent_restarted_before_outcome_commit".into());
                    r.updated_unix_ms = now_ms();
                    changed = true;
                }
            }
            if changed {
                store_protected_json(&path, &records, MAX_BYTES, uid)
                    .map_err(|_| "response_history_unavailable")?;
            }
            Ok(records)
        })();
        Self {
            enabled,
            force_enabled: false,
            path,
            uid,
            records: Mutex::new(records),
        }
    }
    /// Independent consent; does not change default SIGTERM behavior.
    pub fn with_force_termination(mut self, enabled: bool) -> Self {
        self.force_enabled = enabled;
        self
    }
    /// Read-only live preflight. A refusal never emits a signal.
    pub fn inspect(&self, target: ProcessResponseTarget, peer_pid: u32) -> ProcessResponse {
        self.inspect_with_scope(target, peer_pid, None)
    }
    /// Internal policy-only inspection; no scope authority appears in the preview.
    pub fn inspect_ssh_payload(&self, scope: &SshPayloadScope, peer_pid: u32) -> ProcessResponse {
        self.inspect_with_scope(scope.target().clone(), peer_pid, Some(scope))
    }
    fn inspect_with_scope(
        &self,
        target: ProcessResponseTarget,
        peer_pid: u32,
        scope: Option<&SshPayloadScope>,
    ) -> ProcessResponse {
        let mut preview = inspect_live(&target, peer_pid, scope)
            .map(|(_, p)| p)
            .unwrap_or_else(|error| ProcessResponsePreview {
                execution_epoch: None,
                force_termination_available: false,
                target,
                ready: false,
                refusal: Some(error),
                observed_unix_ms: now_ms(),
                expires_unix_ms: now_ms() + 60_000,
                executable: None,
                user_id: None,
                executable_device: 0,
                executable_inode: 0,
            });
        if !self.enabled {
            preview.ready = false;
            preview.refusal = Some("process_termination_disabled".into());
        }
        if self.records.lock().map_or(true, |r| r.is_err()) {
            preview.ready = false;
            preview.refusal = Some("response_history_unavailable".into());
        }
        preview.force_termination_available =
            preview.ready && self.force_enabled && preview.execution_epoch.is_some();
        ProcessResponse {
            protocol_version: PROTOCOL_VERSION,
            enabled: self.enabled,
            preview: Some(preview),
            record: None,
            history: Vec::new(),
        }
    }
    /// Return up to twelve newest records without signaling any process.
    pub fn history(
        &self,
        target: Option<&ProcessResponseTarget>,
    ) -> Result<ProcessResponse, String> {
        let records = self
            .records
            .lock()
            .map_err(|_| "response_history_unavailable")?;
        let records = records.as_ref().map_err(Clone::clone)?;
        let mut response = ProcessResponse {
            protocol_version: PROTOCOL_VERSION,
            enabled: self.enabled,
            preview: None,
            record: None,
            history: records
                .iter()
                .rev()
                .filter(|r| target.is_none_or(|t| r.request.preview.target == *t))
                .take(12)
                .cloned()
                .collect(),
        };
        while serde_json::to_vec(&response)
            .map_err(|_| "response_history_unavailable")?
            .len()
            > 60_000
        {
            response.history.pop();
        }
        Ok(response)
    }
    /// Persist intent, send exactly one SIGTERM through the pidfd, observe exit.
    pub fn terminate(
        &self,
        request: ProcessTerminationRequest,
        actor_uid: u32,
        peer_pid: u32,
    ) -> Result<ProcessResponse, String> {
        if request.origin == darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy {
            return Err("behavior_policy_origin_requires_internal_guard".into());
        }
        self.terminate_guarded(request, actor_uid, peer_pid, |_| Ok(()))
    }
    /// Internal scoped policy dispatch. The guard runs against the actual held
    /// pidfd after durable intent and before the existing SIGTERM path.
    pub fn terminate_guarded<F>(
        &self,
        request: ProcessTerminationRequest,
        actor_uid: u32,
        peer_pid: u32,
        guard: F,
    ) -> Result<ProcessResponse, String>
    where
        F: FnOnce(std::os::fd::BorrowedFd<'_>) -> Result<(), String>,
    {
        self.terminate_with_scope(request, actor_uid, peer_pid, None, guard)
    }
    /// Dispatch exactly one internally verified SSH network-chain payload.
    /// A serialized preview/origin cannot confer this non-serializable scope.
    pub fn terminate_ssh_payload_guarded<F>(
        &self,
        request: ProcessTerminationRequest,
        actor_uid: u32,
        peer_pid: u32,
        scope: &SshPayloadScope,
        guard: F,
    ) -> Result<ProcessResponse, String>
    where
        F: FnOnce(std::os::fd::BorrowedFd<'_>) -> Result<(), String>,
    {
        if request.origin != darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy {
            return Err("ssh_payload_scope_requires_internal_policy".into());
        }
        self.terminate_with_scope(request, actor_uid, peer_pid, Some(scope), guard)
    }
    fn terminate_with_scope<F>(
        &self,
        request: ProcessTerminationRequest,
        actor_uid: u32,
        peer_pid: u32,
        scope: Option<&SshPayloadScope>,
        guard: F,
    ) -> Result<ProcessResponse, String>
    where
        F: FnOnce(std::os::fd::BorrowedFd<'_>) -> Result<(), String>,
    {
        let at = now_ms();
        if request.id.len() < 16
            || request.id.len() > 64
            || !request
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || request.reason.trim().is_empty()
            || request.reason.len() > 500
            || request.reason.chars().any(char::is_control)
        {
            return Err("invalid_response_request".into());
        }
        let mut state = self
            .records
            .try_lock()
            .map_err(|_| "process_response_busy")?;
        let records = state.as_mut().map_err(|s| s.clone())?;
        if let Some(saved) = records.iter().find(|r| r.request.id == request.id) {
            if saved.request != request {
                return Err("response_id_conflict".into());
            }
            return Ok(ProcessResponse {
                protocol_version: PROTOCOL_VERSION,
                enabled: self.enabled,
                preview: None,
                record: Some(saved.clone()),
                history: Vec::new(),
            });
        }
        if records.len() == MAX_RECORDS {
            if records[0].request.expires_unix_ms >= at {
                return Err("response_history_capacity".into());
            }
            records.remove(0);
        }
        let mut record = ProcessResponseRecord {
            request: request.clone(),
            actor_uid,
            outcome: "requested".into(),
            detail: None,
            signal_sent: false,
            exit_confirmed: false,
            requested_unix_ms: at,
            updated_unix_ms: at,
        };
        let validation = (|| {
            if !self.enabled {
                return Err("process_termination_disabled".into());
            }
            if request.action == ProcessTerminationAction::Kill
                && (!self.force_enabled || request.preview.execution_epoch.is_none())
            {
                return Err("process_force_termination_disabled_or_unverifiable".into());
            }
            if request.expires_unix_ms <= at
                || request.expires_unix_ms > at + 120_000
                || request.preview.expires_unix_ms <= at
                || request.preview.observed_unix_ms > at
                || at.saturating_sub(request.preview.observed_unix_ms) > 60_000
                || !request.preview.ready
            {
                return Err("response_preview_expired".into());
            }
            if let Some(scope) = scope {
                if scope.target() != &request.preview.target
                    || request.preview.execution_epoch.as_deref() != Some(scope.epoch())
                {
                    return Err("ssh_payload_target_changed".into());
                }
            }
            let (fd, current) = inspect_live(&request.preview.target, peer_pid, scope)?;
            if current.execution_epoch != request.preview.execution_epoch {
                return Err("execution_epoch_changed".into());
            }
            if (
                current.executable_device,
                current.executable_inode,
                current.user_id,
                current.executable.as_ref(),
            ) != (
                request.preview.executable_device,
                request.preview.executable_inode,
                request.preview.user_id,
                request.preview.executable.as_ref(),
            ) {
                return Err("executable_or_user_changed".into());
            }
            Ok(fd)
        })();
        let fd = match validation {
            Ok(fd) => Some(fd),
            Err(e) => {
                record.outcome = "rejected".into();
                record.detail = Some(e);
                None
            }
        };
        records.push(record.clone());
        store_protected_json(&self.path, records, MAX_BYTES, self.uid)
            .map_err(|_| "response_intent_not_durable_no_signal_sent")?;
        if let Some(fd) = fd {
            let recheck = if now_ms()
                >= request.expires_unix_ms.min(request.preview.expires_unix_ms)
            {
                Err("request_expired_before_signal".to_owned())
            } else {
                protected(request.preview.target.pid, peer_pid, scope).and_then(|()| {
                    if execution_epoch(&request.preview.target, fd.as_fd())?
                        != request.preview.execution_epoch
                    {
                        return Err("execution_epoch_changed".into());
                    }
                    guard(fd.as_fd())?;
                    if let Some(scope) = scope {
                        scope.recheck()?;
                    }
                    if now_ms() >= request.expires_unix_ms.min(request.preview.expires_unix_ms) {
                        return Err("request_expired_before_signal".into());
                    }
                    if execution_epoch(&request.preview.target, fd.as_fd())?
                        != request.preview.execution_epoch
                    {
                        return Err("execution_epoch_changed".into());
                    }
                    Ok(())
                })
            };
            if let Err(error) = recheck {
                record.outcome = "rejected".into();
                record.detail = Some(error);
            } else if exited(&fd, 0)? {
                record.outcome = "already_exited".into();
                record.exit_confirmed = true;
            } else {
                // One selected signal; the kernel handle cannot retarget PID reuse.
                let signal = match request.action {
                    ProcessTerminationAction::Terminate => Signal::Term,
                    ProcessTerminationAction::Kill => Signal::Kill,
                };
                if pidfd_send_signal(&fd, signal).is_err() {
                    record.outcome = "rejected".into();
                    record.detail = Some("signal_not_delivered".into());
                } else {
                    record.signal_sent = true;
                    record.outcome = "signal_sent".into();
                    record.updated_unix_ms = now_ms();
                    *records.last_mut().ok_or("response_record_unavailable")? = record.clone();
                    // Intent was durable first. On failure here never repeat the action.
                    if store_protected_json(&self.path, records, MAX_BYTES, self.uid).is_err() {
                        record.detail = Some("signal_sent_outcome_persistence_failed".into());
                    }
                    match exited(&fd, 1500) {
                        Ok(true) => {
                            record.outcome = "exited".into();
                            record.exit_confirmed = true;
                        }
                        _ => {
                            record.outcome = "exit_unconfirmed".into();
                            if record.detail.is_none() {
                                record.detail = Some(
                                    match request.action {
                                        ProcessTerminationAction::Terminate => {
                                            "sigterm_acknowledged_exit_not_observed"
                                        }
                                        ProcessTerminationAction::Kill => {
                                            "sigkill_acknowledged_exit_not_observed"
                                        }
                                    }
                                    .into(),
                                );
                            }
                        }
                    }
                }
            }
        }
        record.updated_unix_ms = now_ms();
        *records.last_mut().ok_or("response_record_unavailable")? = record.clone();
        if store_protected_json(&self.path, records, MAX_BYTES, self.uid).is_err() {
            record.detail = Some("outcome_persistence_failed_check_host_locally".into());
            *records.last_mut().ok_or("response_record_unavailable")? = record.clone();
        }
        Ok(ProcessResponse {
            protocol_version: PROTOCOL_VERSION,
            enabled: self.enabled,
            preview: None,
            record: Some(record),
            history: Vec::new(),
        })
    }
}
