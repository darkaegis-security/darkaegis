//! In-process authority for one verified SSH child and one execution epoch.
use super::*;

/// Opaque, non-serializable permission for a single network-chain payload.
/// The caller must first verify the unapproved image, PID-1 activation, policy
/// opt-in and completed causal chain. It cannot be supplied through IPC.
pub struct SshPayloadScope {
    target: ProcessResponseTarget,
    target_fd: OwnedFd,
    epoch: String,
    image: (u64, u64),
    main: ProcessResponseTarget,
    main_fd: OwnedFd,
    main_epoch: String,
    main_image: (u64, u64),
    group: String,
    group_identity: (u64, u64),
}

fn unified_group(pid: u32) -> Result<String, String> {
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| "ssh_payload_cgroup_unavailable".to_owned())?
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "ssh_payload_unified_cgroup_required".into())
}
fn group_identity(group: &str) -> Result<(u64, u64), String> {
    let info = fs::symlink_metadata(format!("/sys/fs/cgroup{group}"))
        .map_err(|_| "ssh_payload_cgroup_unavailable")?;
    if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
        return Err("ssh_payload_cgroup_untrusted".into());
    }
    Ok((info.dev(), info.ino()))
}
fn parent(pid: u32) -> Result<u32, String> {
    stat_fields(pid)?
        .get(1)
        .and_then(|value| value.parse().ok())
        .filter(|pid| *pid > 1)
        .ok_or_else(|| "ssh_payload_ancestry_unavailable".into())
}
fn main_image(pid: u32) -> Result<(u64, u64), String> {
    let image =
        fs::metadata(format!("/proc/{pid}/exe")).map_err(|_| "ssh_main_image_unavailable")?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| "ssh_main_identity_unavailable")?;
    let root = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        == Some("0");
    if !root || !trusted_image_matches(&image, &["/usr/sbin/sshd", "/usr/bin/sshd"]) {
        return Err("ssh_main_executable_untrusted".into());
    }
    Ok((image.dev(), image.ino()))
}

impl SshPayloadScope {
    /// Bind an internally verified network-chain subject to its live SSH anchor.
    /// Other response classes, legacy identities and the service main are refused.
    pub fn verified_network_payload(
        rule: &str,
        permission: &darkaegis_common::config::WorkloadAuditConfig,
        record: &darkaegis_protocol::WorkloadAuditRecord,
        group: &str,
        inode: u64,
        main: ProcessResponseTarget,
        epoch: u64,
    ) -> Result<Self, String> {
        let unit = permission.service_unit.as_str();
        let target = ProcessResponseTarget {
            boot_session_id: record.boot_session_id.clone(),
            pid: record.process.pid,
            generation_domain: record.process.generation_domain,
            start_time_monotonic_ns: record
                .process
                .start_time_monotonic_ns
                .ok_or("ssh_payload_scope_invalid")?,
        };
        if !permission.allow_ssh_payload_response
            || permission.mode != darkaegis_common::config::WorkloadAuditMode::Audit
            || record.outcome != "violation"
            || record.policy_version == 0
            || record.policy_version != permission.policy_version
            || record.service_unit != unit
            || record.exception_reason.is_some()
            || record.invocation_id.len() != 32
            || !record.invocation_id.bytes().all(|b| b.is_ascii_hexdigit())
            || !record.invocation_id.bytes().any(|b| b != b'0')
            || rule != darkaegis_protocol::BEHAVIOR_NETWORK_EXECUTION
            || unit.len() > 128
            || !darkaegis_common::config::ssh_payload_service_unit(unit)
            || !darkaegis_common::config::workload_service_cgroup(unit, group)
            || main.pid == target.pid
            || main.pid < 2
            || target.pid < 2
            || epoch == 0
            || inode == 0
            || main.generation_domain.is_legacy()
            || target.generation_domain.is_legacy()
            || main.generation_domain != target.generation_domain
            || main.boot_session_id != target.boot_session_id
        {
            return Err("ssh_payload_scope_invalid".into());
        }
        let target_fd = open_pidfd(target.pid)?;
        let main_fd = open_pidfd(main.pid)?;
        let image = fs::metadata(format!("/proc/{}/exe", target.pid))
            .map_err(|_| "ssh_payload_image_unavailable")?;
        let main_epoch =
            execution_epoch(&main, main_fd.as_fd())?.ok_or("exact_process_identity_required")?;
        let group_identity = group_identity(group)?;
        if group_identity.1 != inode {
            return Err("ssh_payload_cgroup_changed".into());
        }
        let scope = Self {
            main_image: main_image(main.pid)?,
            main,
            main_fd,
            main_epoch,
            target,
            target_fd,
            epoch: epoch.to_string(),
            image: (image.dev(), image.ino()),
            group: group.into(),
            group_identity,
        };
        scope.recheck()?;
        Ok(scope)
    }
    pub(super) fn target(&self) -> &ProcessResponseTarget {
        &self.target
    }
    pub(super) fn epoch(&self) -> &str {
        &self.epoch
    }
    pub(super) fn check_groups(&self, pid: u32, groups: &str) -> Result<(), String> {
        if pid != self.target.pid
            || !groups
                .lines()
                .any(|line| line.strip_prefix("0::") == Some(self.group.as_str()))
        {
            return Err("ssh_payload_scope_changed".into());
        }
        self.recheck()
    }
    pub(super) fn recheck(&self) -> Result<(), String> {
        if exited(&self.main_fd, 0)?
            || exited(&self.target_fd, 0)?
            || target_for_pid(self.main.pid)? != self.main
            || target_for_pid(self.target.pid)? != self.target
            || execution_epoch(&self.main, self.main_fd.as_fd())?.as_deref()
                != Some(self.main_epoch.as_str())
            || execution_epoch(&self.target, self.target_fd.as_fd())?.as_deref()
                != Some(self.epoch.as_str())
            || main_image(self.main.pid)? != self.main_image
            || unified_group(self.main.pid)? != self.group
            || unified_group(self.target.pid)? != self.group
            || group_identity(&self.group)? != self.group_identity
        {
            return Err("ssh_payload_scope_changed".into());
        }
        let image = fs::metadata(format!("/proc/{}/exe", self.target.pid))
            .map_err(|_| "ssh_payload_image_unavailable")?;
        if (image.dev(), image.ino()) != self.image {
            return Err("ssh_payload_image_changed".into());
        }
        let mut pid = self.target.pid;
        let mut chain = Vec::new();
        let mut held = Vec::new();
        for _ in 0..16 {
            if pid == self.main.pid {
                break;
            }
            if chain
                .iter()
                .any(|(old, _): &(ProcessResponseTarget, u32)| old.pid == pid)
            {
                return Err("ssh_payload_ancestry_changed".into());
            }
            let fd = open_pidfd(pid)?;
            let current = target_for_pid(pid)?;
            if exited(&fd, 0)?
                || current.generation_domain != self.target.generation_domain
                || current.boot_session_id != self.target.boot_session_id
                || unified_group(pid)? != self.group
            {
                return Err("ssh_payload_ancestry_changed".into());
            }
            let next = parent(pid)?;
            chain.push((current, next));
            held.push(fd);
            pid = next;
        }
        if pid != self.main.pid {
            return Err("ssh_payload_ancestry_limit".into());
        }
        for ((current, next), fd) in chain.iter().zip(&held) {
            if exited(fd, 0)?
                || target_for_pid(current.pid)? != *current
                || parent(current.pid)? != *next
                || unified_group(current.pid)? != self.group
            {
                return Err("ssh_payload_ancestry_changed".into());
            }
        }
        if target_for_pid(self.main.pid)? != self.main
            || exited(&self.main_fd, 0)?
            || main_image(self.main.pid)? != self.main_image
            || unified_group(self.main.pid)? != self.group
            || group_identity(&self.group)? != self.group_identity
            || execution_epoch(&self.main, self.main_fd.as_fd())?.as_deref()
                != Some(self.main_epoch.as_str())
            || target_for_pid(self.target.pid)? != self.target
            || unified_group(self.target.pid)? != self.group
            || execution_epoch(&self.target, self.target_fd.as_fd())?.as_deref()
                != Some(self.epoch.as_str())
        {
            return Err("ssh_payload_scope_changed".into());
        }
        Ok(())
    }
}
