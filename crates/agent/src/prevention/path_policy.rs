//! Exact resolved-path exceptions checked on the kernel's open execution descriptor.
use darkaegis_common::config::ExecutionPathApprovals;
use darkaegis_events::ExecutionPathApproval;
use darkaegis_response::{ExecutionDecision, ExecutionDisposition};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub(super) fn descriptor_path(file: &File) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .ok()
        .filter(|p| p.is_absolute())
}

pub(super) fn evaluate<'a>(
    pins: &'a ExecutionPathApprovals,
    before: Option<&Path>,
    after: Option<&Path>,
    now_ms: u64,
    decision: &mut ExecutionDecision,
) -> Option<&'a ExecutionPathApproval> {
    if pins.is_empty() {
        return None;
    }
    let lookup = |p: &Path| p.to_str().and_then(|s| pins.get(s));
    let approval = before.and_then(lookup).or_else(|| after.and_then(lookup));
    if before.is_none() || after.is_none() || before != after {
        // An ambiguous descriptor name cannot authorize an exception or rule out a pinned path.
        decision.disposition = ExecutionDisposition::WouldBlock;
        decision.reason = "execution_path_unverified";
        return approval;
    }
    let pin = approval?;
    let reason = match decision.sha256.as_deref() {
        None => "pinned_digest_unverified",
        Some(hash) if hash != pin.sha256 => "pinned_digest_changed",
        Some(_) if now_ms == 0 || now_ms >= pin.expires_unix_ms => "path_approval_expired",
        Some(_) => "allowed_by_path_exception",
    };
    decision.disposition = if reason == "allowed_by_path_exception" {
        ExecutionDisposition::Allowed
    } else {
        ExecutionDisposition::WouldBlock
    };
    decision.reason = reason;
    Some(pin)
}

/// Only host-administered, non-symlink directory entries on a marked mount
/// can be pinned. fanotify reports the resolved object, not the caller's spelling.
pub(super) fn validate_scope(
    pins: &ExecutionPathApprovals,
    mounts: &[PathBuf],
) -> Result<(), String> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use std::os::unix::fs::MetadataExt;
    fn mount_id(path: &Path) -> Result<String, String> {
        let fd = open(
            path,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("cannot open path approval scope: {e}"))?;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
            .map_err(|e| e.to_string())?;
        info.lines()
            .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
            .map(str::to_owned)
            .ok_or_else(|| "execution mount ID unavailable".to_owned())
    }
    for name in pins.keys() {
        let path = Path::new(name);
        let parent = path
            .parent()
            .ok_or("approval requires an absolute file path")?;
        for dir in parent.ancestors() {
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot check approval directory {dir:?}: {e}"))?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(format!(
                    "approval directory must be root-owned, non-symlink and protected from other writers: {dir:?}"
                ));
            }
        }
        let scope = mounts
            .iter()
            .filter(|m| path.starts_with(m))
            .max_by_key(|m| m.components().count())
            .ok_or("approval outside protected execution mounts")?;
        let marked = mount_id(scope)?;
        if mount_id(parent)? != marked {
            return Err("approval directory is on an unmarked nested mount".into());
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && mount_id(path)? == marked => {}
            Ok(_) => return Err("approval requires a regular file on its protected mount".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot check approved path: {e}")),
        }
    }
    Ok(())
}
