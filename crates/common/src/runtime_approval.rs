//! Explicit local runtime reapproval. Observed hashes never approve themselves.
use crate::{
    config::{Config, behavior_policy_sha256},
    runtime_image::HeldRuntimeImage,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, String>;
const MAX_CONFIG: u64 = 8 * 1024 * 1024;
fn sha(body: &[u8]) -> String {
    Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn kind(value: &str) -> Result<&str> {
    match value {
        "shell" | "python" => Ok(value),
        _ => Err("runtime must be shell or python".into()),
    }
}

/// Fresh local review, bound to a configuration document and exact file object.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeReview {
    /// Version of the review contract.
    pub schema_version: u32,
    /// Configuration selected by this review.
    pub config_path: PathBuf,
    /// Raw configuration revision; unrelated edits invalidate the review.
    pub config_sha256: String,
    /// Explicit configured grammar.
    pub runtime: String,
    /// Configured path, including an intentionally selected alias.
    pub configured_path: PathBuf,
    /// Resolved held image at review time.
    pub resolved_path: PathBuf,
    /// Existing independent approval.
    pub approved_sha256: String,
    /// Observed bytes, not an approval or authenticated package assertion.
    pub observed_sha256: String,
    /// Exact object/metadata, encoded without numeric precision loss.
    pub object: Value,
    /// Review time; no claim of continued capture.
    pub reviewed_unix_ms: u64,
    /// Optional labels from the local installed database, not authenticated provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_record: Option<crate::runtime_package::PackageRecord>,
}
fn identity(image: &HeldRuntimeImage) -> Result<Value> {
    let m = image.metadata().map_err(|e| e.to_string())?;
    Ok(
        json!({"device":m.dev().to_string(),"inode":m.ino().to_string(),"bytes":m.len().to_string(),
        "mtime":m.mtime().to_string(),"mtime_ns":m.mtime_nsec().to_string(),"ctime":m.ctime().to_string(),
        "ctime_ns":m.ctime_nsec().to_string(),"mode":m.mode(),"uid":m.uid(),"gid":m.gid()}),
    )
}
fn parents(path: &Path, uid: u32) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err("protected path must be absolute and normalized".into());
    }
    let mut current = PathBuf::from("/");
    for part in path.parent().ok_or("path requires a parent")?.components() {
        if let Component::Normal(part) = part {
            current.push(part);
        }
        let m = fs::symlink_metadata(&current).map_err(|_| "protected directory unavailable")?;
        let sticky_root = m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || ![0, uid].contains(&m.uid())
            || m.mode() & 0o022 != 0 && !sticky_root
        {
            return Err("untrusted protected directory".into());
        }
    }
    Ok(())
}
fn read(path: &Path, uid: u32, maximum: u64) -> Result<Vec<u8>> {
    parents(path, uid)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || ![0, uid].contains(&m.uid()) || m.mode() & 0o022 != 0 || m.len() > maximum {
        return Err("unprotected or oversized approval file".into());
    }
    let mut body = vec![];
    file.take(maximum + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > maximum {
        return Err("approval input exceeds limit".into());
    }
    Ok(body)
}
fn config(path: &Path, uid: u32) -> Result<(Vec<u8>, Config)> {
    let raw = read(path, uid, MAX_CONFIG)?;
    let value: Config =
        toml::from_str(std::str::from_utf8(&raw).map_err(|_| "configuration is not UTF-8")?)
            .map_err(|e| e.to_string())?;
    value.validate().map_err(|e| e.to_string())?;
    Ok((raw, value))
}
/// Review exactly one configured runtime locally.
pub fn review(path: &Path, runtime: &str, uid: u32) -> Result<RuntimeReview> {
    kind(runtime)?;
    let (raw, config) = config(path, uid)?;
    let source = &config.telemetry.interpreter_evidence;
    let (selected, expected) = if runtime == "shell" {
        (&source.shell_executable, &source.shell_sha256)
    } else {
        (&source.python_executable, &source.python_sha256)
    };
    let selected = selected
        .as_ref()
        .ok_or("runtime has no configured selection")?;
    let expected = expected
        .as_ref()
        .ok_or("runtime has no configured digest")?;
    let image = HeldRuntimeImage::open(selected, uid).map_err(|e| e.to_string())?;
    image.path_current().map_err(|e| e.to_string())?;
    Ok(RuntimeReview {
        schema_version: 1,
        config_path: path.into(),
        config_sha256: sha(&raw),
        runtime: runtime.into(),
        configured_path: selected.clone(),
        resolved_path: image.path().into(),
        approved_sha256: expected.clone(),
        observed_sha256: image.sha256(),
        object: identity(&image)?,
        reviewed_unix_ms: now(),
        package_record: None,
    })
}
/// Save an owner-only review without overwriting another review or following links.
pub fn save_review(path: &Path, review: &RuntimeReview, uid: u32) -> Result<()> {
    parents(path, uid)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(&serde_json::to_vec_pretty(review).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
/// Read a bounded protected review; command arguments separately select the config.
pub fn load_review(path: &Path, uid: u32) -> Result<RuntimeReview> {
    serde_json::from_slice(&read(path, uid, 32 * 1024)?).map_err(|e| e.to_string())
}

/// Validate selected pins for an authorized configuration transaction. This
/// checks explicit expected bytes, not the authenticity of their supplier.
pub fn selection_checks(config: &Config, uid: u32) -> Vec<Value> {
    let source = &config.telemetry.interpreter_evidence;
    [("shell",&source.shell_executable,&source.shell_sha256),("python",&source.python_executable,&source.python_sha256)]
        .into_iter().filter_map(|(kind,path,expected)|{
            let (Some(path),Some(expected))=(path,expected)else{return None};
            Some(match HeldRuntimeImage::open(path,uid){
                Ok(image)=>{
                    let current=image.path_current().map_err(|e|e.to_string()).and_then(|()|identity(&image));
                    match current{
                        Ok(object)=>json!({"kind":kind,"path":path,"expected_sha256":expected,"observed_sha256":image.sha256(),
                            "verified":image.sha256()==*expected,"object":object}),
                        Err(error)=>json!({"kind":kind,"path":path,"verified":false,"error":error}),
                    }
                },
                Err(error)=>json!({"kind":kind,"path":path,"verified":false,"error":error.to_string()}),
            })
        }).collect()
}

struct Replacement {
    path: PathBuf,
    before: Vec<u8>,
    after: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
}
fn replacement(path: PathBuf, before: Vec<u8>, after: Vec<u8>) -> Result<Replacement> {
    let m = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
    Ok(Replacement {
        path,
        before,
        after,
        mode: m.mode() & 0o777,
        uid: m.uid(),
        gid: m.gid(),
    })
}
fn replace(value: &Replacement, body: &[u8]) -> Result<()> {
    let temporary = value.path.with_file_name(format!(
        ".runtime-approval-{}-{}",
        std::process::id(),
        now()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        file.write_all(body).map_err(|e| e.to_string())?;
        file.set_permissions(fs::Permissions::from_mode(value.mode))
            .map_err(|e| e.to_string())?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if (m.uid(), m.gid()) != (value.uid, value.gid) {
            std::os::unix::fs::chown(&temporary, Some(value.uid), Some(value.gid))
                .map_err(|_| "cannot preserve approval file ownership")?;
        }
        file.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&temporary, &value.path).map_err(|e| e.to_string())?;
        fs::File::open(value.path.parent().ok_or("file parent")?)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())
    })();
    let _ = fs::remove_file(temporary);
    result
}

/// Apply only an independently supplied digest to a fresh reviewed object.
/// The callback can restart/verify the local service; failure restores every
/// changed file. A no-restart caller must report pending restart explicitly.
pub fn approve<B: FnOnce() -> Result<()>, F: FnOnce() -> Result<()>>(
    path: &Path,
    reviewed: &RuntimeReview,
    reference_sha256: &str,
    reason: &str,
    uid: u32,
    audit_root: &Path,
    before_commit: B,
    verify: F,
) -> Result<Value> {
    if !valid_hash(reference_sha256)
        || reason.trim().is_empty()
        || reason.len() > 500
        || reason.chars().any(char::is_control)
    {
        return Err("approval requires an independent lowercase SHA-256 and a printable reason of 1–500 bytes".into());
    }
    if reviewed.schema_version != 1
        || reviewed.config_path != path
        || reviewed.observed_sha256 != reference_sha256
    {
        return Err("approval reference does not match the selected review".into());
    }
    if reviewed.approved_sha256 == reference_sha256 {
        return Err("runtime already matches its approved digest; no reapproval required".into());
    }
    parents(&audit_root.join("receipt"), uid)?;
    let audit_metadata = fs::symlink_metadata(audit_root).map_err(|e| e.to_string())?;
    if !audit_metadata.is_dir()
        || audit_metadata.file_type().is_symlink()
        || audit_metadata.uid() != uid
        || audit_metadata.mode() & 0o077 != 0
    {
        return Err("runtime approval audit directory must be owner-only".into());
    }
    let lock_path = path.with_file_name(".configuration.lock");
    parents(&lock_path, uid)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| e.to_string())?;
    let m = lock.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err("configuration lock is untrusted".into());
    }
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "another configuration change is running")?;
    let pending = path.with_file_name(".runtime-approval-active.json");
    if pending.try_exists().map_err(|e| e.to_string())? {
        return Err("unfinished runtime approval; use dactl runtime recover".into());
    }
    let fresh = review(path, &reviewed.runtime, uid)?;
    if fresh.config_sha256 != reviewed.config_sha256
        || fresh.object != reviewed.object
        || fresh.configured_path != reviewed.configured_path
        || fresh.resolved_path != reviewed.resolved_path
        || fresh.observed_sha256 != reference_sha256
        || fresh.approved_sha256 != reviewed.approved_sha256
    {
        return Err("configuration or runtime changed since review; review again".into());
    }
    let (raw, old) = config(path, uid)?;
    let mut new = old.clone();
    if fresh.runtime == "shell" {
        new.telemetry.interpreter_evidence.shell_sha256 = Some(reference_sha256.into());
    } else {
        new.telemetry.interpreter_evidence.python_sha256 = Some(reference_sha256.into());
    }
    new.validate().map_err(|e| e.to_string())?;
    let mut document: toml::Value =
        toml::from_str(std::str::from_utf8(&raw).map_err(|_| "configuration encoding")?)
            .map_err(|e| e.to_string())?;
    let digest_key = format!("{}_sha256", fresh.runtime);
    document["telemetry"]["interpreter_evidence"][digest_key.as_str()] =
        toml::Value::String(reference_sha256.into());
    let updated = toml::to_string_pretty(&document)
        .map_err(|e| e.to_string())?
        .into_bytes();
    let mut changes = vec![];
    let mut configurations = vec![(old.clone(), new.clone())];
    for id in old.prevention.workload_profiles.keys() {
        configurations.push((
            old.scoped_workload(id).ok_or("old profile missing")?,
            new.scoped_workload(id).ok_or("new profile missing")?,
        ));
    }
    for (before, after) in configurations {
        let prior = behavior_policy_sha256(&before).map_err(|e| e.to_string())?;
        let next = behavior_policy_sha256(&after).map_err(|e| e.to_string())?;
        let mode_path = &before.prevention.behavior_response.mode_state_path;
        if prior == next || !mode_path.try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        let body = read(mode_path, uid, 16 * 1024)?;
        let mut saved: Value =
            serde_json::from_slice(&body).map_err(|_| "behavior mode state invalid")?;
        let configured = serde_json::to_value(before.prevention.behavior_response.mode)
            .map_err(|e| e.to_string())?;
        if saved["schema_version"] != 1
            || saved["kind"] != "darkaegis_behavior_mode"
            || saved["policy_sha256"] != prior
            || saved["configured_mode"] != configured
            || !matches!(saved["mode"].as_str(), Some("off" | "audit" | "enforce"))
        {
            return Err("affected behavior mode cannot be safely preserved".into());
        }
        saved["mode_generation"] = json!(
            saved["mode_generation"]
                .as_u64()
                .ok_or("mode revision missing")?
                .checked_add(1)
                .ok_or("mode revision exhausted")?
        );
        saved["policy_sha256"] = json!(next);
        saved["changed_unix_ms"] = json!(now());
        changes.push(replacement(
            mode_path.clone(),
            body,
            serde_json::to_vec(&saved).map_err(|e| e.to_string())?,
        )?);
    }
    changes.push(replacement(path.into(), raw, updated)?);
    let id = format!("{}-{}", now(), std::process::id());
    let audit = audit_root.join(format!("{id}.json"));
    let mut receipt = json!({"schema_version":1,"kind":"darkaegis_runtime_approval","id":id,"uid":uid,"reason":reason,
        "review":fresh,"reference_sha256":reference_sha256,"reference_kind":"operator_supplied_independent_digest",
        "package_authentication":"not asserted by this command","status":"prepared",
        "changes":changes.iter().map(|c|json!({"path":c.path,"before_sha256":sha(&c.before),"after_sha256":sha(&c.after)})).collect::<Vec<_>>()});
    let audit_bytes = serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&audit)
        .map_err(|e| e.to_string())?;
    file.write_all(&audit_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())?;
    drop(file);
    fs::File::open(audit_root)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    fs::File::open(audit_root.parent().ok_or("audit parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    // A crash between mode/config commits must have a protected recovery path.
    // Keep full backups only while the transaction is unfinished.
    let transaction = json!({"schema_version":1,"kind":"darkaegis_runtime_approval_pending","config_path":path,"audit":audit,
        "changes":changes.iter().map(|c|Ok(json!({"path":c.path,"before":std::str::from_utf8(&c.before).map_err(|_|"backup encoding")?,
            "after_sha256":sha(&c.after),"mode":c.mode,"uid":c.uid,"gid":c.gid}))).collect::<Result<Vec<_>>>()?});
    let mut pending_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&pending)
        .map_err(|e| e.to_string())?;
    pending_file
        .write_all(&serde_json::to_vec(&transaction).map_err(|e| e.to_string())?)
        .and_then(|()| pending_file.sync_all())
        .map_err(|e| e.to_string())?;
    fs::File::open(path.parent().ok_or("config parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    let result: Result<()> = (|| {
        let image =
            HeldRuntimeImage::open(&reviewed.configured_path, uid).map_err(|e| e.to_string())?;
        if identity(&image)? != reviewed.object || image.sha256() != reference_sha256 {
            return Err("runtime changed before approval".into());
        }
        image.path_current().map_err(|e| e.to_string())?;
        before_commit()?;
        image.path_current().map_err(|e| e.to_string())?;
        if fs::canonicalize(&reviewed.configured_path).map_err(|_| "runtime alias changed")?
            != reviewed.resolved_path
        {
            return Err("runtime alias changed before approval".into());
        }
        for change in &changes {
            if read(&change.path, uid, MAX_CONFIG)? != change.before {
                return Err("configuration state changed before commit".into());
            }
            replace(change, &change.after)?;
        }
        verify()?;
        Ok(())
    })();
    if let Err(error) = result {
        let mut failures = vec![];
        for change in changes.iter().rev() {
            match read(&change.path, uid, MAX_CONFIG) {
                Ok(body) if body == change.before => {}
                Ok(body) if body == change.after => {
                    if replace(change, &change.before).is_err() {
                        failures.push(change.path.clone());
                    }
                }
                _ => failures.push(change.path.clone()),
            }
        }
        receipt["status"] = json!(if failures.is_empty() {
            "rolled_back"
        } else {
            "rollback_failed"
        });
        receipt["error"] = json!(error);
        receipt["rollback_failures"] = json!(failures);
        let saved = fs::read(&audit).map_err(|e| e.to_string())?;
        replace(
            &replacement(audit.clone(), saved, vec![])?,
            &serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?,
        )?;
        if failures.is_empty() {
            fs::remove_file(&pending).map_err(|e| e.to_string())?;
            fs::File::open(path.parent().ok_or("config parent")?)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        return Err(format!(
            "runtime approval failed; audit {}",
            audit.display()
        ));
    }
    receipt["status"] = json!("applied");
    receipt["completed_unix_ms"] = json!(now());
    let saved = fs::read(&audit).map_err(|e| e.to_string())?;
    replace(
        &replacement(audit.clone(), saved, vec![])?,
        &serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?,
    )?;
    fs::remove_file(pending).map_err(|e| e.to_string())?;
    fs::File::open(path.parent().ok_or("config parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    receipt["audit_path"] = json!(audit);
    Ok(receipt)
}

/// Recover a interrupted owner-authorized approval without replacing later
/// operator edits. Recovery restores files, never replays a response action.
pub fn recover(path: &Path, uid: u32) -> Result<Value> {
    let lock_path = path.with_file_name(".configuration.lock");
    parents(&lock_path, uid)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| e.to_string())?;
    let m = lock.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err("configuration recovery lock unavailable".into());
    }
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "configuration recovery lock unavailable")?;
    let pending = path.with_file_name(".runtime-approval-active.json");
    let transaction: Value = serde_json::from_slice(&read(&pending, uid, 3 * MAX_CONFIG)?)
        .map_err(|_| "invalid approval recovery data")?;
    if transaction["schema_version"] != 1
        || transaction["kind"] != "darkaegis_runtime_approval_pending"
        || transaction["config_path"] != json!(path)
    {
        return Err("approval recovery scope mismatch".into());
    }
    let entries = transaction["changes"]
        .as_array()
        .filter(|e| !e.is_empty() && e.len() <= 9)
        .ok_or("invalid recovery count")?;
    let audit = PathBuf::from(
        transaction["audit"]
            .as_str()
            .ok_or("approval audit missing")?,
    );
    let audit_body = read(&audit, uid, 64 * 1024)?;
    let mut receipt: Value =
        serde_json::from_slice(&audit_body).map_err(|_| "invalid approval audit")?;
    let mut changes = vec![];
    for entry in entries {
        let target = PathBuf::from(entry["path"].as_str().ok_or("recovery path missing")?);
        let before = entry["before"]
            .as_str()
            .ok_or("recovery backup missing")?
            .as_bytes()
            .to_vec();
        let current = read(&target, uid, MAX_CONFIG)?;
        if current != before && json!(sha(&current)) != entry["after_sha256"] {
            return Err(
                "later configuration edit prevents recovery; inspect the protected transaction"
                    .into(),
            );
        }
        let mut change = replacement(target, before, current)?;
        change.mode = u32::try_from(entry["mode"].as_u64().ok_or("recovery permissions")?)
            .map_err(|_| "recovery permissions")?;
        change.uid = u32::try_from(entry["uid"].as_u64().ok_or("recovery owner")?)
            .map_err(|_| "recovery owner")?;
        change.gid = u32::try_from(entry["gid"].as_u64().ok_or("recovery group")?)
            .map_err(|_| "recovery group")?;
        changes.push(change);
    }
    if receipt["status"] == "applied" {
        for (entry, change) in entries.iter().zip(&changes) {
            if json!(sha(&change.after)) != entry["after_sha256"] {
                return Err("completed approval changed before cleanup".into());
            }
        }
    } else {
        for change in changes.iter().rev() {
            replace(change, &change.before)?;
        }
        receipt["status"] = json!("recovered");
        receipt["recovered_unix_ms"] = json!(now());
        replace(
            &replacement(audit.clone(), audit_body, vec![])?,
            &serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?,
        )?;
    }
    fs::remove_file(pending).map_err(|e| e.to_string())?;
    fs::File::open(path.parent().ok_or("config parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(json!({"status":receipt["status"],"audit_path":audit,"restart_required":true}))
}

/// On restart, incomplete multi-file approval cannot advertise interpreter
/// response coverage. A fully committed approval may attach while its caller
/// verifies startup and finishes the audit receipt.
pub fn incomplete_transaction(path: &Path, uid: u32) -> Result<bool> {
    let pending = path.with_file_name(".runtime-approval-active.json");
    if !pending.try_exists().map_err(|e| e.to_string())? {
        return Ok(false);
    }
    let value: Value = serde_json::from_slice(&read(&pending, uid, 3 * MAX_CONFIG)?)
        .map_err(|_| "invalid runtime approval transaction")?;
    if value["schema_version"] != 1
        || value["kind"] != "darkaegis_runtime_approval_pending"
        || value["config_path"] != json!(path)
    {
        return Err("runtime approval transaction scope mismatch".into());
    }
    let entries = value["changes"]
        .as_array()
        .filter(|e| !e.is_empty() && e.len() <= 9)
        .ok_or("invalid runtime approval transaction")?;
    for entry in entries {
        let target = Path::new(
            entry["path"]
                .as_str()
                .ok_or("approval transaction path missing")?,
        );
        if json!(sha(&read(target, uid, MAX_CONFIG)?)) != entry["after_sha256"] {
            return Ok(true);
        }
    }
    Ok(false)
}
