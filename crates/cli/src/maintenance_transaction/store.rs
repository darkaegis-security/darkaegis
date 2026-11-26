//! Bounded immutable local receipts. No automatic deletion of original evidence.
use super::*;
use std::os::unix::fs::DirBuilderExt;

pub(super) fn directory(path: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("transaction_directory_creation_refused".into()),
    }
    package::protected_directory(path).map_err(|e| e.to_string())?;
    let m = fs::symlink_metadata(path).map_err(|_| "transaction_directory_unavailable")?;
    if m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err("transaction_directory_must_be_root_private".into());
    }
    Ok(())
}
pub(super) fn lock() -> Result<File, String> {
    let root = Path::new(ROOT);
    directory(root)?;
    for name in ["runs", "records"] {
        directory(&root.join(name))?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(root.join("lock"))
        .map_err(|_| "transaction_lock_unavailable")?;
    let m = lock
        .metadata()
        .map_err(|_| "transaction_lock_unavailable")?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err("transaction_lock_unprotected".into());
    }
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "Another local maintenance transaction is active.")?;
    Ok(lock)
}
fn entries(path: &Path) -> Result<Vec<PathBuf>, String> {
    package::protected_directory(path).map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    for e in fs::read_dir(path).map_err(|_| "transaction_store_unavailable")? {
        let e = e.map_err(|_| "transaction_store_unavailable")?;
        if result.len() >= 32 {
            return Err("transaction_store_limit; retain/archive completed records explicitly before another run".into());
        }
        result.push(e.path());
    }
    result.sort();
    Ok(result)
}
pub(super) fn ready() -> Result<(), String> {
    for p in entries(&Path::new(ROOT).join("runs"))? {
        package::protected_directory(&p).map_err(|e| e.to_string())?;
        if p.join("approval.json")
            .try_exists()
            .map_err(|_| "approval_read_failed")?
            && !p
                .join("record.json")
                .try_exists()
                .map_err(|_| "record_read_failed")?
            && !p
                .join("acknowledged.json")
                .try_exists()
                .map_err(|_| "acknowledgement_read_failed")?
        {
            return Err(format!(
                "Unfinished approval {}. Inspect the saved evidence and updater before maintenance acknowledge --id ID; no automatic replay.",
                p.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
    }
    if entries(&Path::new(ROOT).join("runs"))?.len() >= 32 {
        return Err("transaction_store_limit".into());
    }
    Ok(())
}
pub(super) fn staged_bytes() -> Result<u64, String> {
    let mut sum = 0u64;
    for dir in entries(&Path::new(ROOT).join("runs"))? {
        let mut count = 0;
        for entry in fs::read_dir(&dir).map_err(|_| "staging_unavailable")? {
            count += 1;
            if count > 32 {
                return Err("staging_entry_bound_exceeded".into());
            }
            let e = entry.map_err(|_| "staging_unavailable")?;
            let m = fs::symlink_metadata(e.path()).map_err(|_| "staging_unavailable")?;
            if m.is_file() {
                sum = sum.checked_add(m.len()).ok_or("staging_budget_exceeded")?;
            } else if e.file_name() != "gate" {
                return Err("unexpected_staging_entry; inspect prior preparation".into());
            }
        }
    }
    Ok(sum)
}
fn report(r: &MaintenanceTransaction) -> String {
    let a = r.assess();
    let mut s = format!(
        "# DarkAegis maintenance transaction\n\nTransaction: `{}`  \nPlan: `{}`  \nUpdater: `{}`  \nApproval: UID {}, GID {}, local PID {}  \nExact updater: PID {}, birth {}, boot `{}`  \nOutcome: {:?}, wait status {:?}  \nQualified original findings: {}  \nBoundary: `{}`\n\n{}\n\n",
        r.id,
        r.plan_id,
        r.manager.kind.executable(),
        r.approver.uid,
        r.approver.gid,
        r.approver.pid,
        r.actor.pid,
        r.actor.start_time_monotonic_ns,
        r.actor.boot_session_id,
        r.outcome,
        r.exit_status,
        a.members.len(),
        a.boundary.unwrap_or("selected_changes_only"),
        MAINTENANCE_LIMIT
    );
    s.push_str(
        "| Target | Independently authenticated package | Subsequent file |\n|---|---|---|\n",
    );
    for (t, c) in r.targets.iter().zip(&r.checks) {
        let matches = c.unavailable.is_none()
            && c.sha256.as_ref() == Some(&t.expected_sha256)
            && c.object.as_ref().is_some_and(|o| {
                o.bytes == t.expected.bytes
                    && o.mode == t.expected.mode
                    && o.uid == t.expected.uid
                    && o.gid == t.expected.gid
            });
        s.push_str(&format!(
            "| <code>{}</code> | {} {} ({}) | {} |\n",
            t.path
                .escaped_display()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('|', "&#124;"),
            t.reference.package,
            t.reference.version,
            t.reference.architecture,
            if matches {
                "Matches at check time"
            } else {
                "Different or unavailable"
            }
        ));
    }
    s.push_str("\nOriginal findings remain in the agent's normal evidence stores. This receipt changes no severity, review, runtime approval or prevention setting. Missing originals are not reconstructed from this report.\n");
    s
}
pub(super) fn finish(dir: &Path, r: &mut MaintenanceTransaction) -> Result<(), String> {
    // Bounds never qualify a silently truncated subset.
    if serde_json::to_vec_pretty(r)
        .map_err(|_| "record_encoding_failed")?
        .len()
        > MAX_RECORD
    {
        r.scan_limited = true;
        r.observations.clear();
        r.findings.clear();
    }
    if !r.validate() {
        return Err("terminal_evidence_invalid; approval remains pending".into());
    }
    save(&dir.join("record.json"), r)?;
    package::save_receipt(&dir.join("report.md"), report(r).as_bytes())
        .map_err(|e| e.to_string())?;
    save(
        &Path::new(ROOT)
            .join("records")
            .join(format!("{}.json", r.id)),
        r,
    )?;
    // Only authenticated owned staging copies are removed, after terminal
    // evidence is durable. Interrupted/failed preparation snapshots stay visible.
    let spec: WorkerSpec = read_json(&dir.join("prepared.json"))?;
    for archive in &spec.archives {
        if archive.name.contains('/') || !archive.name.starts_with("package-") {
            return Err("staged_archive_name_invalid".into());
        }
        let path = dir.join(&archive.name);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| "staged_archive_unavailable")?;
        if worker::digest(&file, 128 * 1024 * 1024)? != archive.sha256 {
            return Err("Staged archive changed; retained for inspection.".into());
        }
        fs::remove_file(path).map_err(|_| "owned_staging_cleanup_failed")?;
        if let Some(sha) = &archive.signature_sha256 {
            let path = dir.join(format!("{}.sig", archive.name));
            if hash(&package::read_protected(&path, 65536).map_err(|e| e.to_string())?) != *sha {
                return Err("Staged signature changed; retained for inspection.".into());
            }
            fs::remove_file(path).map_err(|_| "owned_staging_cleanup_failed")?;
        }
    }
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "transaction_directory_sync_failed".into())
}
pub(super) fn print(r: &MaintenanceTransaction, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::json!({"transaction":r,"assessment":r.assess()})
        );
    } else {
        println!(
            "{} · {:?} · {} eligible original findings\n{}\n{}",
            r.id,
            r.outcome,
            r.assess().members.len(),
            r.assess()
                .boundary
                .unwrap_or("Selected observed changes match the explicit approval."),
            MAINTENANCE_LIMIT
        );
    }
}
pub(super) fn list(json: bool) -> Result<(), String> {
    let root = Path::new(ROOT);
    let runs = root.join("runs");
    let dirs = if !root
        .try_exists()
        .map_err(|_| "transaction_store_unavailable")?
    {
        vec![]
    } else {
        package::protected_directory(root).map_err(|e| e.to_string())?;
        if runs
            .try_exists()
            .map_err(|_| "transaction_store_unavailable")?
        {
            entries(&runs)?
        } else {
            vec![]
        }
    };
    let mut rows = Vec::new();
    for dir in dirs {
        let terminal = dir
            .join("record.json")
            .try_exists()
            .map_err(|_| "record_read_failed")?;
        if !terminal
            && !dir
                .join("approval.json")
                .try_exists()
                .map_err(|_| "approval_read_failed")?
        {
            rows.push(serde_json::json!({"id":dir.file_name().and_then(|v|v.to_str()),"state":"preparation_incomplete"}));
            continue;
        }
        let r: MaintenanceTransaction = read_json(&dir.join(if terminal {
            "record.json"
        } else {
            "approval.json"
        }))?;
        if !r.validate() {
            return Err("invalid_transaction_record".into());
        }
        rows.push(serde_json::json!({"id":r.id,"plan":r.plan_id,"state":if terminal{"terminal"}else{"completion_unknown"},"outcome":r.outcome,"members":if terminal{r.assess().members.len()}else{0},"acknowledged":dir.join("acknowledged.json").try_exists().map_err(|_|"acknowledgement_read_failed")?}));
    }
    if json {
        println!("{}", serde_json::json!({"transactions":rows}));
    } else {
        for r in rows {
            println!("{r}");
        }
    }
    Ok(())
}
pub(super) fn show(id: &str, json: bool) -> Result<(), String> {
    let dir = Path::new(ROOT).join("runs").join(id);
    let terminal = dir
        .join("record.json")
        .try_exists()
        .map_err(|_| "record_read_failed")?;
    let r: MaintenanceTransaction = read_json(&dir.join(if terminal {
        "record.json"
    } else {
        "approval.json"
    }))?;
    if !r.validate() || r.id != id {
        return Err("invalid_transaction_record".into());
    }
    print(&r, json);
    if !terminal && !json {
        println!(
            "Completion unknown. Check the updater before acknowledging this approval; no execution will be replayed."
        );
    }
    Ok(())
}
pub(super) fn acknowledge(id: &str, json: bool) -> Result<(), String> {
    let _lock = lock()?;
    let dir = Path::new(ROOT).join("runs").join(id);
    let record: MaintenanceTransaction = read_json(&dir.join("approval.json"))?;
    if !record.validate()
        || record.id != id
        || dir
            .join("record.json")
            .try_exists()
            .map_err(|_| "record_read_failed")?
    {
        return Err("Only an unfinished, valid approval may be acknowledged.".into());
    }
    save(
        &dir.join("acknowledged.json"),
        &serde_json::json!({"schema_version":1,"id":id,"acknowledged_unix_ms":now(),"uid":0,"gid":rustix::process::getegid().as_raw(),"pid":std::process::id(),"outcome":"unknown","action":"operator_acknowledged; no retry, completion claim or original evidence change"}),
    )?;
    if json {
        println!(
            "{}",
            serde_json::json!({"id":id,"acknowledged":true,"outcome":"unknown"})
        );
    } else {
        println!(
            "Acknowledged {id}; outcome remains unknown. Evidence and staged archives retained."
        );
    }
    Ok(())
}
