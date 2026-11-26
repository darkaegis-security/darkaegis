//! Explicit native verification and protected local finding receipts. No import API.
use darkaegis_common::maintenance_package as native;
use darkaegis_events::{FilePath, SecurityAlert};
use darkaegis_protocol::*;
mod installation;
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const REFERENCES: &str = "/etc/darkaegis/package-references";
const STORE: &str = "/var/lib/darkaegis/package-evidence";
const CAPACITY: usize = 128;
pub(crate) type Snapshot = PackageEvidenceSnapshot;
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn machine() -> Result<String, String> {
    native::protected_sha256(Path::new("/etc/machine-id")).map_err(|e| e.to_string())
}
fn target(binding: &PackageFindingBinding) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStringExt;
    match &binding.context.path {
        FilePath::UnixBytes { value, .. } => Ok(std::ffi::OsString::from_vec(value.clone()).into()),
        _ => Err("package_target_unsupported".into()),
    }
}
fn entries(path: &Path) -> Result<Vec<PathBuf>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err("package_store_unavailable".into()),
        Ok(_) => {}
    }
    native::protected_directory(path).map_err(|e| e.to_string())?;
    let mut files = vec![];
    for file in fs::read_dir(path)
        .map_err(|_| "package_store_unavailable")?
        .take(CAPACITY * 2 + 5)
    {
        files.push(file.map_err(|_| "package_store_unavailable")?.path());
    }
    if files.len() > CAPACITY * 2 + 4 {
        return Err("package_store_capacity_exceeded".into());
    }
    files.sort();
    Ok(files)
}
fn choices(
    binding: &PackageFindingBinding,
    references: &Path,
) -> Result<Vec<PackageReferenceChoice>, String> {
    let target = target(binding)?;
    let mut result = vec![];
    for path in entries(references)? {
        if path.extension().and_then(|v| v.to_str()) != Some("json") {
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|v| v.to_str())
            .filter(|v| reference_id(v))
            .ok_or("package_reference_id_invalid")?;
        let plan = native::load_plan(&path).map_err(|e| e.to_string())?;
        if plan.target == target {
            result.push(PackageReferenceChoice {
                id: id.into(),
                package: plan.package,
                version: plan.version,
                architecture: plan.architecture,
            });
        }
        if result.len() > 16 {
            return Err("too_many_exact_package_references".into());
        }
    }
    Ok(result)
}
fn snapshot_at(
    alert: &SecurityAlert,
    references: &Path,
    store: &Path,
    machine: &str,
) -> Result<Snapshot, String> {
    let binding =
        PackageFindingBinding::from_alert(alert).ok_or("package_finding_context_unavailable")?;
    let mut reviews = vec![];
    for path in entries(store)? {
        if path.extension().and_then(|v| v.to_str()) != Some("json") {
            continue;
        }
        let bytes = native::read_protected(&path, 65536).map_err(|e| e.to_string())?;
        let receipt: PackageEvidenceReview =
            serde_json::from_slice(&bytes).map_err(|_| "package_receipt_invalid")?;
        if !receipt.validate() {
            return Err("package_receipt_invalid".into());
        }
        if receipt.binding == binding && receipt.machine_id_sha256.as_deref() == Some(machine) {
            reviews.push(receipt);
        }
    }
    reviews.sort_by_key(|r| std::cmp::Reverse(r.reviewed_unix_ms));
    reviews.truncate(8);
    let mut snapshot = Snapshot {
        installation: None,
        references: choices(&binding, references)?,
        binding,
        reviews,
    };
    while serde_json::to_vec(&snapshot)
        .map_err(|_| "package_receipt_encoding")?
        .len()
        > 60000
    {
        if snapshot.reviews.pop().is_none() {
            return Err("package_evidence_frame_exceeded".into());
        }
    }
    Ok(snapshot)
}
pub(crate) fn snapshot(alert: &SecurityAlert) -> Result<Snapshot, String> {
    let host = machine()?;
    let mut view = snapshot_at(alert, Path::new(REFERENCES), Path::new(STORE), &host)?;
    view.installation = installation::saved(&view, Path::new(STORE), &host)?;
    fit(&mut view)?;
    Ok(view)
}
fn fit(view: &mut Snapshot) -> Result<(), String> {
    while serde_json::to_vec(view)
        .map_err(|_| "package_receipt_encoding")?
        .len()
        > 60000
    {
        if view.reviews.len() > 1 {
            view.reviews.pop();
            continue;
        }
        let trace = view
            .installation
            .as_mut()
            .ok_or("package_evidence_frame_exceeded")?;
        if trace.observations.is_empty() {
            return Err("package_evidence_frame_exceeded".into());
        }
        trace.observations.clear();
        trace.coverage.scan_limited = true;
    }
    Ok(())
}
fn private_directory(path: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("package_directory_unavailable".into()),
    };
    native::protected_directory(path).map_err(|e| e.to_string())?;
    let m = fs::symlink_metadata(path).map_err(|_| "package_directory_unavailable")?;
    if m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err("package_directory_not_private".into());
    }
    Ok(())
}
fn review(
    socket: &Path,
    alert: &SecurityAlert,
    reference: &str,
    request: &str,
) -> Result<Snapshot, String> {
    if !rustix::process::geteuid().is_root() {
        return Err("finding_package_review_requires_root".into());
    }
    if !reference_id(reference)
        || request.is_empty()
        || request.len() > 64
        || !request
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err("package_review_identifier_invalid".into());
    }
    let store = Path::new(STORE);
    private_directory(store)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(store.join(".lock"))
        .map_err(|_| "package_review_lock_unavailable")?;
    native::read_protected(&store.join(".lock"), 0).map_err(|e| e.to_string())?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "package_review_already_running")?;
    let host = machine()?;
    let binding =
        PackageFindingBinding::from_alert(alert).ok_or("package_finding_context_unavailable")?;
    let receipt_path = store.join(format!("{request}.json"));
    if receipt_path
        .try_exists()
        .map_err(|_| "package_receipt_unavailable")?
    {
        let receipt: PackageEvidenceReview = serde_json::from_slice(
            &native::read_protected(&receipt_path, 65536).map_err(|e| e.to_string())?,
        )
        .map_err(|_| "package_receipt_invalid")?;
        if !receipt.validate()
            || receipt.binding != binding
            || receipt.reference_id != reference
            || receipt.machine_id_sha256.as_deref() != Some(&host)
        {
            return Err("package_request_identity_conflict".into());
        }
        return snapshot(alert);
    }
    if entries(store)?
        .iter()
        .filter(|p| p.extension().is_some_and(|v| v == "json" || v == "md"))
        .count()
        >= CAPACITY * 2
    {
        return Err("package_evidence_store_full".into());
    }
    let plan = native::load_plan(&Path::new(REFERENCES).join(format!("{reference}.json")))
        .map_err(|e| e.to_string())?;
    if plan.target != target(&binding)? {
        return Err("package_reference_target_mismatch".into());
    }
    let mut installation = installation::collect(socket, &binding);
    installation.for_review = Some(request.into());
    let work = store.join("work");
    private_directory(&work)?;
    if fs::read_dir(&work)
        .map_err(|_| "package_scratch_unavailable")?
        .next()
        .is_some()
    {
        return Err("package_interrupted_scratch_requires_local_review".into());
    }
    let checked = native::verify(&plan, &work);
    // No fresh PID lookup: this is a historical file check. Recheck the original
    // immutable finding and protected machine identity after the expensive work.
    let after = crate::client::show_alert(socket, &alert.alert_id)?;
    if !binding.matches(&after.alert) || machine()? != host {
        return Err("package_finding_changed".into());
    }
    let mut receipt = PackageEvidenceReview {
        schema_version: 1,
        request_id: request.into(),
        reference_id: reference.into(),
        machine_id_sha256: Some(host.clone()),
        binding,
        reviewed_unix_ms: now(),
        outcome: PackageReviewOutcome::Unavailable,
        refusal: None,
        proof: None,
    };
    let full = match checked {
        Ok(value) => {
            receipt.reviewed_unix_ms = value.reviewed_unix_ms;
            receipt.outcome = if value.current_file_matches {
                PackageReviewOutcome::Matched
            } else {
                PackageReviewOutcome::Differs
            };
            let expected: PackageMemberMetadata =
                serde_json::from_value(value.expected_metadata.clone())
                    .map_err(|_| "package_reference_metadata_invalid")?;
            let object: PackageFileObject = serde_json::from_value(
                serde_json::to_value(&value.object).map_err(|_| "package_receipt_encoding")?,
            )
            .map_err(|_| "package_reference_metadata_invalid")?;
            receipt.proof = Some(PackageReferenceEvidence {
                reference: PackageReferenceChoice {
                    id: reference.into(),
                    package: value.plan.package.clone(),
                    version: value.plan.version.clone(),
                    architecture: value.plan.architecture.clone(),
                },
                verified_signers: value.verified_signers.clone(),
                artifacts: value
                    .reference_sha256
                    .iter()
                    .map(|(role, sha256)| PackageArtifactDigest {
                        role: role.clone(),
                        sha256: sha256.clone(),
                    })
                    .collect(),
                freshness: value
                    .reference_freshness
                    .as_ref()
                    .map(serde_json::Value::to_string),
                expected_sha256: value.expected_sha256.clone(),
                observed_sha256: value.observed_sha256.clone(),
                object,
                expected,
            });
            Some(value)
        }
        Err(error) => {
            receipt.refusal = Some(error.to_string());
            None
        }
    };
    if !receipt.validate() {
        return Err("package_receipt_invalid".into());
    }
    installation::save(store, &host, &receipt, &installation)?;
    let markdown = format!(
        "# Finding package evidence\n\n{}\n\n```json\n{}\n```\n{}",
        PACKAGE_EVIDENCE_LIMIT,
        serde_json::to_string_pretty(&receipt).map_err(|_| "package_receipt_encoding")?,
        full.as_ref()
            .map(|r| format!(
                "\n## Private verification inputs\n\n```json\n{}\n```\n",
                serde_json::to_string_pretty(r).unwrap_or_default()
            ))
            .unwrap_or_default()
    );
    let markdown = format!(
        "{markdown}\n## Observed installation activity\n\n{INSTALLATION_LIMIT}\n\n```json\n{}\n```\n",
        serde_json::to_string_pretty(&installation)
            .map_err(|_| "installation_evidence_encoding")?
    );
    native::save_receipt(&store.join(format!("{request}.md")), markdown.as_bytes())
        .map_err(|e| e.to_string())?;
    native::save_receipt(
        &receipt_path,
        &serde_json::to_vec(&receipt).map_err(|_| "package_receipt_encoding")?,
    )
    .map_err(|e| e.to_string())?;
    snapshot(alert)
}
pub(crate) fn run(arguments: Vec<std::ffi::OsString>) -> Result<(), String> {
    let json = arguments.iter().any(|v| v == "--json");
    let result = execute(arguments);
    if let Err(error) = &result {
        if json {
            println!("{}", serde_json::json!({"error":public_error(error)}));
        }
    }
    result
}
fn public_error(error: &str) -> &str {
    if ["alert_id_not_retained", "alert_detail_not_retained"]
        .iter()
        .any(|code| error.contains(code))
    {
        "original_finding_not_retained_locally"
    } else if !error.is_empty()
        && error.len() <= 128
        && error
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        error
    } else {
        "native_package_evidence_unavailable"
    }
}
fn execute(arguments: Vec<std::ffi::OsString>) -> Result<(), String> {
    let mut args = arguments.into_iter();
    let (mut alert, mut reference, mut request, mut socket) = (None, None, None, None);
    let mut json = false;
    while let Some(key) = args.next() {
        match key.to_str(){
        Some("--alert") if alert.is_none()=>alert=Some(args.next().ok_or("--alert requires an ID")?.into_string().map_err(|_|"invalid alert ID")?),
        Some("--reference") if reference.is_none()=>reference=Some(args.next().ok_or("--reference requires an ID")?.into_string().map_err(|_|"invalid reference ID")?),
        Some("--request") if request.is_none()=>request=Some(args.next().ok_or("--request requires an ID")?.into_string().map_err(|_|"invalid request ID")?),
        Some("--socket") if socket.is_none()=>socket=Some(PathBuf::from(args.next().ok_or("--socket requires a path")?)),
        Some("--json") if !json=>json=true,
        _=>return Err("Use dactl maintenance evidence --alert ID [--reference LOCAL_REFERENCE_ID] [--request ID] [--socket PATH] [--json]".into()),
    }
    }
    if request.is_some() && reference.is_none() {
        return Err("--request requires --reference".into());
    }
    let socket = socket.unwrap_or_else(|| darkaegis_common::config::DEFAULT_SOCKET_PATH.into());
    let alert = crate::client::show_alert(&socket, &alert.ok_or("--alert is required")?)?.alert;
    let result = if let Some(reference) = reference {
        let request = match request {
            Some(r) => r,
            None => {
                let mut bytes = [0; 16];
                fs::File::open("/dev/urandom")
                    .and_then(|mut f| f.read_exact(&mut bytes))
                    .map_err(|_| "request_entropy_unavailable")?;
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            }
        };
        review(&socket, &alert, &reference, &request)?
    } else {
        let mut view = snapshot(&alert)?;
        let current = installation::collect(&socket, &view.binding);
        if !current.observations.is_empty() || view.installation.is_none() {
            view.installation = Some(current);
        }
        fit(&mut view)?;
        view
    };
    if json {
        println!(
            "{}",
            serde_json::to_string(&result).map_err(|_| "package_receipt_encoding")?
        );
    } else {
        for line in lines(&Ok(result)) {
            println!("{line}");
        }
    }
    Ok(())
}
pub(crate) fn lines(result: &Result<Snapshot, String>) -> Vec<String> {
    let mut lines = vec!["PACKAGE EVIDENCE".into()];
    match result {
        Err(code) => lines.push(format!("Proof unavailable: {code}.")),
        Ok(view) => {
            lines.extend(installation::lines(view));
            if view.reviews.is_empty() {
                lines.push(
                    "No package reference review has been recorded for this exact finding.".into(),
                );
            }
            for review in &view.reviews {
                lines.push(format!(
                    "{} | reviewed {}",
                    match review.outcome {
                        PackageReviewOutcome::Matched => "CURRENT FILE: REFERENCE MATCHED",
                        PackageReviewOutcome::Differs => "CURRENT FILE: DIFFERS FROM REFERENCE",
                        PackageReviewOutcome::Unavailable => "PROOF UNAVAILABLE",
                    },
                    crate::timestamp::local_datetime(review.reviewed_unix_ms)
                ));
                if let Some(proof) = &review.proof {
                    lines.push(format!(
                        "  {} {} ({})",
                        proof.reference.package,
                        proof.reference.version,
                        proof.reference.architecture
                    ));
                    lines.push(format!("  {}",match review.object_relation(){"different_current_object"=>"Current device/inode differ from the original notification.","identity_agrees_continuity_unverified"=>"Device/inode agree; continuity and earlier contents remain unverified.",_=>"Original file-object identity unavailable."}));
                    lines.push(format!("  Expected SHA-256: {}", proof.expected_sha256));
                    lines.push(format!("  Reviewed SHA-256: {}", proof.observed_sha256));
                    lines.push(format!(
                        "  Current mode {:04o} UID/GID {}/{} | package {:04o} {}/{}",
                        proof.object.mode,
                        proof.object.uid,
                        proof.object.gid,
                        proof.expected.mode,
                        proof.expected.uid,
                        proof.expected.gid
                    ));
                    lines.push(format!(
                        "  Approved verified signer(s): {}",
                        proof.verified_signers.join(", ")
                    ));
                }
                if let Some(code) = &review.refusal {
                    lines.push(format!("  {code}"));
                }
            }
            if view.references.is_empty() {
                lines.push("No administrator-prepared reference selects this exact path. Staging names and final paths are not treated as equivalent.".into());
            }
            for reference in &view.references {
                lines.push(format!(
                    "Review explicitly: dactl maintenance evidence --alert {} --reference {}",
                    view.binding.alert_id, reference.id
                ));
            }
        }
    }
    lines.push(PACKAGE_EVIDENCE_LIMIT.into());
    lines
}
