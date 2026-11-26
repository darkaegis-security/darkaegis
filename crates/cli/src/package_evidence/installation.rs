//! Bounded owner-source discovery and explicit, independently retained observations.
use super::*;
use darkaegis_events::{Event, FileMutationEvent};
use serde::{Deserialize, Serialize};
const MAX_BYTES: usize = 24 * 1024;
const MAX_PAGES: usize = 4;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    schema_version: u32,
    machine_id_sha256: String,
    binding: PackageFindingBinding,
    evidence: InstallationEvidence,
}
fn empty() -> InstallationEvidence {
    InstallationEvidence {
        schema_version: 1,
        for_review: None,
        collected_unix_ms: now(),
        observations: vec![],
        coverage: InstallationCoverage::default(),
    }
}
fn admit(
    value: &mut InstallationEvidence,
    binding: &PackageFindingBinding,
    event: FileMutationEvent,
) {
    if Event::FileMutation(event.clone()).validate().is_err() {
        value.coverage.query_unavailable = true;
        value.coverage.scan_limited = true;
        return;
    }
    if !installation_related(binding, &event) {
        return;
    }
    if let Some(prior) = value
        .observations
        .iter()
        .find(|p| p.event_id == event.event_id)
    {
        if prior != &event {
            value.coverage.query_unavailable = true;
            value.coverage.scan_limited = true;
        }
        return;
    }
    if value.observations.len() == MAX_INSTALLATION_OBSERVATIONS {
        value.coverage.scan_limited = true;
        return;
    }
    value.observations.push(event);
}
pub(super) fn collect(socket: &Path, binding: &PackageFindingBinding) -> InstallationEvidence {
    let mut value = empty();
    if binding.context.process.generation_domain
        != darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        || binding.context.process.start_time_monotonic_ns.is_none()
    {
        value.coverage.query_unavailable = true;
        return value;
    }
    match crate::client::query_process_tree(socket, Some(binding.context.process.pid)) {
        Ok(tree)
            if tree.boot_session_id == binding.context.boot_session_id
                && tree.file_mutations.len() <= 2 =>
        {
            value.coverage.cache_available = true;
            for event in tree.file_mutations {
                admit(&mut value, binding, event);
            }
        }
        _ => value.coverage.query_unavailable = true,
    }
    let process = AlertProcessFilter {
        boot_session_id: binding.context.boot_session_id.clone(),
        generation_domain: binding.context.process.generation_domain,
        pid: binding.context.process.pid,
        start_time_monotonic_ns: binding.context.process.start_time_monotonic_ns.unwrap_or(0),
    };
    let mut cursor = None;
    for _ in 0..MAX_PAGES {
        match crate::client::query_event_history(socket, Some(process.clone()), cursor) {
            Ok(page) => {
                value.coverage.history_enabled = Some(page.status.enabled);
                value.coverage.historical_omissions = Some(page.status.dropped_events);
                value.coverage.unclean_sessions = Some(page.status.unclean_shutdowns);
                if page.status.last_error.is_some() {
                    value.coverage.query_unavailable = true;
                }
                for item in page.events {
                    if let Event::FileMutation(event) = item.event {
                        admit(&mut value, binding, event);
                    }
                }
                cursor = page.next_before;
                if cursor.is_none() {
                    break;
                }
            }
            Err(_) => {
                value.coverage.query_unavailable = true;
                cursor = None;
                break;
            }
        }
    }
    value.coverage.scan_limited |= cursor.is_some();
    value.observations.sort_by(|a, b| {
        a.timestamp
            .source_monotonic_ns
            .cmp(&b.timestamp.source_monotonic_ns)
            .then(a.event_id.cmp(&b.event_id))
    });
    // A conflict, overflow or incomplete scan must never promote a selected
    // subset into an apparent complete chain. Keep the raw facts for inspection.
    if serde_json::to_vec(&value).is_ok_and(|b| b.len() > MAX_BYTES) {
        value.observations.clear();
        value.coverage.scan_limited = true;
    }
    value
}
pub(super) fn save(
    store: &Path,
    machine: &str,
    review: &PackageEvidenceReview,
    evidence: &InstallationEvidence,
) -> Result<(), String> {
    if !evidence.validate(&review.binding)
        || evidence.for_review.as_deref() != Some(&review.request_id)
    {
        return Err("installation_evidence_invalid".into());
    }
    let directory = store.join("installation");
    private_directory(&directory)?;
    if fs::read_dir(&directory)
        .map_err(|_| "installation_store_unavailable")?
        .take(CAPACITY + 1)
        .count()
        >= CAPACITY
    {
        return Err("installation_store_full".into());
    }
    let value = Saved {
        schema_version: 1,
        machine_id_sha256: machine.into(),
        binding: review.binding.clone(),
        evidence: evidence.clone(),
    };
    let bytes = serde_json::to_vec(&value).map_err(|_| "installation_evidence_encoding")?;
    if bytes.len() > MAX_BYTES + 8192 {
        return Err("installation_evidence_frame_exceeded".into());
    }
    native::save_receipt(
        &directory.join(format!("{}.json", review.request_id)),
        &bytes,
    )
    .map_err(|e| e.to_string())
}
pub(super) fn saved(
    view: &Snapshot,
    store: &Path,
    machine: &str,
) -> Result<Option<InstallationEvidence>, String> {
    for review in &view.reviews {
        let path = store
            .join("installation")
            .join(format!("{}.json", review.request_id));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {}
        }
        let result = native::read_protected(&path, (MAX_BYTES + 8192) as u64)
            .map_err(|_| ())
            .and_then(|b| serde_json::from_slice::<Saved>(&b).map_err(|_| ()));
        match result {
            Ok(saved)
                if saved.schema_version == 1
                    && saved.machine_id_sha256 == machine
                    && saved.binding == view.binding
                    && saved.evidence.for_review.as_deref() == Some(&review.request_id)
                    && saved.evidence.validate(&view.binding) =>
            {
                return Ok(Some(saved.evidence));
            }
            _ => {
                let mut failed = empty();
                failed.coverage.query_unavailable = true;
                return Ok(Some(failed));
            }
        }
    }
    Ok(None)
}
pub(super) fn lines(view: &Snapshot) -> Vec<String> {
    let Some(e) = &view.installation else {
        return vec![
            "Observed installation: no operation evidence retained with this review.".into(),
        ];
    };
    let assessment = e.assess(&view.binding);
    let mut lines = vec![format!(
        "Observed installation: {}",
        match assessment.kind {
            InstallationKind::WriteThenRename => "ordered write and rename",
            InstallationKind::DirectWrite => "completed write to selected path",
            InstallationKind::Rename => "rename observed; earlier write unavailable",
            InstallationKind::Boundary => "activity boundary; inspect original operations",
            InstallationKind::Unavailable => "completed operation evidence unavailable",
        }
    )];
    if let Some(code) = assessment.boundary {
        lines.push(format!("  {}", code.replace('_', " ")));
    }
    lines.push(format!(
        "  Evidence read: {}{}",
        crate::timestamp::local_datetime(e.collected_unix_ms),
        e.for_review
            .as_ref()
            .map(|id| format!(" | saved with review {id}"))
            .unwrap_or_default()
    ));
    for event in &e.observations {
        lines.push(format!("  {}", event.summary()));
        lines.push(format!(
            "    Source: {} | kernel entry {} → completion {} ns",
            event.event_id,
            event.entry_monotonic_ns,
            event.timestamp.source_monotonic_ns.unwrap_or(0)
        ));
        if let darkaegis_events::FileMutationOperation::Rename { previous, .. } = &event.mutation {
            lines.push(format!(
                "    Earlier basename: {} | source directory {}:{} inode {}",
                previous.name.escaped_display(),
                previous.directory.device_major,
                previous.directory.device_minor,
                previous.directory.inode
            ));
        }
    }
    if e.coverage.history_enabled == Some(false) {
        lines.push(
            "  Local history is Off; current cache is bounded and may omit earlier operations."
                .into(),
        );
    }
    if e.coverage.scan_limited {
        lines.push(
            "  Read/size limit reached; earlier or conflicting operations may be missing.".into(),
        );
    }
    if e.coverage.query_unavailable {
        lines.push("  Some original source evidence is unavailable or inconsistent.".into());
    }
    if let Some(n) = e.coverage.historical_omissions.filter(|n| *n > 0) {
        lines.push(format!(
            "  Historical journal omissions: {n}; not assigned to these particular operations."
        ));
    }
    lines.push(INSTALLATION_LIMIT.into());
    lines
}
