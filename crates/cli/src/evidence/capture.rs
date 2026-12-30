//! Read-only session. Collect an exact generation or explain missing evidence.
//! Do not authorize a response, start a collector, or use current PID alone.
use super::{Options, Result, exporter};
use crate::{
    client,
    follow_up::{Receipts, Store},
    process_response,
};
use darkaegis_events::{Event, ProcessIdentity, SecurityAlert, source_event_boot_session_id};
use darkaegis_evidence::{Record, Snapshot, event, finding, inspection};
use darkaegis_protocol::{
    AlertProcessFilter, ProcessResponseTarget,
    coverage::{CoverageReport, CoverageState},
};
use serde_json::Value;
use std::{collections::HashSet, path::Path};

fn encode(v: &impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| "Cannot encode the selected observation.".into())
}
fn matches(p: &AlertProcessFilter, other: ProcessIdentity) -> bool {
    p.pid == other.pid
        && p.generation_domain == other.generation_domain
        && other.start_time_monotonic_ns == Some(p.start_time_monotonic_ns)
}
fn canonical(
    s: &mut Snapshot,
    seen: &mut HashSet<String>,
    p: &AlertProcessFilter,
    e: &Event,
    origin: &str,
    sequence: Option<u64>,
) -> Result<()> {
    if e.host().boot_session_id != p.boot_session_id
        || e.validate().is_err()
        || !(matches(p, e.process_identity())
            || matches!(e,Event::ProcessAccess(a) if matches(p,a.target)))
    {
        s.gap("Omitted a mismatched or invalid process observation.");
        return Ok(());
    }
    let data = encode(e)?;
    let value = &data["event"];
    let id = value["event_id"]
        .as_str()
        .ok_or("Observation missing its source ID.")?;
    if !seen.insert(id.into()) {
        return Ok(());
    }
    let at = value["timestamp"]["observed_unix_ns"]
        .as_u64()
        .map(|t| t / 1_000_000);
    let kind = data["event_type"]
        .as_str()
        .ok_or("Observation missing its type.")?;
    let mut row = Record::new(origin, kind, id, "local", at);
    if let Some(seq) = sequence {
        row.put("journal_sequence", seq);
    }
    event(&mut row, value, s.disclosure);
    s.add(row)?;
    Ok(())
}

fn history(
    s: &mut Snapshot,
    seen: &mut HashSet<String>,
    socket: &Path,
    p: &AlertProcessFilter,
) -> Result<()> {
    let Ok(page) = client::query_event_history(socket, Some(p.clone()), None) else {
        s.gap("Retained activity unavailable. Local event history may be off or inaccessible.");
        return Ok(());
    };
    let status = &page.status;
    if !status.enabled {
        s.gap("Local event history was disabled. Earlier activity may not survive restart.");
    } else if !status.active {
        s.gap("The local history writer is unavailable.");
    }
    if status.dropped_events != 0 || status.unclean_shutdowns != 0 || status.evicted_events != 0 {
        s.gap(format!(
            "Journal totals across processes · {} dropped, {} evicted, {} unclean shutdowns.",
            status.dropped_events, status.evicted_events, status.unclean_shutdowns
        ));
    }
    if page.next_before.is_some() {
        s.gap("Only the newest 32 exact journal observations were included.");
    }
    for run in &page.sessions {
        let mut r = Record::new(
            "journal",
            "agent_session",
            &run.started_unix_ms.to_string(),
            "local",
            Some(run.started_unix_ms),
        );
        r.put("clean_close", run.clean);
        if let Some(end) = run.ended_unix_ms {
            r.put("ended_unix_ms", end);
        }
        s.add(r)?;
    }
    if page.sessions.len() > 1 {
        s.gap("Journal session boundaries are shown. Activity between runs is unknown.");
    }
    for entry in &page.events {
        canonical(s, seen, p, &entry.event, "journal", Some(entry.sequence))?;
    }
    Ok(())
}
fn graph(
    s: &mut Snapshot,
    seen: &mut HashSet<String>,
    socket: &Path,
    p: &AlertProcessFilter,
) -> Result<()> {
    let Ok(tree) = client::query_process_tree(socket, Some(p.pid)) else {
        s.gap("Process graph unavailable for this lifetime. Current state unknown.");
        return Ok(());
    };
    if tree.boot_session_id != p.boot_session_id {
        s.gap("The live graph is from a different boot.");
        return Ok(());
    }
    if tree.file_mutations.len() > 2 || tree.interpreter_activities.len() > 2 {
        s.gap("Graph sample limited to two mutation and two interpreter observations. Additional activity may be in the journal.");
    }
    for item in tree.file_mutations.into_iter().take(2) {
        canonical(s, seen, p, &Event::FileMutation(item), "agent_graph", None)?;
    }
    for item in tree.interpreter_activities.into_iter().take(2) {
        canonical(
            s,
            seen,
            p,
            &Event::InterpreterActivity(item),
            "agent_graph",
            None,
        )?;
    }
    let [n] = tree.graph.roots.as_slice() else {
        s.gap("No unique matching graph node.");
        return Ok(());
    };
    if n.pid != p.pid
        || n.start_time_monotonic_ns != Some(p.start_time_monotonic_ns)
        || n.generation_domain != p.generation_domain
    {
        s.gap("Current process generation differs. Its evidence was excluded.");
        return Ok(());
    }
    let scope = format!(
        "{}:{}:{}:{}",
        p.boot_session_id,
        p.generation_domain.as_str(),
        p.pid,
        p.start_time_monotonic_ns
    );
    let mut node = Record::new(
        "agent_graph",
        "process_snapshot",
        &scope,
        "local",
        n.last_exec_observed_unix_ns.map(|v| v / 1_000_000),
    );
    node.put("pid", n.pid);
    if let Some(parent) = n.parent_pid {
        node.put("parent_pid", parent);
    }
    if let Some(start) = n.parent_start_time_monotonic_ns {
        node.put("parent_start_time_monotonic_ns", start);
    }
    if let Some(domain) = n.parent_generation_domain {
        node.put("parent_generation_domain", domain.as_str());
    }
    if let Some(uid) = &n.user_id {
        node.put("user_id", uid);
    }
    if let Some(exec) = &n.command {
        if s.disclosure.details {
            node.put("command", exec);
        }
    }
    node.put("connections_observed", n.network_connections_observed);
    node.put("file_activities_observed", n.file_activities_observed);
    node.put("exit_telemetry_available", tree.exit_telemetry_available);
    if let Some(exit) = n.exit_observed_unix_ns {
        node.put("exit_observed_unix_ns", exit);
    } else {
        node.put("state", "No exit observed. Current liveness unknown.");
    }
    s.add(node)?;
    if tree.graph.truncated
        || n.file_activities_truncated
        || n.connections_truncated
        || n.children.len() > 16
        || n.connections.len() > 16
        || n.file_activities.len() > 16
    {
        s.gap("Process graph is partial. Up to 16 direct children, connections and file observations are shown per category.");
    }
    for child in n.children.iter().take(16) {
        if child.parent_pid != Some(n.pid)
            || child.parent_start_time_monotonic_ns != n.start_time_monotonic_ns
            || child.parent_generation_domain.unwrap_or_default() != n.generation_domain
            || child.start_time_monotonic_ns.is_none()
        {
            s.gap("An unverified child relationship was omitted.");
            continue;
        }
        let mut row = Record::new(
            "agent_graph",
            "observed_child",
            &format!(
                "{}:{}:{}:{}",
                p.boot_session_id,
                child.generation_domain.as_str(),
                child.pid,
                child.start_time_monotonic_ns.unwrap_or_default()
            ),
            "local",
            child.last_exec_observed_unix_ns.map(|n| n / 1_000_000),
        );
        row.put("parent", &scope);
        row.put("pid", child.pid);
        if let Some(exec) = &child.command {
            if s.disclosure.details {
                row.put("command", exec);
            }
        }
        if let Some(exit) = child.exit_observed_unix_ns {
            row.put("exit_observed_unix_ns", exit);
        } else {
            row.put("state", "No exit observed. May still be running.");
        }
        s.add(row)?;
    }
    for f in n.file_activities.iter().take(16) {
        if seen.insert(f.event_id.clone()) {
            let mut row = Record::new(
                "agent_graph",
                "file_activity",
                &f.event_id,
                "local",
                Some(f.timestamp.observed_unix_ns / 1_000_000),
            );
            row.put("subject", &scope);
            event(&mut row, &encode(f)?, s.disclosure);
            s.add(row)?;
        }
    }
    for (i, c) in n.connections.iter().take(16).enumerate() {
        let mut row = Record::new(
            "agent_graph",
            "connection_summary",
            &format!("{scope}:connection:{i}"),
            "local",
            Some(c.timestamp.observed_unix_ns / 1_000_000),
        );
        row.put(
            "reference",
            "Graph summary only. May overlap a journal observation.",
        );
        row.put("subject", &scope);
        event(&mut row, &encode(c)?, s.disclosure);
        s.add(row)?;
    }
    Ok(())
}

fn profile(
    s: &mut Snapshot,
    w: &darkaegis_protocol::WorkloadAuditResponse,
    p: &AlertProcessFilter,
) -> Result<bool> {
    let before = s.records.len();
    let selected =
        |boot: &str, process: ProcessIdentity| boot == p.boot_session_id && matches(p, process);
    if w.status.dropped > 0 {
        s.gap("Service audit reports dropped observations. Scope of loss for this process is unknown.");
    }
    for item in w
        .recent
        .iter()
        .filter(|e| selected(&e.boot_session_id, e.process))
    {
        if s.records.len() - before >= 12 {
            s.gap("Additional service observations omitted from this profile.");
            break;
        }
        let mut row = Record::new(
            "service_audit",
            "service_decision",
            &item.exec_event_id,
            "local",
            Some(item.observed_unix_ms),
        );
        row.put("image_event_id", &item.image_event_id);
        row.put("outcome", &item.outcome);
        row.put("policy_version", item.policy_version);
        row.put("service_invocation_id", &item.invocation_id);
        if s.disclosure.details {
            row.put("service_unit", &item.service_unit);
            row.put("executable", &item.executable);
        }
        if s.disclosure.notes {
            if let Some(reason) = &item.exception_reason {
                row.put("exception_reason", reason);
            }
        }
        s.add(row)?;
    }
    for (i, item) in w
        .behavior_decisions
        .iter()
        .filter(|e| selected(&e.boot_session_id, e.process))
        .enumerate()
    {
        if i >= 12 {
            s.gap("Additional behavior decisions omitted from this profile.");
            break;
        }
        let mut row = Record::new(
            "service_audit",
            "behavior_decision",
            &item.id,
            "local",
            Some(item.observed_unix_ms),
        );
        let v = encode(item)?;
        for field in [
            "action",
            "rule_id",
            "sequence",
            "trigger_event_id",
            "exec_event_id",
            "boot_session_id",
            "exec_epoch",
            "invocation_id",
            "policy_version",
            "mode_generation",
            "mode",
            "updated_unix_ms",
            "outcome",
            "signal_sent",
            "exit_confirmed",
            "dispatch_attempted",
            "response_id",
        ] {
            row.scalar(field, &v[field]);
        }
        if s.disclosure.details {
            row.put("service_unit", &item.service_unit);
        }
        if s.disclosure.notes {
            row.put("reason", &item.reason);
            row.scalar("exception_reason", &v["exception_reason"]);
        }
        if item.signal_sent && !item.exit_confirmed {
            s.gap(format!(
                "Behavior decision {} · Signal sent, exit unconfirmed.",
                item.id
            ));
        }
        s.add(row)?;
    }
    for (i, item) in w
        .response_reviews
        .iter()
        .filter(|e| selected(&e.boot_session_id, e.process))
        .enumerate()
    {
        if i >= 12 {
            s.gap("Additional response reviews omitted from this profile.");
            break;
        }
        let mut row = Record::new(
            "service_audit",
            "response_review",
            &item.trigger_event_id,
            "local",
            Some(item.observed_unix_ms),
        );
        row.put("exec_event_id", &item.exec_event_id);
        row.put("service_invocation_id", &item.invocation_id);
        row.put("policy_version", item.policy_version);
        row.put("outcome", &item.outcome);
        if s.disclosure.notes {
            row.put("reason", &item.reason);
        }
        s.add(row)?;
    }
    Ok(before != s.records.len())
}

fn service(s: &mut Snapshot, socket: &Path, p: &AlertProcessFilter) -> Result<()> {
    let mut found = false;
    if let Ok(w) = client::query_workload_profile(socket, None) {
        found |= profile(s, &w, p)?;
        if w.profiles.len() > 4 {
            s.gap("Only four additional service profiles were sampled.");
        }
        for item in w.profiles.iter().take(4) {
            match client::query_workload_profile(socket, Some(&item.id)) {
                Ok(extra) => found |= profile(s, &extra, p)?,
                Err(_) => s.gap("An additional service profile was unavailable."),
            }
        }
    }
    if !found {
        s.gap("No exact service association was available in sampled service history.");
    }
    Ok(())
}
fn follow_up(s: &mut Snapshot, socket: &Path, a: &SecurityAlert) -> Result<()> {
    let books = Store::local(socket)?.list()?;
    let Some(b) = books.iter().find(|b| b.alert_id == a.alert_id) else {
        return Ok(());
    };
    b.verify(a)?;
    if s.disclosure.notes && !b.note.is_empty() {
        let mut row = Record::new(
            "bookmark",
            "handoff_note",
            &b.alert_id,
            "local",
            Some(b.updated_ms),
        );
        row.put("note", &b.note);
        row.put(
            "attribution",
            "Shared local account. Original author not recorded.",
        );
        s.add(row)?;
    }
    if b.links.is_empty() {
        return Ok(());
    }
    let receipts = Receipts::read_for_export(socket, a, None, Some(s.disclosure))?;
    for link in &b.links {
        if let Some(row) = receipts.resolve(link).and_then(|c| c.projected.as_ref()) {
            if row.kind == "network_response" {
                let mut r = row.clone();
                r.put("scope","Host network policy at observation time. No individual connection teardown can be inferred.");
                s.add(r)?;
            } else {
                s.add(row.clone())?;
            }
            if matches!(
                row.fields.get("outcome").map(String::as_str),
                Some(
                    "refused"
                        | "rejected"
                        | "requested"
                        | "signal_sent"
                        | "exit_unconfirmed"
                        | "unconfirmed"
                        | "interrupted_unknown"
                )
            ) {
                s.gap(format!(
                    "Request {} · Response refused, failed or unconfirmed. Review its outcome.",
                    link.request_id
                ));
            }
        } else {
            s.gap(format!(
                "Linked {} request {} is unavailable or changed. Outcome unknown.",
                link.kind.label(),
                link.request_id
            ));
        }
    }
    for gap in receipts.gaps {
        s.gap(gap);
    }
    Ok(())
}

pub(crate) fn capture(socket: &Path, id: &str, options: Options) -> Result<Snapshot> {
    capture_verified(socket, id, options, None)
}

pub(crate) fn capture_verified(
    socket: &Path,
    id: &str,
    options: Options,
    expected: Option<&crate::follow_up::Bookmark>,
) -> Result<Snapshot> {
    if !crate::follow_up::id(id) {
        return Err("Invalid finding ID.".into());
    }
    let detail = client::show_alert(socket, id)?;
    let a = detail.alert;
    if let Some(expected) = expected {
        expected.verify(&a)?;
    }
    let mut s = Snapshot::new(
        "local_finding",
        id,
        &exporter(),
        options.days,
        options.disclosure,
    );
    let mut row = Record::new(
        if detail.process_lifetime_only {
            "agent_memory"
        } else {
            "alert_store"
        },
        "finding",
        id,
        "local",
        Some(a.timestamp_unix_ms),
    );
    row.put("protocol_version", detail.protocol_version);
    if let Some(uid) = super::login_uid() {
        row.put("exporter.audit_login_uid", uid);
    }
    if let Some(boot) = source_event_boot_session_id(&a.event_id) {
        row.put("host.boot_session_id", boot);
    }
    finding(&mut row, &encode(&a)?, options.disclosure);
    s.add(row)?;
    follow_up(&mut s, socket, &a)?;
    if !options.activity {
        s.gap("Related activity was excluded by the operator.");
        return Ok(s);
    }
    if let Ok(status) = client::query_status(socket) {
        let report = CoverageReport::from_status(&status);
        let mut row = Record::new("agent_status", "coverage_at_capture", id, "local", None);
        row.put("agent_version", &status.agent_version);
        row.put("monitoring", crate::coverage::summary(&report));
        row.put("restart", crate::coverage::restart(&report));
        if report.state != CoverageState::Active {
            s.gap("Monitoring was incomplete, unavailable or degraded at capture.");
        }
        for src in &report.sources {
            if src.required || src.requested {
                row.put(
                    &format!("{:?}", src.source),
                    format!("{:?} · loss reported {}", src.state, src.loss_reported),
                );
            }
        }
        s.add(row)?;
    } else {
        s.gap("Agent coverage unavailable.");
    }
    let (Some(boot), Some(start)) = (
        source_event_boot_session_id(&a.event_id),
        a.process.start_time_monotonic_ns.filter(|n| *n != 0),
    ) else {
        s.gap("No exact boot and process birth for this finding. Process activity and live checks were omitted.");
        return Ok(s);
    };
    let process = AlertProcessFilter {
        boot_session_id: boot.into(),
        pid: a.process.pid,
        generation_domain: a.process.generation_domain,
        start_time_monotonic_ns: start,
    };
    let mut seen = HashSet::new();
    history(&mut s, &mut seen, socket, &process)?;
    graph(&mut s, &mut seen, socket, &process)?;
    if let Ok(identity) = client::query_identity_context(socket, &process) {
        for ctx in identity.contexts {
            canonical(
                &mut s,
                &mut seen,
                &process,
                &Event::IdentityContext(ctx),
                "identity_context",
                None,
            )?;
        }
        if identity.truncated {
            s.gap("Only recent identity snapshots are available.");
        }
    } else {
        s.gap("No live identity context available.");
    }
    if !seen.contains(&a.event_id) {
        s.gap(
            "The triggering event is referenced by ID but its original observation is unavailable.",
        );
    }
    for evidence in &a.evidence {
        if evidence.event_id != a.event_id && !seen.contains(&evidence.event_id) {
            s.gap(format!(
                "Supporting event {} is outside this exact process sample or unavailable.",
                evidence.event_id
            ));
        }
    }
    service(&mut s, socket, &process)?;
    if options.inspect {
        let target = ProcessResponseTarget {
            boot_session_id: boot.into(),
            pid: process.pid,
            generation_domain: process.generation_domain,
            start_time_monotonic_ns: start,
        };
        match process_response::inspect(socket,target.clone()){
            Ok(v) if v.target==target=>{
                let mut row=Record::new("live_inspection","process_check",&a.event_id,"local",Some(v.observed_unix_ms));
                inspection(&mut row,&encode(&v)?,s.disclosure);
                row.put("operation","Read-only process inspection. No response issued.");
                if !v.ready{s.gap("Live inspection was not ready for a process response.");}
                s.add(row)?;
            }
            _=>s.gap("Requested live inspection unavailable for this process generation. No response was issued.")
        }
    }
    Ok(s)
}
