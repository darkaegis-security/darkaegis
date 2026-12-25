//! One read-only status sample. Only --verify-process starts a local test.

use crate::{client, timestamp};
use darkaegis_events::MonitoringSource;
use darkaegis_protocol::StatusResponse;
use darkaegis_protocol::coverage::{CoverageReport, CoverageState, RetentionState, SourceState};
use std::path::Path;

pub(crate) fn summary(report: &CoverageReport) -> String {
    let requested = report
        .sources
        .iter()
        .filter(|s| s.requested || s.required)
        .count();
    let attached = report.sources.iter().filter(|s| s.state.attached()).count();
    match report.state {
        CoverageState::NotConfigured => {
            "Monitoring not configured · no primary collectors requested".into()
        }
        CoverageState::Unknown => "Monitoring coverage unknown · check current agent status".into(),
        CoverageState::Incomplete => {
            format!("Monitoring incomplete · {attached}/{requested} sources attached")
        }
        CoverageState::Degraded => {
            format!("Monitoring degraded · {attached}/{requested} attached · check reported gaps")
        }
        CoverageState::Active => {
            format!("Monitoring active · {attached}/{requested} selected sources attached")
        }
    }
}

fn storage(state: RetentionState) -> &'static str {
    match state {
        RetentionState::Off => "off",
        RetentionState::Unavailable => "unavailable",
        RetentionState::Degraded => "gaps reported",
        RetentionState::Active => "on",
    }
}

pub(crate) fn restart(report: &CoverageReport) -> String {
    let r = &report.restart;
    format!(
        "After restart · summaries {} · full alerts {} · activity {}",
        storage(r.summaries),
        storage(r.findings),
        storage(r.activity)
    )
}

pub(crate) fn details(status: &StatusResponse) -> Vec<String> {
    let report = CoverageReport::from_status(status);
    let mut lines = vec![summary(&report)];
    for source in &report.sources {
        let expectation = if source.required { " (required)" } else { "" };
        let state = match source.state {
            SourceState::Off => "off",
            SourceState::RequiredOff => "required but off · enable separately if intended",
            SourceState::Unsupported => "unavailable in this build",
            SourceState::Waiting => "waiting for the selected service",
            SourceState::Inactive => "requested but inactive · check source health",
            SourceState::Idle => "active · no events observed this run",
            SourceState::Observed => "active · activity observed this run",
            SourceState::Attached => "active · activity unknown",
            SourceState::Unknown => "unknown · inconsistent or stopping",
        };
        let mut line = format!("  {}{expectation} · {state}", source.source.as_str());
        if source.loss_reported {
            line.push_str(" · losses reported");
        }
        if source.dependency_degraded {
            line.push_str(" · dependency degraded");
        }
        lines.push(line);
    }
    if let Some(since) = report.process_not_before_unix_ms {
        lines.push(format!(
            "Process coverage starts no earlier than {}. Earlier history is unverified.",
            timestamp::local_datetime(since)
        ));
    }
    let r = &report.rules;
    let enabled = |yes| if yes { "active" } else { "inactive" };
    lines.push(format!(
        "Rule gates · download to execution {} · executable memory fault {}",
        enabled(r.download_to_execute),
        enabled(r.executable_memory_fault)
    ));
    lines.push(format!(
        "Root transitions · real UID {} · effective UID {}",
        enabled(r.root_real_uid_transition),
        enabled(r.effective_root_transition)
    ));
    lines.push(restart(&report));
    if let (Some(oldest), Some(newest)) = (
        report.restart.oldest_activity_unix_ms,
        report.restart.newest_activity_unix_ms,
    ) {
        lines.push(format!(
            "Activity commits · {} to {} · gaps possible",
            timestamp::local_datetime(oldest),
            timestamp::local_datetime(newest)
        ));
    }
    if status.alert_history.dirty {
        lines.push("Some alert summaries are awaiting a checkpoint.".into());
    }
    if status.local_alert_store.active {
        lines.push(format!(
            "Stored full alerts · {} · dactl alerts history or m in Alerts",
            status.local_alert_store.records_retained
        ));
    } else {
        lines.push("Full alert detail may disappear on restart. The system journal has separate retention.".into());
    }
    if status.alert_history.read_error || status.alert_history.checkpoint_failures > 0 {
        lines.push(format!(
            "Summary storage · read error {} · {} checkpoint failures",
            status.alert_history.read_error, status.alert_history.checkpoint_failures
        ));
    }
    let store = &status.local_alert_store;
    if store.writer_stopped || report.restart.findings == RetentionState::Degraded {
        lines.push(format!(
            "Full alerts · writer stopped {} · {} dropped · {} write, {} read and {} maintenance errors",
            store.writer_stopped, store.queue_drops, store.write_failures, store.read_failures, store.maintenance_failures
        ));
    }
    let history = &status.event_history;
    if history.enabled && (history.dropped_events > 0 || history.unclean_shutdowns > 0) {
        lines.push(format!(
            "Activity history · {} cumulative omissions · {} prior unclean shutdowns",
            history.dropped_events, history.unclean_shutdowns
        ));
        lines.push("Compare these totals over time to identify new gaps.".into());
    }
    if history.last_error.is_some() {
        lines.push("Activity writer reported an error. Check dactl status --json.".into());
    }
    if !status.event_history.active {
        lines.push("Activity history is unavailable after restart. Full alerts do not retain a process tree.".into());
    } else {
        lines.push(format!(
            "Activity history · up to {} h · {} pending · only committed events survive",
            status.event_history.retention_hours, status.event_history.pending_events
        ));
    }
    lines
}

pub(crate) fn run(socket: &Path, json: bool, verify: bool) -> Result<(), String> {
    let status = client::query_status(socket)?;
    let report = CoverageReport::from_status(&status);
    // This independent owner-only query can be unavailable to a status reader.
    // Never infer a disabled store from a missing response.
    let receipts = client::receipt_status(socket);
    let check = verify.then(|| {
        if report
            .sources
            .iter()
            .any(|s| s.source == MonitoringSource::Processes && s.state.attached())
        {
            client::verify_process(socket)
        } else {
            Err("process monitoring is not active. No test process was launched".into())
        }
    });
    if json {
        let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        value["agent_uptime_seconds"] = status.uptime_seconds.into();
        value["stored_findings"] = status.local_alert_store.records_retained.into();
        value["summaries_pending_checkpoint"] = status.alert_history.dirty.into();
        value["execution_receipts"] = serde_json::json!(receipts);
        value["pending_activity"] = status.event_history.pending_events.into();
        let history = &status.event_history;
        value["activity_health"] = serde_json::json!({
            "recording": history.active,
            "cumulative_omissions": history.dropped_events,
            "prior_unclean_shutdowns": history.unclean_shutdowns,
            "writer_error_reported": history.last_error.is_some(),
            "retained": history.retained_events,
            "evicted": history.evicted_events,
        });
        if let Some(result) = &check {
            value["process_check"] = match result {
                Ok(proof) => serde_json::json!({
                    "verified": true, "pid": proof.pid, "event_id": proof.event_id,
                    "observed_unix_ms": proof.observed_unix_ms,
                }),
                Err(reason) => serde_json::json!({"verified":false,"reason":reason}),
            };
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    } else {
        println!("{}", details(&status).join("\n"));
        match receipts {
            None => println!("Execution receipts · storage unknown · check dactl protection"),
            Some(r) if !r.configured => println!("Execution receipts · memory only"),
            Some(r) => {
                println!(
                    "Execution receipts · synchronized through {} of {} · last {} retained",
                    r.persisted_sequence, r.latest_sequence, r.retention_limit
                );
                if r.error.is_some() || r.unclean_shutdowns > 0 {
                    println!("Receipt history may have gaps. Check dactl protection.");
                }
            }
        }
        println!(
            "This sample covers local collection. Alert delivery and enforcement are separate."
        );
        if let Some(Ok(proof)) = &check {
            println!(
                "Verified a new process execution · dactl version · PID {} · {}",
                proof.pid,
                timestamp::local_datetime(proof.observed_unix_ms)
            );
        } else if !verify && report.sources[0].state.attached() {
            println!("Optional live check · dactl coverage --verify-process");
        }
    }
    if let Some(result) = check {
        result?;
    }
    Ok(())
}
