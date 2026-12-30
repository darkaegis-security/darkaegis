//! Local control interface for the DarkAegis agent.

mod args;
mod authentication;
mod behavior_policy;
mod client;
mod config_diff;
mod console;
mod coverage;
mod evidence;
mod evidence_story;
mod follow_up;
mod identity_context;
mod indicators;
mod maintenance;
#[cfg(target_os = "linux")]
mod maintenance_transaction;
mod network_isolation;
#[cfg(target_os = "linux")]
mod package_evidence;
mod process_response;
mod quarantine;
mod rarity_context;
mod recording_health;
mod runtime_approval;
mod runtime_context;
mod service_verification;
mod style;
mod timestamp;

use std::io::{self, Write};
use std::process::ExitCode;

use args::{Args, Command};
use darkaegis_behavior::{
    AncestryTermination, HostBaselineAssessment, HostBaselineDimension, HostBaselineExpectation,
    HostBaselineFrequencyClass, HostBaselineInspection, HostBaselineLearningStatus,
    HostBaselineMaturity, HostBaselinePhase, HostBaselineSnapshot, HostFileBaselineAssessment,
    HostNetworkBaselineAssessment, MAX_PROCESS_TREE_PAGE_NODES, ProcessContextAvailability,
    ProcessSignalContext, ProcessTreeNode, SecuritySignalContext,
};
use darkaegis_common::VERSION;
use darkaegis_common::config::Config;
use darkaegis_events::{
    AlertEvidenceRole, Event, MemoryProtection, NetworkConnectionOutcome, PrivilegeOutcome,
    ProcessAccessPlatformMetadata, ProcessFaultPlatformMetadata, RiskFactorKind,
};
use darkaegis_features::{
    FeatureEvidence, FeatureObservation, FeatureUnavailableReason, NORMALIZED_FEATURE_SCALE,
};
use darkaegis_protocol::{
    AlertDetailResponse, FaultEvidenceResponse, HostBaselineMaintenanceAction,
    HostBaselineMaintenanceResponse, PROTOCOL_VERSION, ProcessFeaturesResponse,
    ProcessTreePageResponse, ProcessTreeResponse, StatusResponse,
};
use style::OutputStyle;

const LOCAL_STORE_MAIN_FILE_SCOPE: &str = "Rollback journal and filesystem overhead are outside this SQLite main-file cap; DarkAegis does not enforce an aggregate disk quota.";

fn config_check_json(config: &Config, source: &str) -> serde_json::Value {
    let requested = config.telemetry.enabled_modules();
    let unmet = config
        .telemetry
        .required_sources
        .iter()
        .filter(|source| !requested.contains(&source.as_str()))
        .collect::<Vec<_>>();
    let mut result = serde_json::json!({
        "valid": true,
        "schema_version": config.schema_version,
        "source": source,
        "monitoring_preview": {
            "requested": requested,
            "required": config.telemetry.required_sources,
            "required_but_disabled": unmet,
            "runtime_verified": false,
            "process_arguments": config.telemetry.process_arguments.enabled,
            "summary_store": config.alert_history.state_path.is_some(),
            "activity_retention_hours": config.event_history.enabled.then_some(config.event_history.retention_hours),
            "execution_receipts": config.prevention.execution.decision_store_path.is_some(),
            "configured_modes": {
                "execution": config.prevention.execution.mode,
                "file_write": config.prevention.file_write.mode,
                "behavior_response": config.prevention.behavior_response.mode,
                "named_response_modes": config.prevention.workload_profiles.values()
                    .map(|p| p.behavior_response.mode).collect::<Vec<_>>(),
                "isolation_control": config.prevention.network_isolation.enabled,
            },
            "full_alert_store": config.local_alert_store.enabled,
            "activity_store": config.event_history.enabled,
            "activity_limit_bytes": config.event_history.enabled.then_some(config.event_history.max_bytes),
        },
    });
    if config.local_alert_store.enabled {
        result["local_alert_store_limit"] = serde_json::json!({
            "main_file_max_bytes": config.local_alert_store.max_database_bytes,
            "darkaegis_aggregate_disk_quota_enforced": false,
            "notice": LOCAL_STORE_MAIN_FILE_SCOPE,
        });
    }
    result
}

fn main() -> ExitCode {
    let command = match Args::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}\n\n{}", Args::usage());
            return ExitCode::from(2);
        }
    };

    match execute(command, OutputStyle::for_stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // A disconnected console can also have a closed stderr. Reporting
            // its shutdown error must not turn a terminal hangup into a panic.
            let _ = writeln!(io::stderr(), "dactl: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(command: Command, style: OutputStyle) -> Result<(), String> {
    match command {
        Command::Runtime { arguments } => runtime_approval::run(arguments)?,
        Command::Maintenance { arguments } => maintenance::run(arguments)?,
        Command::Behavior { arguments } => behavior_policy::run(arguments)?,
        Command::Workload {
            socket_path,
            json,
            profile,
        } => {
            let response = client::query_workload_profile(&socket_path, profile.as_deref())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
                );
            } else {
                let s = response.status;
                println!(
                    "Profile: {}",
                    response.profile_id.as_deref().unwrap_or("default")
                );
                for other in &response.profiles {
                    println!(
                        "Profile {}: {} · {}",
                        other.id, other.status.service_unit, other.status.mode
                    );
                }
                println!(
                    "Workload audit: {} | {} | policy v{} | verified {}",
                    s.mode, s.service_unit, s.policy_version, s.active
                );
                for line in service_verification::lines(s.service_verification.as_ref()) {
                    println!("{line}");
                }
                println!(
                    "Approved network-chain roots: {} | approved-image response requires the separate network/process-write permission",
                    s.approved_network_roots
                );
                println!(
                    "SSH payload permission: {} | policy-only network/write/execute; Enforce required for signals",
                    s.ssh_payload_response_opt_in
                );
                if let Some(reason) = s.degraded_reason {
                    println!("Unavailable: {reason}");
                }
                println!(
                    "Allowed {} | exceptions {} | violations {} | unverifiable {} | dropped {}",
                    s.allowed, s.excepted, s.violations, s.unavailable, s.dropped
                );
                println!(
                    "Behavior correlation: sources configured {} | tracked {} | findings {} | expired {} | gaps {}",
                    s.behavior_sources_available,
                    s.behavior_tracked,
                    s.behavior_findings,
                    s.behavior_expired,
                    s.behavior_losses
                );
                println!(
                    "Finding-time response checks: {} | passed {} | refused {}",
                    s.behavior_response_reviews,
                    s.behavior_response_reviewable,
                    s.behavior_response_refused
                );
                if let Some(reason) = s.last_behavior_response_reason {
                    println!(
                        "Last response check: {reason} (historical; inspect again before acting)"
                    );
                }
                if let Some(reason) = s.last_unavailable_reason {
                    println!("Last observation gap: {reason}");
                }
                println!("Audit permits execution; policy deviations are not malware verdicts.");
                for record in response.recent {
                    println!(
                        "{} PID {} {} | {}",
                        record.outcome,
                        record.process.pid,
                        record.executable,
                        record.image_event_id
                    );
                }
                for review in response.response_reviews {
                    println!(
                        "{} PID {} | {} | {} | no action sent",
                        timestamp::local_datetime(review.observed_unix_ms),
                        review.process.pid,
                        review.outcome,
                        review.reason
                    );
                }
            }
        }
        Command::Console { socket_path } => console::run(&socket_path)?,
        Command::Help => {
            let usage = Args::usage()
                .strip_prefix("Usage:")
                .unwrap_or_else(|| Args::usage());
            println!("{}Usage:{}{}", style.heading(), style.reset(), usage);
        }
        Command::Version { json: true } => {
            println!(
                "{{\n  \"component\": \"dactl\",\n  \"version\": \"{VERSION}\",\n  \"protocol_version\": {PROTOCOL_VERSION}\n}}"
            );
        }
        Command::Version { json: false } => println!(
            "{}dactl{} {}{VERSION}{}",
            style.heading(),
            style.reset(),
            style.success(),
            style.reset()
        ),
        Command::Coverage {
            socket_path,
            json,
            verify_process,
        } => {
            coverage::run(&socket_path, json, verify_process)?;
        }
        Command::Status { socket_path, json } => {
            let status = client::query_status(&socket_path)?;
            if json {
                let value = serde_json::to_value(&status)
                    .map_err(|error| format!("failed to encode status: {error}"))?;

                let output = serde_json::to_string_pretty(&value)
                    .map_err(|error| format!("failed to encode status: {error}"))?;
                println!("{output}");
            } else {
                write_human_status(&mut io::stdout().lock(), &status, style)?;
            }
        }
        Command::Digest { watch, arguments } => indicators::run(watch, arguments)?,
        Command::FollowUp { arguments } => follow_up::run(arguments)?,
        Command::Evidence { arguments } => evidence::run(arguments)?,
        Command::Response { arguments } => process_response::run(arguments)?,
        Command::Authentication { arguments } => authentication::run(arguments)?,
        Command::Quarantine { arguments } => quarantine::run(arguments)?,
        Command::Isolation { arguments } => network_isolation::run(arguments)?,
        Command::RequireFileWrite {
            unit,
            path,
            socket_path,
        } => {
            client::require_file_write(&socket_path, &unit, &path)?;
        }
        Command::Protection { socket_path, json } => {
            let protection = client::query_protection(&socket_path)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&protection)
                        .map_err(|error| format!("failed to encode protection status: {error}"))?
                );
            } else {
                println!(
                    "Protection: {}{}{} (active: {})",
                    style.heading(),
                    protection.mode,
                    style.reset(),
                    protection.active
                );
                if let Some(w) = &protection.file_write {
                    for line in behavior_policy::file_write_lines(w) {
                        println!("{line}");
                    }
                }
                println!("Policy version: {}", protection.policy_version);
                if let Some(label) = &protection.policy_label {
                    println!("Policy label: {label}");
                }
                println!("Mode revision: {}", protection.mode_generation);
                for mount in &protection.mount_paths {
                    println!("Mount: {mount}");
                }
                if let Some(reason) = &protection.degraded_reason {
                    println!("Degraded: {reason}");
                }
                println!(
                    "Decisions: allowed={} would_block={} blocked={} unavailable={} queue_overflows={} max_latency_us={}",
                    protection.allowed,
                    protection.would_block,
                    protection.blocked,
                    protection.unavailable,
                    protection.queue_overflows,
                    protection.max_decision_latency_us
                );
                println!(
                    "Inspection deadline: {} ms from batch dequeue (unverified pinned files are denied in Enforce)",
                    protection.inspection_timeout_ms
                );
                println!(
                    "Decision history: configured={} persisted_through={} latest={} error={}",
                    protection.decision_store.configured,
                    protection.decision_store.persisted_sequence,
                    protection.decision_store.latest_sequence,
                    protection.decision_store.error.as_deref().unwrap_or("none")
                );
                if protection.decision_store.unclean_shutdowns > 0 {
                    println!(
                        "History unclean shutdowns: {} (unsynchronized tail outcomes may be missing)",
                        protection.decision_store.unclean_shutdowns
                    );
                }
                for decision in &protection.recent {
                    println!(
                        "{} {} pid={:?} file={:?}:{:?} sha256={} reason={} latency_us={} verdict={:?} action={:?} response={:?} policy={} sequence={}",
                        decision.observed_unix_ms,
                        decision.disposition,
                        decision.reported_pid,
                        decision.file_device,
                        decision.file_inode,
                        decision.sha256.as_deref().unwrap_or("unavailable"),
                        decision.reason,
                        decision.latency_us,
                        decision.verdict,
                        decision.requested_action,
                        decision.kernel_response,
                        decision.policy_version,
                        decision.sequence
                    );
                    if decision.reason == "allowed_by_path_exception" {
                        println!("  {}", behavior_policy::decision_label(decision));
                    }
                    for line in behavior_policy::approval_lines(decision) {
                        println!("  {line}");
                    }
                    if let Some(why) = behavior_policy::block_explanation(decision) {
                        println!(
                            "  Why blocked · {why} Enforce mode requested denial and the kernel confirmed it."
                        );
                        println!(
                            "  Receipt ID · {}",
                            behavior_policy::execution_receipt_id(decision)
                        );
                        if decision.reason == "blocked_digest_match" {
                            let note = decision
                                .context
                                .as_ref()
                                .and_then(|c| c.policy_reason.as_deref());
                            println!(
                                "  Administrator reason · {}",
                                note.filter(|n| darkaegis_events::valid_execution_block_reason(n))
                                    .unwrap_or("No reason recorded")
                            );
                        }
                    }
                }
            }
        }
        Command::ConfigDiff {
            current,
            candidate,
            json,
        } => config_diff::run(&current, &candidate, json)?,
        Command::ConfigCheck { config_path, json } => {
            let loaded = Config::load(config_path.as_deref()).map_err(|error| error.to_string())?;
            let local_store = &loaded.config.local_alert_store;
            if json {
                let result = config_check_json(&loaded.config, &loaded.source.to_string());
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .map_err(|error| format!("failed to encode config result: {error}"))?
                );
            } else {
                println!(
                    "{}Configuration is valid{} ({}schema{} {}, {}source{}: {})",
                    style.success(),
                    style.reset(),
                    style.label(),
                    style.reset(),
                    loaded.config.schema_version,
                    style.label(),
                    style.reset(),
                    loaded.source
                );
                let requested = loaded.config.telemetry.enabled_modules();
                if requested.is_empty() {
                    println!("No collectors requested. Diagnostics can still be emitted.");
                } else {
                    println!("Requested collectors · {}", requested.join(", "));
                }
                for required in &loaded.config.telemetry.required_sources {
                    if !requested.contains(&required.as_str()) {
                        println!("Required but disabled · {}", required.as_str());
                    }
                }
                let cfg = &loaded.config;
                let on = |enabled| if enabled { "on" } else { "off" };
                println!(
                    "Process arguments {} · summary checkpoints {} · full alerts {} · activity {}",
                    on(cfg.telemetry.process_arguments.enabled),
                    on(cfg.alert_history.state_path.is_some()),
                    on(local_store.enabled),
                    on(cfg.event_history.enabled)
                );
                if cfg.event_history.enabled {
                    println!(
                        "Activity limit · up to {} hours or {} bytes, whichever comes first",
                        cfg.event_history.retention_hours, cfg.event_history.max_bytes
                    );
                }
                let policy = &cfg.prevention;
                println!(
                    "Configured modes · execution {:?} · file writes {:?} · behavior {:?} · isolation control {}",
                    policy.execution.mode,
                    policy.file_write.mode,
                    policy.behavior_response.mode,
                    on(policy.network_isolation.enabled)
                );
                for (name, profile) in &policy.workload_profiles {
                    println!(
                        "Service policy {name} · behavior {:?}",
                        profile.behavior_response.mode
                    );
                }
                println!(
                    "File preview only. Check live monitoring with dactl coverage and current response mode with dactl protection."
                );
                if local_store.enabled {
                    println!(
                        "{}Local alert storage limit:{} {} bytes (SQLite main file only). {}",
                        style.warning(),
                        style.reset(),
                        local_store.max_database_bytes,
                        LOCAL_STORE_MAIN_FILE_SCOPE,
                    );
                }
            }
        }
        Command::AlertsTest {
            socket_path,
            severity,
            json,
        } => {
            let response = client::test_alert(&socket_path, severity)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode alert result: {error}"))?;
                println!("{output}");
            } else if response.emitted {
                let alert_id = response
                    .alert_id
                    .as_deref()
                    .ok_or_else(|| "agent omitted the emitted alert identifier".to_owned())?;
                println!(
                    "{}Test security alert emitted:{} {}{alert_id}{}",
                    style.warning(),
                    style.reset(),
                    style.command(),
                    style.reset()
                );
                println!("Diagnostic only. Check actual monitoring with dactl coverage.");
                println!(
                    "{}Inspect it with:{} {}dactl alerts recent{}",
                    style.label(),
                    style.reset(),
                    style.command(),
                    style.reset()
                );
            } else {
                println!(
                    "{}Test security alert rate-limited{} ({} suppressed in this window)",
                    style.warning(),
                    style.reset(),
                    response.suppressed_in_window,
                );
            }
        }
        Command::AlertsRecent {
            socket_path,
            limit,
            json,
        } => {
            let response = client::recent_alerts(&socket_path, limit)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode recent alerts: {error}"))?;
                println!("{output}");
            } else {
                println!(
                    "Recent alerts ({}; newest first):",
                    if response.persistence_enabled {
                        "protected local summaries"
                    } else {
                        "current agent process only"
                    }
                );
                if response.alerts.is_empty() {
                    println!("  No emitted alerts retained.");
                }
                for alert in &response.alerts {
                    println!(
                        "  {}  {}  risk={}/100  {} ({})  pid={}{}",
                        alert.alert_id,
                        alert.severity,
                        alert.risk_score,
                        alert.rule_name,
                        alert.rule_id,
                        alert.process_pid,
                        if alert.test { "  [TEST]" } else { "" }
                    );
                    println!("    {}", alert.rationale);
                    println!(
                        "    observed: {} (unix_ms={})",
                        timestamp::local_datetime(alert.timestamp_unix_ms),
                        alert.timestamp_unix_ms
                    );
                    println!("    source: {}", alert.source_event_id);
                }
                if response.evicted > 0 {
                    println!(
                        "{} older emitted alerts removed by capacity or age from the {}-record buffer.",
                        response.evicted, response.retention_capacity
                    );
                }
                if response.process_lifetime_only {
                    println!("History before the current agent start is not available here.");
                } else if response.persistence_dirty || response.checkpoint_failures > 0 {
                    println!(
                        "Protected history health: pending_checkpoint={} checkpoint_failures={}",
                        response.persistence_dirty, response.checkpoint_failures
                    );
                }
            }
        }
        Command::AlertsList {
            socket_path,
            before,
            limit,
            severity,
            rule_id,
            process,
            json,
        } => {
            let response =
                client::list_alerts(&socket_path, before, limit, severity, rule_id, process)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode alert page: {error}"))?;
                println!("{output}");
            } else {
                println!(
                    "Alert summaries ({} matching of {} retained; newest first):",
                    response.matching_retained, response.retained
                );
                if let Some(process) = response.requested_process {
                    println!(
                        "Exact process filter: pid={} start_monotonic_ns={}",
                        process.pid, process.start_time_monotonic_ns
                    );
                }
                if response.alerts.is_empty() {
                    println!("  No matching retained alerts on this page.");
                }
                for alert in &response.alerts {
                    println!(
                        "  {}  {}  risk={}/100  {} ({})  pid={} start_monotonic_ns={}{}",
                        alert.alert_id,
                        alert.severity,
                        alert.risk_score,
                        alert.rule_name,
                        alert.rule_id,
                        alert.process_pid,
                        alert
                            .process_start_monotonic_ns
                            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                        if alert.test { "  [TEST]" } else { "" }
                    );
                    println!("    {}", alert.rationale);
                    println!(
                        "    observed: {} (unix_ms={})",
                        timestamp::local_datetime(alert.timestamp_unix_ms),
                        alert.timestamp_unix_ms
                    );
                    println!("    source: {}", alert.source_event_id);
                }
                if let Some(next) = response.next_before.as_deref() {
                    println!(
                        "Next page: dactl alerts list --before {next} (keep the same filters and socket)"
                    );
                } else {
                    println!("End of currently retained matching summaries.");
                }
                if response.evicted > 0 {
                    println!(
                        "{} older alerts were evicted by age or capacity; an evicted cursor is refused.",
                        response.evicted
                    );
                }
                if !response.persistence_enabled {
                    println!("History before the current agent start is not available here.");
                }
                if response.persistence_dirty || response.checkpoint_failures > 0 {
                    println!(
                        "Protected history health: pending_checkpoint={} checkpoint_failures={}",
                        response.persistence_dirty, response.checkpoint_failures
                    );
                }
            }
        }
        Command::AlertsShow {
            socket_path,
            alert_id,
            json,
        } => {
            let response = client::show_alert(&socket_path, &alert_id)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode alert detail: {error}"))?;
                println!("{output}");
            } else {
                write_human_alert_detail(&mut io::stdout().lock(), &response)?;
            }
        }
        Command::AlertsEvidence {
            socket_path,
            alert_id,
            event_id,
            json,
        } => {
            let response = client::show_fault_evidence(&socket_path, &alert_id, &event_id)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode fault evidence: {error}"))?;
                println!("{output}");
            } else {
                write_human_fault_evidence(&mut io::stdout().lock(), &response)?;
            }
        }
        Command::AlertsHistory {
            socket_path,
            before,
            limit,
            severity,
            rule_id,
            process,
            source_event_id,
            json,
        } => {
            let response = client::stored_alerts(
                &socket_path,
                before,
                limit,
                severity,
                rule_id,
                process,
                source_event_id,
            )?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode stored alert page: {error}"))?;
                println!("{output}");
            } else {
                println!("Stored alerts (live keyset; newest first; not a snapshot):");
                for alert in &response.alerts {
                    println!(
                        "  {}  {}  risk={}/100  {} ({})  pid={} start_monotonic_ns={}{}",
                        alert.alert_id,
                        alert.severity,
                        alert.risk_score,
                        alert.rule_name,
                        alert.rule_id,
                        alert.process_pid,
                        alert
                            .process_start_monotonic_ns
                            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                        if alert.test { "  [TEST]" } else { "" }
                    );
                    println!("    {}", alert.rationale);
                    println!(
                        "    observed: {} (unix_ms={})",
                        timestamp::local_datetime(alert.timestamp_unix_ms),
                        alert.timestamp_unix_ms
                    );
                    println!("    source: {}", alert.source_event_id);
                }
                if response.alerts.is_empty() {
                    println!("  No matching retained alerts on this page.");
                }
                if let Some(next) = response.next_before.as_deref() {
                    println!(
                        "Next page: dactl alerts history --before {next} (keep the same filters and socket)"
                    );
                } else {
                    println!("End of currently retained matching stored alerts.");
                }
                println!(
                    "An expired or evicted cursor is refused. Late backdated alerts may affect later pages."
                );
            }
        }
        Command::Events { socket_path, json } => {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            client::stream_events(&socket_path, |item| match item {
                client::EventStreamItem::Event(event) if json => {
                    serde_json::to_writer(&mut output, &event)
                        .map_err(|error| format!("failed to encode event: {error}"))?;
                    writeln!(output)
                        .map_err(|error| format!("failed to write event output: {error}"))?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush event output: {error}"))
                }
                client::EventStreamItem::SignalContext(context) if json => {
                    serde_json::to_writer(&mut output, &context)
                        .map_err(|error| format!("failed to encode signal context: {error}"))?;
                    writeln!(output)
                        .map_err(|error| format!("failed to write signal context: {error}"))?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush signal context: {error}"))
                }
                client::EventStreamItem::HostBaselineAssessment(assessment) if json => {
                    serde_json::to_writer(&mut output, &assessment).map_err(|error| {
                        format!("failed to encode baseline assessment: {error}")
                    })?;
                    writeln!(output)
                        .map_err(|error| format!("failed to write baseline assessment: {error}"))?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush baseline assessment: {error}"))
                }
                client::EventStreamItem::HostNetworkBaselineAssessment(assessment) if json => {
                    serde_json::to_writer(&mut output, &assessment).map_err(|error| {
                        format!("failed to encode network baseline assessment: {error}")
                    })?;
                    writeln!(output).map_err(|error| {
                        format!("failed to write network baseline assessment: {error}")
                    })?;
                    output.flush().map_err(|error| {
                        format!("failed to flush network baseline assessment: {error}")
                    })
                }
                client::EventStreamItem::HostFileBaselineAssessment(assessment) if json => {
                    serde_json::to_writer(&mut output, &assessment).map_err(|error| {
                        format!("failed to encode file baseline assessment: {error}")
                    })?;
                    writeln!(output).map_err(|error| {
                        format!("failed to write file baseline assessment: {error}")
                    })?;
                    output.flush().map_err(|error| {
                        format!("failed to flush file baseline assessment: {error}")
                    })
                }
                client::EventStreamItem::Event(event) => {
                    write_human_event(&mut output, &event, style)?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush event output: {error}"))
                }
                client::EventStreamItem::SignalContext(context) => {
                    write_human_signal_context(&mut output, &context, style)?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush signal context: {error}"))
                }
                client::EventStreamItem::HostBaselineAssessment(assessment) => {
                    write_human_host_baseline_assessment(&mut output, &assessment, style)?;
                    output
                        .flush()
                        .map_err(|error| format!("failed to flush baseline assessment: {error}"))
                }
                client::EventStreamItem::HostNetworkBaselineAssessment(assessment) => {
                    write_human_host_network_baseline_assessment(&mut output, &assessment, style)?;
                    output.flush().map_err(|error| {
                        format!("failed to flush network baseline assessment: {error}")
                    })
                }
                client::EventStreamItem::HostFileBaselineAssessment(assessment) => {
                    write_human_host_file_baseline_assessment(&mut output, &assessment, style)?;
                    output.flush().map_err(|error| {
                        format!("failed to flush file baseline assessment: {error}")
                    })
                }
                client::EventStreamItem::Lagged(missed) => {
                    eprintln!("dactl: event stream missed {missed} events");
                    Ok(())
                }
            })?;
        }
        Command::Tree {
            pid,
            offset,
            limit,
            socket_path,
            json,
        } => {
            if offset.is_some() || limit.is_some() {
                let response = client::query_process_tree_page(
                    &socket_path,
                    pid,
                    offset.unwrap_or(0),
                    limit.unwrap_or(MAX_PROCESS_TREE_PAGE_NODES as u16),
                )?;
                if json {
                    let output = serde_json::to_string_pretty(&response)
                        .map_err(|error| format!("failed to encode process-tree page: {error}"))?;
                    println!("{output}");
                } else {
                    write_human_tree_page(&mut io::stdout().lock(), &response, style)?;
                }
            } else {
                let response = client::query_process_tree(&socket_path, pid)?;
                if json {
                    let output = serde_json::to_string_pretty(&response)
                        .map_err(|error| format!("failed to encode process tree: {error}"))?;
                    println!("{output}");
                } else {
                    write_human_tree(&mut io::stdout().lock(), &response, style)?;
                }
            }
        }
        Command::Features {
            pid,
            socket_path,
            json,
        } => {
            let response = client::query_process_features(&socket_path, pid)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode process features: {error}"))?;
                println!("{output}");
            } else {
                write_human_features(&mut io::stdout().lock(), &response, style)?;
            }
        }
        Command::BaselineInspect {
            dimension,
            offset,
            limit,
            socket_path,
            json,
        } => {
            let response = client::inspect_host_baseline(&socket_path, dimension, offset, limit)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode baseline inspection: {error}"))?;
                println!("{output}");
            } else {
                write_human_baseline_inspection(
                    &mut io::stdout().lock(),
                    &response.inspection,
                    style,
                )?;
            }
        }
        Command::BaselineReset { socket_path, json } => {
            let response = client::reset_host_baseline(&socket_path)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode baseline reset: {error}"))?;
                println!("{output}");
            } else {
                write_human_baseline_reset(
                    &mut io::stdout().lock(),
                    &response.before,
                    &response.after,
                    style,
                )?;
            }
        }
        Command::BaselineMaintenanceStart {
            duration_seconds,
            executable_paths,
            socket_path,
            json,
        } => {
            let response = client::start_host_baseline_maintenance(
                &socket_path,
                duration_seconds,
                executable_paths,
            )?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode maintenance result: {error}"))?;
                println!("{output}");
            } else {
                write_human_baseline_maintenance(&mut io::stdout().lock(), &response, style)?;
            }
        }
        Command::BaselineMaintenanceStop { socket_path, json } => {
            let response = client::stop_host_baseline_maintenance(&socket_path)?;
            if json {
                let output = serde_json::to_string_pretty(&response)
                    .map_err(|error| format!("failed to encode maintenance result: {error}"))?;
                println!("{output}");
            } else {
                write_human_baseline_maintenance(&mut io::stdout().lock(), &response, style)?;
            }
        }
    }

    Ok(())
}

fn write_human_fault_evidence(
    output: &mut impl Write,
    response: &FaultEvidenceResponse,
) -> Result<(), String> {
    let evidence = &response.evidence;
    let role = match evidence.role {
        AlertEvidenceRole::Primary => "primary",
        AlertEvidenceRole::Supporting => "supporting",
    };
    let observed_ms = evidence.timestamp.observed_unix_ns / 1_000_000;
    writeln!(
        output,
        "Retained fault evidence for alert {}",
        evidence.alert_id
    )
    .map_err(|error| format!("failed to write fault evidence: {error}"))?;
    writeln!(output, "Source: {} ({role})", evidence.event_id)
        .map_err(|error| format!("failed to write fault evidence: {error}"))?;
    writeln!(
        output,
        "Observed: {}  Fault: {}  Cause: {}  Evidence: {}",
        timestamp::local_datetime(observed_ms),
        evidence.fault,
        evidence
            .cause
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        evidence.evidence,
    )
    .map_err(|error| format!("failed to write fault evidence: {error}"))?;
    writeln!(
        output,
        "Process: pid={} start_monotonic_ns={}  tid={} signal={} signal_code={}",
        evidence.process.pid,
        evidence
            .process
            .start_time_monotonic_ns
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string(),),
        evidence.linux.tid,
        evidence.linux.signal,
        evidence
            .linux
            .signal_code
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string(),),
    )
    .map_err(|error| format!("failed to write fault evidence: {error}"))?;
    writeln!(
        output,
        "Exit: raw={} core_dump_flag={}  Retained until unix_ms={} (exclusive)",
        evidence.linux.raw_exit_code, evidence.linux.core_dump_flag, evidence.retain_until_unix_ms,
    )
    .map_err(|error| format!("failed to write fault evidence: {error}"))?;
    writeln!(
        output,
        "This is a minimized, revalidated local projection, not a full crash record; no address, register, stack, or memory contents are retained."
    )
    .map_err(|error| format!("failed to write fault evidence: {error}"))
}

fn write_human_alert_detail(
    output: &mut impl Write,
    response: &AlertDetailResponse,
) -> Result<(), String> {
    let alert = &response.alert;
    writeln!(
        output,
        "Alert {}{}",
        alert.alert_id,
        if alert.test { " [TEST]" } else { "" }
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(
        output,
        "Severity: {}  Confidence: {}  Risk score: {}/100",
        alert.severity, alert.confidence, alert.risk.score
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;

    writeln!(
        output,
        "Rule: {} ({})  Category: {}",
        alert.rule_name, alert.rule_id, alert.behavior_category
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(output, "Description: {}", alert.description)
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(output, "Rationale: {}", alert.rationale)
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(
        output,
        "Process: pid={} start_monotonic_ns={} label={}",
        alert.process.pid,
        alert
            .process
            .start_time_monotonic_ns
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        alert.process.executable.as_deref().unwrap_or("unavailable")
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(
        output,
        "Process label provenance is not encoded; arguments are a separate opt-in observation."
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    if let Some(observation) = &response.process_arguments {
        writeln!(
            output,
            "Exec-time arguments: id={} {} (memory-only)",
            observation.self_exec_id,
            if observation.truncated {
                "truncated"
            } else {
                "complete"
            }
        )
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
        for (index, argument) in observation.arguments.iter().enumerate() {
            let escaped: String = argument.chars().flat_map(char::escape_default).collect();
            writeln!(output, "  argv[{index}] \"{escaped}\"")
                .map_err(|error| format!("failed to write alert detail: {error}"))?;
        }
    } else {
        writeln!(output, "Exec-time arguments: no exact pre-alert match available; check dactl status to determine whether capture is active")
            .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    writeln!(
        output,
        "Observed: {}  unix_ms={}  Source: {}  Alert schema: {}",
        timestamp::local_datetime(alert.timestamp_unix_ms),
        alert.timestamp_unix_ms,
        alert.event_id,
        alert.schema_version
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    writeln!(
        output,
        "What the rule linked (detector-authored; not a complete timeline):"
    )
    .map_err(|error| format!("failed to write alert detail: {error}"))?;
    for line in evidence_story::lines(alert) {
        writeln!(output, "  {line}")
            .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    writeln!(output, "Evidence references (not event contents):")
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    for evidence in &alert.evidence {
        let role = match evidence.role {
            AlertEvidenceRole::Primary => "primary",
            AlertEvidenceRole::Supporting => "supporting",
        };
        let marker = evidence_story::step_number(alert, &evidence.event_id)
            .map_or_else(String::new, |number| format!(" #{number:02}"));
        writeln!(output, "  {role}{marker}: {}", evidence.event_id)
            .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    if alert
        .evidence
        .iter()
        .any(|item| item.event_id.starts_with("fault:"))
    {
        writeln!(
            output,
            "A cited fault may have a separate opt-in local projection: dactl alerts evidence {} EVENT_ID",
            alert.alert_id
        )
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    writeln!(output, "Risk factors (model {}):", alert.risk.model_version)
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    for factor in &alert.risk.factors {
        let kind = match factor.kind {
            RiskFactorKind::RuleSeverity => "rule_severity",
            RiskFactorKind::DetectionConfidence => "detection_confidence",
            RiskFactorKind::BehaviorCategory => "behavior_category",
            RiskFactorKind::CorroboratingEvidence => "corroborating_evidence",
        };
        writeln!(output, "  {kind}: {:+} — {}", factor.points, factor.reason)
            .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    if response.process_lifetime_only {
        writeln!(
            output,
            "Detail source: current agent process (last {} emitted alerts); summary checkpoints do not contain this record.",
            response.detail_capacity
        )
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    } else {
        writeln!(
            output,
            "Detail source: opt-in local alert store; supporting source-event bodies are not stored with this alert."
        )
        .map_err(|error| format!("failed to write alert detail: {error}"))?;
    }
    Ok(())
}

fn write_human_status(
    output: &mut impl Write,
    status: &StatusResponse,
    style: OutputStyle,
) -> Result<(), String> {
    let result = (|| -> io::Result<()> {
        writeln!(
            output,
            "{}Status:{} {}running{}",
            style.label(),
            style.reset(),
            style.success(),
            style.reset()
        )?;
        let report = darkaegis_protocol::coverage::CoverageReport::from_status(status);
        writeln!(
            output,
            "{} · dactl coverage for details",
            coverage::summary(&report)
        )?;
        writeln!(output, "{}", coverage::restart(&report))?;
        writeln!(
            output,
            "{}Version:{} {}",
            style.label(),
            style.reset(),
            status.agent_version
        )?;
        writeln!(
            output,
            "{}PID:{} {}",
            style.label(),
            style.reset(),
            status.pid
        )?;
        writeln!(
            output,
            "{}Uptime:{} {} seconds",
            style.label(),
            style.reset(),
            status.uptime_seconds
        )?;
        writeln!(
            output,
            "{}Configuration:{} {}",
            style.label(),
            style.reset(),
            status.config_source
        )?;

        let identity = &status.identity_context;
        writeln!(
            output,
            "{}",
            authentication::health(&identity.authentication)
        )?;
        writeln!(
            output,
            "User/group context: configured {} | active {} | names {} | snapshots {} | observed {} | queue omissions {} | unavailable snapshots {} | rate limited {}",
            identity.configured,
            identity.active,
            identity.account_names,
            identity.process_snapshots,
            identity.events_normalized,
            identity.queue_drops,
            identity.snapshots_unavailable,
            identity.snapshots_rate_limited
        )?;
        let interpreter = &status.interpreter_evidence;
        let mutation = &status.persistence_evidence;
        writeln!(
            output,
            "Persistence evidence: configured {} | active {} | scopes {} | selections {} | observed {} | missing exec {} | source {}",
            mutation.configured,
            mutation.active,
            mutation.scopes,
            mutation.targets,
            mutation.events_normalized,
            mutation.unbound_events,
            mutation.last_error.as_deref().unwrap_or("none")
        )?;
        if mutation.configured {
            writeln!(
                output,
                "Persistence recovery: attachment {} | recoveries {} | waiting {} | restart required {} | last gap {} | source gaps {} | ring loss {} | delivery loss {}",
                mutation.source_generation,
                mutation.recoveries,
                mutation.waiting_for_scope,
                mutation.failure_latched,
                mutation.last_gap.as_deref().unwrap_or("none"),
                mutation.source_failures,
                mutation.ring_drops,
                mutation.queue_events_dropped
            )?;
        }
        writeln!(
            output,
            "Interpreter evidence: configured {} | active {} | scopes {} | runtimes {} | observed {} | binding gaps {} | source {}",
            interpreter.configured,
            interpreter.active,
            interpreter.scopes,
            interpreter.runtimes,
            interpreter.events_normalized,
            interpreter.binding_refusals,
            interpreter.last_error.as_deref().unwrap_or("none")
        )?;
        for line in runtime_context::lines(interpreter) {
            writeln!(output, "{line}")?;
        }
        let telemetry = if status.telemetry_modules.is_empty() {
            "none".to_owned()
        } else {
            status.telemetry_modules.join(", ")
        };
        let telemetry_style = if status.telemetry_modules.is_empty() {
            style.warning()
        } else {
            style.success()
        };
        writeln!(
            output,
            "{}Telemetry:{} {telemetry_style}{telemetry}{}",
            style.label(),
            style.reset(),
            style.reset()
        )?;

        let (network_collector, network_collector_style) = if status.network.collector_active {
            ("active", style.success())
        } else if status.network.collector_available {
            ("available, inactive", style.muted())
        } else {
            ("unavailable", style.warning())
        };
        writeln!(
            output,
            "{}Network collector:{} {network_collector_style}{network_collector}{}",
            style.label(),
            style.reset(),
            style.reset()
        )?;
        let capabilities = enabled_names(&[
            ("inbound", status.network.capabilities.inbound),
            ("outbound", status.network.capabilities.outbound),
            ("tcp", status.network.capabilities.tcp),
            ("udp", status.network.capabilities.udp),
            (
                "failed_attempts",
                status.network.capabilities.failed_attempts,
            ),
        ]);
        writeln!(
            output,
            "{}Network capabilities:{} {capabilities}",
            style.label(),
            style.reset()
        )?;
        let effective_capture = enabled_names(&[
            ("inbound", status.network.effective_capture.inbound),
            ("outbound", status.network.effective_capture.outbound),
            ("tcp", status.network.effective_capture.tcp),
            ("udp", status.network.effective_capture.udp),
            (
                "failed_attempts",
                status.network.effective_capture.failed_attempts,
            ),
        ]);
        writeln!(
            output,
            "{}Network capture active:{} {effective_capture}",
            style.label(),
            style.reset()
        )?;
        let enrichments = enabled_names(&[
            (
                "dns_association",
                status.network.active_enrichments.dns_association,
            ),
            ("asn", status.network.active_enrichments.asn),
            ("geo_ip", status.network.active_enrichments.geo_ip),
            (
                "threat_reputation",
                status.network.active_enrichments.threat_reputation,
            ),
            (
                "tls_metadata",
                status.network.active_enrichments.tls_metadata,
            ),
            (
                "destination_rarity",
                status.network.active_enrichments.destination_rarity,
            ),
            (
                "process_destination_baseline",
                status
                    .network
                    .active_enrichments
                    .process_destination_baseline,
            ),
        ]);
        writeln!(
            output,
            "{}Network enrichments active:{} {enrichments}",
            style.label(),
            style.reset()
        )?;
        let external_lookups = if status.network.external_lookups_active {
            "active"
        } else {
            "inactive"
        };
        writeln!(
            output,
            "{}External network lookups:{} {external_lookups}",
            style.label(),
            style.reset()
        )?;
        let queue_capacity = status
            .network
            .queue_capacity
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string());
        let udp_window = status
            .network
            .udp_duplicate_window_seconds
            .map_or_else(|| "inactive".to_owned(), |value| format!("{value} seconds"));
        writeln!(
            output,
            "{}Network queue capacity:{} {queue_capacity}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}UDP duplicate window:{} {udp_window}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}Network events normalized:{} {}",
            style.label(),
            style.reset(),
            status.network.events_normalized
        )?;
        writeln!(
            output,
            "{}Network events normalized by direction:{} inbound={}, outbound={}",
            style.label(),
            style.reset(),
            status.network.inbound_events_normalized,
            status.network.outbound_events_normalized
        )?;
        writeln!(
            output,
            "{}Network events dropped in kernel:{} {}",
            style.label(),
            style.reset(),
            status.network.kernel_events_dropped
        )?;
        writeln!(
            output,
            "{}Network kernel correlation failures:{} {}",
            style.label(),
            style.reset(),
            status.network.kernel_correlation_failures
        )?;
        writeln!(
            output,
            "{}Network events dropped at queue:{} {}",
            style.label(),
            style.reset(),
            status.network.queue_events_dropped
        )?;

        let (filesystem_collector, filesystem_collector_style) =
            if status.filesystem.collector_active {
                ("active", style.success())
            } else if status.filesystem.collector_available {
                ("available, inactive", style.muted())
            } else {
                ("unavailable", style.warning())
            };
        writeln!(
            output,
            "{}Filesystem collector:{} {filesystem_collector_style}{filesystem_collector}{}",
            style.label(),
            style.reset(),
            style.reset()
        )?;
        let input = &status.filesystem.input_access;
        writeln!(
            output,
            "Input file access: configured {} | active {} | directories {} | observed {} | coalesced {} ({}s) | queue drops {}",
            input.configured,
            input.active,
            input.directories,
            input.events_normalized,
            input.events_coalesced,
            input.coalesce_window_seconds,
            input.queue_events_dropped
        )?;
        writeln!(
            output,
            "Input access gaps: kernel {} | paths {} | attribution {} | source {}",
            input.kernel_queue_overflows,
            input.path_resolution_losses,
            input.attribution_losses,
            input.last_error.as_deref().unwrap_or("none")
        )?;
        let filesystem_capabilities = enabled_names(&[
            ("close_write", status.filesystem.capabilities.close_write),
            (
                "service_unit_creation",
                status.filesystem.capabilities.service_unit_creation,
            ),
            (
                "executable_creation",
                status.filesystem.capabilities.executable_creation,
            ),
            (
                "executable_permission_change",
                status.filesystem.capabilities.executable_permission_change,
            ),
            (
                "temporary_execution",
                status.filesystem.capabilities.temporary_execution,
            ),
            ("rename", status.filesystem.capabilities.rename),
            ("deletion", status.filesystem.capabilities.deletion),
        ]);
        writeln!(
            output,
            "{}Filesystem capabilities:{} {filesystem_capabilities}",
            style.label(),
            style.reset()
        )?;
        let filesystem_capture = enabled_names(&[
            (
                "system_configuration_writes",
                status
                    .filesystem
                    .effective_capture
                    .system_configuration_writes,
            ),
            (
                "service_unit_writes",
                status.filesystem.effective_capture.service_unit_writes,
            ),
            (
                "service_unit_creation",
                status.filesystem.effective_capture.service_unit_creation,
            ),
            (
                "scheduled_task_writes",
                status.filesystem.effective_capture.scheduled_task_writes,
            ),
            (
                "ssh_configuration_writes",
                status.filesystem.effective_capture.ssh_configuration_writes,
            ),
            (
                "authorized_keys_writes",
                status.filesystem.effective_capture.authorized_keys_writes,
            ),
            (
                "sudoers_writes",
                status.filesystem.effective_capture.sudoers_writes,
            ),
            (
                "shell_startup_writes",
                status.filesystem.effective_capture.shell_startup_writes,
            ),
            (
                "privileged_binary_writes",
                status.filesystem.effective_capture.privileged_binary_writes,
            ),
            (
                "temporary_execution",
                status.filesystem.effective_capture.temporary_execution,
            ),
        ]);
        writeln!(
            output,
            "{}Filesystem capture active:{} {filesystem_capture}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}Additional filesystem roots active:{} {}",
            style.label(),
            style.reset(),
            status.filesystem.effective_capture.additional_watch_paths
        )?;
        let filesystem_queue_capacity = status
            .filesystem
            .queue_capacity
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string());
        writeln!(
            output,
            "{}Filesystem queue capacity:{} {filesystem_queue_capacity}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}Filesystem events normalized:{} {}",
            style.label(),
            style.reset(),
            status.filesystem.events_normalized
        )?;
        writeln!(
            output,
            "{}Filesystem loss counters:{} kernel_overflows={}, path_resolution={}, attribution={}, queue_drops={}",
            style.label(),
            style.reset(),
            status.filesystem.kernel_queue_overflows,
            status.filesystem.path_resolution_losses,
            status.filesystem.attribution_losses,
            status.filesystem.queue_events_dropped
        )?;
        if let Some(line) = recording_health::file_line(
            status.filesystem.attribution_losses,
            &status.filesystem.attribution_loss_causes,
        ) {
            writeln!(output, "{line}")?;
        }
        for line in recording_health::history_lines(&status.event_history) {
            writeln!(output, "{line}")?;
        }
        writeln!(
            output,
            "{}Filesystem events filtered by policy:{} {}",
            style.label(),
            style.reset(),
            status.filesystem.events_filtered
        )?;
        writeln!(
            output,
            "{}Temporary-execution health:{} process_drops={}, unconfirmed_candidates={}, correlation_losses={}",
            style.label(),
            style.reset(),
            status.filesystem.temporary_execution_process_events_dropped,
            status.filesystem.temporary_execution_unconfirmed_candidates,
            status.filesystem.temporary_execution_correlation_losses
        )?;

        let behavior_categories = if status.detection.behavior_categories.is_empty() {
            "none".to_owned()
        } else {
            status
                .detection
                .behavior_categories
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let taxonomy_version = if status.detection.behavior_taxonomy_version == 0 {
            "unavailable".to_owned()
        } else {
            status.detection.behavior_taxonomy_version.to_string()
        };
        let alert_schema_version = if status.detection.alert_schema_version == 0 {
            "unavailable".to_owned()
        } else {
            status.detection.alert_schema_version.to_string()
        };
        writeln!(
            output,
            "{}Detection taxonomy:{} version={}, alert_schema={}, categories={}",
            style.label(),
            style.reset(),
            taxonomy_version,
            alert_schema_version,
            behavior_categories,
        )?;
        let risk_scoring = if status.detection.risk_scoring_available {
            format!(
                "model={}, range=0-100, bands=informational:0-19,low:20-39,medium:40-59,high:60-79,critical:80-100",
                status.detection.risk_score_model_version,
            )
        } else {
            "unavailable".to_owned()
        };
        writeln!(
            output,
            "{}Transparent risk scoring:{} {risk_scoring}",
            style.label(),
            style.reset()
        )?;

        let detection_capabilities = enabled_names(&[
            (
                "download_to_execute",
                status.detection.download_to_execute_available,
            ),
            (
                "root_real_uid_transition",
                status.detection.root_real_uid_transition_available,
            ),
            (
                "effective_root_transition",
                status.detection.effective_root_transition_available,
            ),
            (
                "executable_memory_fault",
                status.detection.executable_memory_fault_available,
            ),
        ]);
        let detection_active = enabled_names(&[
            (
                "download_to_execute",
                status.detection.download_to_execute_active,
            ),
            (
                "root_real_uid_transition",
                status.detection.root_real_uid_transition_active,
            ),
            (
                "effective_root_transition",
                status.detection.effective_root_transition_active,
            ),
            (
                "executable_memory_fault",
                status.detection.executable_memory_fault_active,
            ),
        ]);
        writeln!(
            output,
            "{}Detection capabilities:{} {detection_capabilities}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}Telemetry-gated detection rules active:{} {detection_active}",
            style.label(),
            style.reset()
        )?;
        let detection_window = status
            .detection
            .download_to_execute_window_seconds
            .map_or_else(|| "inactive".to_owned(), |value| format!("{value} seconds"));
        let detection_capacity = status
            .detection
            .download_to_execute_capacity
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string());
        writeln!(
            output,
            "{}Download-to-execute correlation:{} window={}, capacity={}, tracked_downloaders={}, pending_downloads={}",
            style.label(),
            style.reset(),
            detection_window,
            detection_capacity,
            status.detection.tracked_downloaders,
            status.detection.pending_downloads,
        )?;
        writeln!(
            output,
            "{}Detection correlation counters:{} expired={}, losses={}",
            style.label(),
            style.reset(),
            status.detection.expired_candidates,
            status.detection.correlation_losses,
        )?;
        let exploit_window = status
            .detection
            .executable_memory_fault_window_seconds
            .map_or_else(|| "inactive".to_owned(), |value| format!("{value} seconds"));
        let exploit_capacity = status
            .detection
            .executable_memory_fault_capacity
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string());
        writeln!(
            output,
            "{}Executable-memory fault correlation:{} window={}, capacity={}, tracked_precursors={}, tracked_faults={}, image_context={}, tracked_image_postures={}, process_access_context={}, tracked_process_access={}, network_context={}, tracked_network={}, privilege_context={}, tracked_privilege={}, persistence_context={}, tracked_persistence={}",
            style.label(),
            style.reset(),
            exploit_window,
            exploit_capacity,
            status.detection.tracked_executable_memory_precursors,
            status.detection.tracked_recent_fatal_faults,
            if status
                .detection
                .executable_memory_fault_image_context_active
            {
                "active"
            } else {
                "inactive"
            },
            status.detection.tracked_executable_image_postures,
            if status
                .detection
                .executable_memory_fault_process_access_context_active
            {
                "active"
            } else {
                "inactive"
            },
            status.detection.tracked_process_access_contexts,
            if status
                .detection
                .executable_memory_fault_network_context_active
            {
                "active"
            } else {
                "inactive"
            },
            status.detection.tracked_network_contexts,
            if status
                .detection
                .executable_memory_fault_privilege_context_active
            {
                "active"
            } else {
                "inactive"
            },
            status.detection.tracked_privilege_contexts,
            if status
                .detection
                .executable_memory_fault_persistence_context_active
            {
                "active"
            } else {
                "inactive"
            },
            status.detection.tracked_persistence_contexts,
        )?;
        writeln!(
            output,
            "{}Executable-memory fault counters:{} expired_precursors={}, expired_faults={}, losses={}, expired_image_postures={}, image_posture_losses={}, expired_process_access={}, process_access_losses={}, expired_network={}, network_losses={}, expired_privilege={}, privilege_losses={}, expired_persistence={}, persistence_losses={}",
            style.label(),
            style.reset(),
            status.detection.expired_executable_memory_precursors,
            status.detection.expired_recent_fatal_faults,
            status.detection.executable_memory_fault_correlation_losses,
            status.detection.expired_executable_image_postures,
            status.detection.executable_image_posture_correlation_losses,
            status.detection.expired_process_access_contexts,
            status.detection.process_access_context_correlation_losses,
            status.detection.expired_network_contexts,
            status.detection.network_context_correlation_losses,
            status.detection.expired_privilege_contexts,
            status.detection.privilege_context_correlation_losses,
            status.detection.expired_persistence_contexts,
            status.detection.persistence_context_correlation_losses,
        )?;

        let baseline_state = if status.baseline.active {
            "active"
        } else if status.baseline.available {
            "available, inactive"
        } else {
            "unavailable"
        };
        writeln!(
            output,
            "{}Host baseline:{} {baseline_state}",
            style.label(),
            style.reset(),
        )?;
        if let Some(snapshot) = status.baseline.snapshot {
            let persistence = if status.baseline.persistence_active {
                "local_file"
            } else {
                "memory_only"
            };
            writeln!(
                output,
                "{}Host baseline lifecycle:{} phase={}, maturity={}, auto_seal={}, broad_path_history_opt_in={}, persistence={}, assessments={}",
                style.label(),
                style.reset(),
                host_baseline_phase(snapshot.phase),
                host_baseline_maturity(snapshot.maturity),
                status.baseline.auto_seal,
                status.baseline.executable_path_history_enabled,
                persistence,
                status.baseline.assessments_published,
            )?;
            if status.baseline.persistence_active {
                writeln!(
                    output,
                    "{}Host baseline persistence:{} loaded={}, dirty={}, checkpoint_interval_seconds={}, checkpoints={}, failures={}",
                    style.label(),
                    style.reset(),
                    status.baseline.persistence_loaded,
                    status.baseline.persistence_dirty,
                    status
                        .baseline
                        .checkpoint_interval_seconds
                        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                    status.baseline.checkpoints_written,
                    status.baseline.checkpoint_failures,
                )?;
            }
            if let Some(half_life_seconds) = snapshot.decay_half_life_seconds {
                writeln!(
                    output,
                    "{}Host baseline decay:{} half_life_seconds={}, anchor_unix_ns={}, cycles={}, entries_removed={}, monitoring_refreshes={}",
                    style.label(),
                    style.reset(),
                    half_life_seconds,
                    snapshot
                        .decay_anchor_unix_ns
                        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                    snapshot.decay_cycles_applied,
                    snapshot.decayed_entries_removed,
                    snapshot.monitoring_refreshes,
                )?;
            }
            writeln!(
                output,
                "{}Host baseline exclusions:{} process_commands={}, executable_paths={}",
                style.label(),
                style.reset(),
                status.baseline.excluded_process_commands,
                status.baseline.excluded_executable_paths,
            )?;
            writeln!(
                output,
                "{}Host baseline maintenance:{} active={}, remaining_seconds={}, allowed_paths={}, admitted={}, capacity_rejected={}",
                style.label(),
                style.reset(),
                status.baseline.maintenance.active,
                status
                    .baseline
                    .maintenance
                    .remaining_seconds
                    .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
                status.baseline.maintenance.allowed_executable_paths,
                status.baseline.maintenance.admitted_observations,
                status.baseline.maintenance.capacity_rejections,
            )?;
            writeln!(
                output,
                "{}Host baseline learning:{} presented={}, accepted={}, high_risk_rejected={}, administratively_excluded={}, capacity_rejected={}",
                style.label(),
                style.reset(),
                snapshot.learning_observations,
                snapshot.accepted_learning_observations,
                snapshot.high_risk_rejections,
                snapshot.administrative_exclusions,
                snapshot.capacity_rejections,
            )?;
            writeln!(
                output,
                "{}Host network baseline:{} active={}, presented={}, accepted={}, policy_excluded={}, capacity_rejected={}",
                style.label(),
                style.reset(),
                snapshot.network_activity_enabled,
                snapshot.network_learning_observations,
                snapshot.accepted_network_learning_observations,
                snapshot.network_policy_exclusions,
                snapshot.network_capacity_rejections,
            )?;
            writeln!(
                output,
                "{}Host file baseline:{} active={}, presented={}, accepted={}, high_risk_rejected={}, administratively_excluded={}, context_unavailable={}, capacity_rejected={}",
                style.label(),
                style.reset(),
                snapshot.file_activity_enabled,
                snapshot.file_learning_observations,
                snapshot.accepted_file_learning_observations,
                snapshot.file_high_risk_rejections,
                snapshot.file_administrative_exclusions,
                snapshot.file_context_unavailable,
                snapshot.file_capacity_rejections,
            )?;
            writeln!(
                output,
                "{}Host baseline retained:{} processes={}, paths={}, parent_child={}, user_process={}, process_destination={}, destination_ip={}, destination_port={}, process_file_path={}, key_bytes={}/{}",
                style.label(),
                style.reset(),
                snapshot.retained_processes,
                snapshot.retained_executable_paths,
                snapshot.retained_parent_child_relationships,
                snapshot.retained_user_process_relationships,
                snapshot.retained_process_destination_relationships,
                snapshot.retained_destination_ips,
                snapshot.retained_destination_ports,
                snapshot.retained_process_file_path_relationships,
                snapshot.retained_key_bytes,
                snapshot.max_key_bytes,
            )?;
            writeln!(
                output,
                "{}Host baseline retained observations:{} process={}, path={}, parent_child={}, user_process={}, process_destination={}, destination_ip={}, destination_port={}, process_file_path={}",
                style.label(),
                style.reset(),
                snapshot.retained_process_observations,
                snapshot.retained_executable_path_observations,
                snapshot.retained_parent_child_observations,
                snapshot.retained_user_process_observations,
                snapshot.retained_process_destination_observations,
                snapshot.retained_destination_ip_observations,
                snapshot.retained_destination_port_observations,
                snapshot.retained_process_file_path_observations,
            )?;
        }

        let (signal_collector, signal_collector_style) = if status.signal_context.collector_active {
            ("active", style.success())
        } else if status.signal_context.collector_available {
            ("available, inactive", style.muted())
        } else {
            ("unavailable", style.warning())
        };
        writeln!(
            output,
            "{}Signal-context collector:{} {signal_collector_style}{signal_collector}{}",
            style.label(),
            style.reset(),
            style.reset()
        )?;
        let signal_capabilities = enabled_names(&[
            (
                "process_faults",
                status.signal_context.capabilities.process_faults,
            ),
            (
                "privilege_changes",
                status.signal_context.capabilities.privilege_changes,
            ),
            (
                "memory_activity",
                status.signal_context.capabilities.memory_activity,
            ),
            (
                "executable_images",
                status.signal_context.capabilities.executable_images,
            ),
            (
                "process_access",
                status.signal_context.capabilities.process_access,
            ),
        ]);
        writeln!(
            output,
            "{}Signal-context capabilities:{} {signal_capabilities}",
            style.label(),
            style.reset()
        )?;
        let signal_capture = enabled_names(&[
            (
                "process_faults",
                status.signal_context.effective_capture.process_faults,
            ),
            (
                "privilege_changes",
                status.signal_context.effective_capture.privilege_changes,
            ),
            (
                "memory_activity",
                status.signal_context.effective_capture.memory_activity,
            ),
            (
                "executable_images",
                status.signal_context.effective_capture.executable_images,
            ),
            (
                "process_access",
                status.signal_context.effective_capture.process_access,
            ),
        ]);
        writeln!(
            output,
            "{}Signal-context capture active:{} {signal_capture}",
            style.label(),
            style.reset()
        )?;
        writeln!(
            output,
            "{}Signal contexts:{} faults={}, memory={}, images={}, process_access={}, published={}, privilege_events={}",
            style.label(),
            style.reset(),
            status.signal_context.process_faults_normalized,
            status.signal_context.memory_events_normalized,
            status.signal_context.executable_images_normalized,
            status.signal_context.process_access_events_normalized,
            status.signal_context.contexts_published,
            status.signal_context.privilege_events_normalized,
        )?;
        let executable_image_queue_capacity = status
            .signal_context
            .executable_image_queue_capacity
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string());
        writeln!(
            output,
            "{}Executable-image enrichment:{} candidates={}, failures={}, queue_capacity={}, queue_drops={}",
            style.label(),
            style.reset(),
            status.signal_context.executable_image_candidates_observed,
            status.signal_context.executable_image_enrichment_failures,
            executable_image_queue_capacity,
            status.signal_context.executable_image_queue_events_dropped,
        )?;
        writeln!(
            output,
            "{}Signal-context loss counters:{} kernel_drops={}, attribution={}, signal_correlation={}, privilege_drops={}, privilege_correlation={}, privilege_attribution={}, memory_drops={}, memory_correlation={}",
            style.label(),
            style.reset(),
            status.signal_context.kernel_events_dropped,
            status.signal_context.attribution_losses,
            status.signal_context.signal_correlation_losses,
            status.signal_context.privilege_events_dropped,
            status.signal_context.privilege_correlation_failures,
            status.signal_context.privilege_attribution_losses,
            status.signal_context.memory_events_dropped,
            status.signal_context.memory_correlation_failures,
        )?;
        writeln!(
            output,
            "{}Signal-context events filtered by policy:{} {}",
            style.label(),
            style.reset(),
            status.signal_context.events_filtered,
        )?;

        writeln!(
            output,
            "{}Process arguments (sensitive opt-in):{} active={}, observed={}, retained={}/{}, read_failures={}, ring_drops={}, graph_skips={}, decode_failures={}",
            style.label(),
            style.reset(),
            status.process_arguments.active,
            status.process_arguments.observed,
            status.process_arguments.retained,
            status
                .process_arguments
                .cache_capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            status.process_arguments.read_failures,
            status.process_arguments.ring_drops,
            status.process_arguments.graph_skips,
            status.process_arguments.decode_failures,
        )?;

        let coverage = &status.canonical_exec_coverage;
        let coverage_state = match (coverage.publisher, coverage.scope) {
            (
                darkaegis_protocol::CanonicalExecPublisher::Inactive,
                darkaegis_protocol::CanonicalExecCoverageScope::Inactive,
            ) => "inactive",
            (
                darkaegis_protocol::CanonicalExecPublisher::ProcessCollector,
                darkaegis_protocol::CanonicalExecCoverageScope::CurrentAttachmentOnly,
            ) => "process collector, current attachment only",
            _ => "inconsistent source/scope",
        };
        let history_gap = match (coverage.publisher, coverage.prior_history_gap_unproven) {
            (darkaegis_protocol::CanonicalExecPublisher::Inactive, _) => "not observed",
            (_, true) => "yes",
            (_, false) => "inconsistent: no continuity proof",
        };
        let coverage_start = coverage
            .coverage_not_before_unix_ms
            .map_or_else(|| "unavailable".to_owned(), timestamp::local_datetime);
        let missing_fork = coverage
            .missing_fork_observations
            .map_or_else(|| "unmeasured".to_owned(), |count| count.to_string());
        let unavailable_generations = coverage
            .generation_unavailable_execs_observed
            .map_or_else(|| "inactive".to_owned(), |count| count.to_string());
        writeln!(
            output,
            "{}Canonical exec coverage:{} {coverage_state}; reporting boundary: {coverage_start}; earlier history unproven: {history_gap}",
            style.label(),
            style.reset(),
        )?;
        writeln!(
            output,
            "{}Exact-exec evidence limits:{} main-file proof published={}, memfd provenance verified={}, missing-fork observations={missing_fork}, generation-unavailable execs observed={unavailable_generations}",
            style.label(),
            style.reset(),
            coverage.exact_file_proof_published,
            coverage.memfd_exec_provenance_verified,
        )?;

        let current_exec_state = if status.current_exec.collector_active {
            "active"
        } else if status.current_exec.collector_available {
            "available, inactive"
        } else {
            "unavailable"
        };
        writeln!(
            output,
            "{}Current-exec metadata source:{} {current_exec_state}",
            style.label(),
            style.reset(),
        )?;
        writeln!(
            output,
            "{}Current-exec source healthy:{} {} (state capacity: {})",
            style.label(),
            style.reset(),
            status.current_exec.source_healthy,
            status
                .current_exec
                .state_capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
        )?;
        writeln!(
            output,
            "{}Current-exec records:{} observed={}, current={}, stale_or_missing={}",
            style.label(),
            style.reset(),
            status.current_exec.events_observed,
            status.current_exec.current_matches,
            status.current_exec.stale_or_missing,
        )?;
        writeln!(
            output,
            "{}Current-exec loss counters:{} read={}, update={}, ring={}, exit_read={}, exit_delete={}",
            style.label(),
            style.reset(),
            status.current_exec.read_failures,
            status.current_exec.update_failures,
            status.current_exec.ring_drops,
            status.current_exec.exit_read_failures,
            status.current_exec.exit_delete_failures,
        )?;
        let graph_state = if status.current_exec.graph_bridge_active {
            "active (observe-only)"
        } else if status.current_exec.graph_bridge_available {
            "available, inactive"
        } else {
            "unavailable"
        };
        writeln!(
            output,
            "{}Exec/graph bridge:{} {graph_state}; healthy={}, observed={}, current={}, stale_or_missing={}, inspection_refusals={}, unpublished_candidates={}, candidate_refusals={}",
            style.label(),
            style.reset(),
            status.current_exec.graph_bridge_source_healthy,
            status.current_exec.graph_bridge_events_observed,
            status.current_exec.graph_bridge_current_matches,
            status.current_exec.graph_bridge_stale_or_missing,
            status.current_exec.graph_bridge_inspection_refusals,
            status.current_exec.graph_bridge_candidates_normalized,
            status.current_exec.graph_bridge_candidate_refusals,
        )?;
        writeln!(
            output,
            "{}Exec/graph bridge counters:{} source_read={}, ring_drops={}, graph_refusals={}",
            style.label(),
            style.reset(),
            status.current_exec.graph_bridge_source_read_failures,
            status.current_exec.graph_bridge_ring_drops,
            status.current_exec.graph_bridge_graph_refusals,
        )?;
        writeln!(
            output,
            "{}Missing-fork observer:{} active={}, observed={}, current_candidates={}, kernel_observed={} (observe-only)",
            style.label(),
            style.reset(),
            status.current_exec.graph_missing_fork_observer_active,
            status.current_exec.graph_missing_fork_events_observed,
            status.current_exec.graph_missing_fork_candidates_normalized,
            status.current_exec.graph_missing_fork_kernel_observed,
        )?;
        writeln!(
            output,
            "{}Ordered exec/exit observer:{} active={}, exits_observed={} (observe-only)",
            style.label(),
            style.reset(),
            status.current_exec.graph_ordered_lifecycle_observer_active,
            status.current_exec.graph_ordered_lifecycle_exits_observed,
        )?;
        let work = &status.current_exec.graph_ordered_work;
        writeln!(
            output,
            "{}Ordered lifecycle work gate:{} active={}, stop_reason={}, capacity={}, active_tasks={}, boundary_capacity={}, retained_boundaries={}, execs={}, exits={}, retired={}, untracked_exits={}, superseded={}, eligible={}, refused={}, replay_refusals={}, boundary_capacity_failures={}, failures={} (observe-only)",
            style.label(),
            style.reset(),
            work.active,
            work.stop_reason.as_deref().unwrap_or("none"),
            work.capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            work.active_tasks,
            work.boundary_capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            work.retained_boundaries,
            work.execs,
            work.exits,
            work.retired,
            work.untracked_exits,
            work.superseded,
            work.eligible_completions,
            work.refused_completions,
            work.replay_refusals,
            work.boundary_capacity_failures,
            work.failures,
        )?;
        let journal = &status.current_exec.graph_ordered_journal;
        writeln!(
            output,
            "{}Ordered lifecycle journal:{} active={}, continuity_status={}, canonical_replay_eligible={}, stop_reason={}, queue_capacity={}, batch_records={}, enqueued={}, synced={}, batches={}, post_sync_health_checks={}, post_sync_health_failures={}, queue_drops={}, abandoned={}, max_sync_ns={} (experimental, observe-only)",
            style.label(),
            style.reset(),
            journal.active,
            journal.continuity_status.as_str(),
            journal.canonical_replay_eligible,
            journal.stop_reason.as_deref().unwrap_or("none"),
            journal
                .queue_capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            journal
                .batch_records
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            journal.records_enqueued,
            journal.records_synced,
            journal.batches_synced,
            journal.post_sync_health_checks,
            journal.post_sync_health_failures,
            journal.queue_drops,
            journal.records_abandoned,
            journal.max_sync_ns,
        )?;

        writeln!(
            output,
            "{}Local alerts emitted:{} {}",
            style.label(),
            style.reset(),
            status.local_alerts_emitted
        )?;
        writeln!(
            output,
            "{}Local alerts suppressed:{} {}",
            style.label(),
            style.reset(),
            status.local_alerts_suppressed
        )?;
        for line in recording_health::alert_lines(status.alert_rate_limit.as_ref()) {
            writeln!(output, "{line}")?;
        }
        for line in recording_health::file_actor_lines(status.file_actor.as_ref()) {
            writeln!(output, "{line}")?;
        }
        let history = &status.alert_history;
        writeln!(
            output,
            "{}Alert summary history:{} {} loaded={} retained={} evicted={} dirty={} checkpoint_failures={} read_error={} retention_days={}",
            style.label(),
            style.reset(),
            if history.active {
                "protected local state"
            } else {
                "memory only"
            },
            history.loaded_from_disk,
            history.retained,
            history.evicted,
            history.dirty,
            history.checkpoint_failures,
            history.read_error,
            history
                .retention_days
                .map_or_else(|| "inactive".to_owned(), |days| days.to_string()),
        )?;
        writeln!(
            output,
            "{}Full alert detail (process only):{} {}/{} retained",
            style.label(),
            style.reset(),
            history.details_retained,
            history.detail_capacity,
        )?;
        let store = &status.local_alert_store;
        writeln!(
            output,
            "{}Local full-alert store:{} {} retained={} committed={} queue_drops={} write_failures={} read_failures={} writer_stopped={} queue_capacity={} retention_days={} maintenance_interval_seconds={} maintenance_runs={} maintenance_failures={} records_pruned={}",
            style.label(),
            style.reset(),
            if store.active {
                "active"
            } else if store.available {
                "available, inactive"
            } else {
                "unavailable"
            },
            store.records_retained,
            store.writes_committed,
            store.queue_drops,
            store.write_failures,
            store.read_failures,
            store.writer_stopped,
            store
                .queue_capacity
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            store
                .retention_days
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            store
                .maintenance_interval_seconds
                .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
            store.maintenance_runs,
            store.maintenance_failures,
            store.records_pruned,
        )?;
        writeln!(
            output,
            "{}Cited fault evidence:{} {} pairs_committed={} missing_source={} queue_drops={} write_failures={} (exact local read: dactl alerts evidence ALERT_ID EVENT_ID)",
            style.label(),
            style.reset(),
            if store.fault_evidence_active {
                "active"
            } else if store.fault_evidence_available {
                "available, inactive"
            } else {
                "unavailable"
            },
            store.fault_evidence_pairs_committed,
            store.fault_evidence_missing_source,
            store.fault_evidence_queue_drops,
            store.fault_evidence_write_failures,
        )?;
        if store.active {
            writeln!(
                output,
                "{}Local storage limit scope:{} {LOCAL_STORE_MAIN_FILE_SCOPE}",
                style.warning(),
                style.reset(),
            )?;
        }
        writeln!(
            output,
            "{}IPC requests denied:{} {}",
            style.label(),
            style.reset(),
            status.ipc_requests_denied
        )?;
        writeln!(
            output,
            "{}Process events normalized:{} {} ({} exits)",
            style.label(),
            style.reset(),
            status.process_events_normalized,
            status.process_exit_events_normalized
        )?;
        writeln!(
            output,
            "{}Process identity:{} {}{}",
            style.label(),
            style.reset(),
            if status.process_identity.exact_enabled {
                "Exact kernel birth"
            } else {
                "Legacy fork/procfs"
            },
            if status.process_identity.exact_enabled && !status.process_identity.healthy {
                " (source degraded)"
            } else {
                ""
            }
        )?;
        if let Some(c) = status.process_identity.kernel_counters {
            writeln!(
                output,
                "Memfd syscall coverage: native x86-64; excluded compatibility-ABI observations={}",
                c[4]
            )?;
        }

        let drop_style = if status.process_events_dropped == 0 {
            style.success()
        } else {
            style.warning()
        };
        writeln!(
            output,
            "{}Process events dropped in kernel:{} {drop_style}{}{}",
            style.label(),
            style.reset(),
            status.process_events_dropped,
            style.reset()
        )?;
        Ok(())
    })();

    result.map_err(|error| format!("failed to write status output: {error}"))
}

fn enabled_names(values: &[(&str, bool)]) -> String {
    let enabled = values
        .iter()
        .filter_map(|(name, enabled)| enabled.then_some(*name))
        .collect::<Vec<_>>();
    if enabled.is_empty() {
        "none".to_owned()
    } else {
        enabled.join(", ")
    }
}

fn write_human_tree(
    output: &mut impl Write,
    response: &ProcessTreeResponse,
    style: OutputStyle,
) -> Result<(), String> {
    writeln!(
        output,
        "{}Observed process graph:{} {} of {} retained nodes shown (capacity {})",
        style.heading(),
        style.reset(),
        response.graph.returned_nodes,
        response.graph.retained_nodes,
        response.graph.max_retained_nodes,
    )
    .map_err(|error| format!("failed to write process tree: {error}"))?;
    if !response.exit_telemetry_available {
        writeln!(
            output,
            "{}Liveness:{} {}unknown; exited processes remain until bounded eviction{}",
            style.label(),
            style.reset(),
            style.warning(),
            style.reset()
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    } else {
        writeln!(
            output,
            "{}Liveness:{} {}tracked; networked exits retain bounded evidence{}",
            style.label(),
            style.reset(),
            style.success(),
            style.reset()
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    if response.graph.truncated {
        writeln!(
            output,
            "{}Output: truncated at a bounded response limit{}",
            style.warning(),
            style.reset()
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    if response.graph.roots.is_empty() {
        writeln!(
            output,
            "{}No process graph node is retained{}",
            style.muted(),
            style.reset()
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }

    for (index, root) in response.graph.roots.iter().enumerate() {
        if index != 0 {
            writeln!(output).map_err(|error| format!("failed to write process tree: {error}"))?;
        }
        write_human_tree_node(output, root, "", None, style)?;
    }
    for evidence in &response.interpreter_activities {
        writeln!(output, "{} | {}", evidence.summary(), evidence.limitation())
            .map_err(|e| e.to_string())?;
    }
    for evidence in &response.file_mutations {
        writeln!(output, "{} | {}", evidence.summary(), evidence.limitation())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn write_human_tree_page(
    output: &mut impl Write,
    response: &ProcessTreePageResponse,
    style: OutputStyle,
) -> Result<(), String> {
    writeln!(
        output,
        "{}Observed process graph page:{} {} of {} scoped nodes shown from offset {} ({} total retained, capacity {})",
        style.heading(),
        style.reset(),
        response.page.returned_nodes,
        response.page.scoped_nodes,
        response.page.offset,
        response.page.retained_nodes,
        response.page.max_retained_nodes,
    )
    .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    writeln!(
        output,
        "{}Layout:{} flat PID order; parent identity links records across pages",
        style.label(),
        style.reset(),
    )
    .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    if !response.exit_telemetry_available {
        writeln!(
            output,
            "{}Liveness unknown; exited processes remain until retention eviction{}",
            style.warning(),
            style.reset(),
        )
        .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    }
    if response.page.evidence_truncated {
        writeln!(
            output,
            "{}Some network or filesystem evidence was omitted by response limits{}",
            style.warning(),
            style.reset(),
        )
        .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    }
    if response.page.nodes.is_empty() {
        writeln!(
            output,
            "{}No process records exist at this offset{}",
            style.muted(),
            style.reset(),
        )
        .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    } else {
        let last_index = response.page.nodes.len().saturating_sub(1);
        for (index, node) in response.page.nodes.iter().enumerate() {
            write_human_tree_node(output, node, "", Some(index == last_index), style)?;
        }
    }
    match response.page.next_offset {
        Some(next_offset) => writeln!(
            output,
            "{}Next offset:{} {next_offset}",
            style.label(),
            style.reset(),
        ),
        None => writeln!(
            output,
            "{}Page status:{} complete",
            style.label(),
            style.reset(),
        ),
    }
    .map_err(|error| format!("failed to write process-tree page: {error}"))?;
    writeln!(
        output,
        "{}Consistency:{} live view; restart at offset 0 if scoped totals change between requests",
        style.label(),
        style.reset(),
    )
    .map_err(|error| format!("failed to write process-tree page: {error}"))
}

fn write_human_features(
    output: &mut impl Write,
    response: &ProcessFeaturesResponse,
    style: OutputStyle,
) -> Result<(), String> {
    writeln!(
        output,
        "{}Feature schema:{} {}",
        style.label(),
        style.reset(),
        response.vector.schema_version
    )
    .map_err(|error| format!("failed to write process features: {error}"))?;
    writeln!(
        output,
        "{}Process:{} pid={} start_monotonic_ns={}",
        style.label(),
        style.reset(),
        response.vector.process.pid,
        response
            .vector
            .process
            .start_time_monotonic_ns
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
    )
    .map_err(|error| format!("failed to write process features: {error}"))?;

    let local_history = rarity_context::coverage(&response.vector.values);
    writeln!(
        output,
        "{}Local history:{} {}/{} rarity observations available; descriptive frequency only, not a threat or ML score",
        style.label(),
        style.reset(),
        local_history.available,
        local_history.total,
    )
    .map_err(|error| format!("failed to write process features: {error}"))?;

    for value in &response.vector.values {
        write!(
            output,
            "{}{}:{} ",
            style.command(),
            value.name,
            style.reset()
        )
        .map_err(|error| format!("failed to write process features: {error}"))?;
        match &value.observation {
            FeatureObservation::Binary { value } => write!(output, "{value}"),
            FeatureObservation::Categorical { value } => write!(output, "{value}"),
            FeatureObservation::Count { value } => write!(output, "{value}"),
            FeatureObservation::NormalizedContinuous { value_basis_points } => write!(
                output,
                "{}.{:04}",
                value_basis_points / NORMALIZED_FEATURE_SCALE,
                value_basis_points % NORMALIZED_FEATURE_SCALE
            ),
            FeatureObservation::Unavailable { reason } => {
                write!(
                    output,
                    "unavailable ({})",
                    feature_unavailable_reason(*reason)
                )
            }
        }
        .map_err(|error| format!("failed to write process features: {error}"))?;
        if !value.evidence.is_empty() {
            write!(output, " evidence=")
                .map_err(|error| format!("failed to write process features: {error}"))?;
            for (index, evidence) in value.evidence.iter().enumerate() {
                if index != 0 {
                    write!(output, ",")
                        .map_err(|error| format!("failed to write process features: {error}"))?;
                }
                match evidence {
                    FeatureEvidence::Event { event_id } => write!(output, "event:{event_id}"),
                    FeatureEvidence::Process { process } => write!(
                        output,
                        "process:{}:{}",
                        process.pid,
                        process
                            .start_time_monotonic_ns
                            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
                    ),
                }
                .map_err(|error| format!("failed to write process features: {error}"))?;
            }
        }
        writeln!(output).map_err(|error| format!("failed to write process features: {error}"))?;
    }
    Ok(())
}

const fn feature_unavailable_reason(reason: FeatureUnavailableReason) -> &'static str {
    match reason {
        FeatureUnavailableReason::ProcessNotObserved => "process_not_observed",
        FeatureUnavailableReason::GenerationMismatch => "generation_mismatch",
        FeatureUnavailableReason::GenerationUnavailable => "generation_unavailable",
        FeatureUnavailableReason::EvidenceUnavailable => "evidence_unavailable",
        FeatureUnavailableReason::AncestryIncomplete => "ancestry_incomplete",
        FeatureUnavailableReason::EvidenceTruncated => "evidence_truncated",
        FeatureUnavailableReason::NoQualifyingEvidence => "no_qualifying_evidence",
        FeatureUnavailableReason::BaselineUnavailable => "baseline_unavailable",
    }
}

fn write_human_tree_node(
    output: &mut impl Write,
    node: &ProcessTreeNode,
    prefix: &str,
    branch_is_last: Option<bool>,
    style: OutputStyle,
) -> Result<(), String> {
    write!(output, "{}{prefix}", style.muted())
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    match branch_is_last {
        Some(true) => write!(output, "└─ "),
        Some(false) => write!(output, "├─ "),
        None => Ok(()),
    }
    .map_err(|error| format!("failed to write process tree: {error}"))?;
    write!(output, "{}", style.reset())
        .map_err(|error| format!("failed to write process tree: {error}"))?;

    let command = node.command.as_deref().unwrap_or("[unobserved process]");
    let command_style = if node.command.is_some() {
        style.command()
    } else {
        style.muted()
    };
    let user_id = node.user_id.as_deref().unwrap_or("unavailable");
    let observed = node
        .last_exec_observed_unix_ns
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let start_time = node
        .start_time_monotonic_ns
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let state = if node.exit_observed_unix_ns.is_some() {
        "exited"
    } else {
        "active"
    };
    let exit_observed = node
        .exit_observed_unix_ns
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    writeln!(
        output,
        "{command_style}{command}{} {}pid={}{} {}start_monotonic_ns={start_time}{} {}ppid={}{} {}uid={}{} {}observed_unix_ns={observed}{} {}state={state}{} {}exit_observed_unix_ns={exit_observed}{}",
        style.reset(),
        style.label(),
        node.pid,
        style.reset(),
        style.label(),
        style.reset(),
        style.label(),
        node.parent_pid
            .map_or_else(|| "unavailable".to_owned(), |pid| pid.to_string()),
        style.reset(),
        style.label(),
        user_id,
        style.reset(),
        style.label(),
        style.reset(),
        style.label(),
        style.reset(),
        style.label(),
        style.reset(),
    )
    .map_err(|error| format!("failed to write process tree: {error}"))?;

    let child_prefix = match branch_is_last {
        Some(true) => format!("{prefix}   "),
        Some(false) => format!("{prefix}│  "),
        None => prefix.to_owned(),
    };
    for connection in &node.connections {
        let source = connection
            .source
            .map_or_else(|| "unavailable".to_owned(), |endpoint| endpoint.to_string());
        writeln!(
            output,
            "{}{child_prefix}   ↳ {}NETWORK{} {}protocol={}{} {}direction={}{} {}source={}{} {}destination={}{} {}outcome={}{}",
            style.muted(),
            style.heading(),
            style.reset(),
            style.label(),
            connection.protocol,
            style.reset(),
            style.label(),
            connection.direction,
            style.reset(),
            style.label(),
            source,
            style.reset(),
            style.label(),
            connection.destination,
            style.reset(),
            style.label(),
            connection.outcome,
            style.reset(),
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    if node.connections_truncated {
        let omitted = node
            .network_connections_observed
            .saturating_sub(node.connections.len() as u64);
        writeln!(
            output,
            "{}{child_prefix}   ↳ {omitted} older network observation(s) omitted{}",
            style.warning(),
            style.reset(),
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    for activity in &node.file_activities {
        let path = activity.path.escaped_display();
        let previous_path = activity
            .previous_path
            .as_ref()
            .map(|path| path.escaped_display());
        write!(
            output,
            "{}{child_prefix}   ↳ {}FILE{} {}operation={}{} {}path={}{}",
            style.muted(),
            style.heading(),
            style.reset(),
            style.label(),
            activity.operation,
            style.reset(),
            style.label(),
            path,
            style.reset(),
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
        if let Some(previous_path) = previous_path {
            write!(
                output,
                " {}previous_path={}{}",
                style.label(),
                previous_path,
                style.reset(),
            )
            .map_err(|error| format!("failed to write process tree: {error}"))?;
        }
        writeln!(
            output,
            " {}object_type={}{} {}observed_unix_ns={}{}",
            style.label(),
            activity.object_type,
            style.reset(),
            style.label(),
            activity.timestamp.observed_unix_ns,
            style.reset(),
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    if node.file_activities_truncated {
        let omitted = node
            .file_activities_observed
            .saturating_sub(node.file_activities.len() as u64);
        writeln!(
            output,
            "{}{child_prefix}   ↳ {omitted} older filesystem observation(s) omitted{}",
            style.warning(),
            style.reset(),
        )
        .map_err(|error| format!("failed to write process tree: {error}"))?;
    }
    let last_index = node.children.len().saturating_sub(1);
    for (index, child) in node.children.iter().enumerate() {
        write_human_tree_node(
            output,
            child,
            &child_prefix,
            Some(index == last_index),
            style,
        )?;
    }
    Ok(())
}

fn write_human_event(
    output: &mut impl Write,
    event: &Event,
    style: OutputStyle,
) -> Result<(), String> {
    match event {
        Event::IdentityContext(event) => {
            writeln!(
                output,
                "IDENTITY pid={} source={} {}",
                event.process.pid,
                event.source_event_id,
                event.summary()
            )
            .map_err(|e| e.to_string())?;
        }
        Event::FileMutation(event) => {
            writeln!(
                output,
                "FILE_MUTATION pid={} tid={} {} | {}",
                event.process.pid,
                event.thread_id,
                event.summary(),
                event.limitation()
            )
            .map_err(|e| e.to_string())?;
        }
        Event::InterpreterActivity(event) => {
            writeln!(
                output,
                "INTERPRETER time_unix_ns={} pid={} exec={} {} | {}",
                event.timestamp.observed_unix_ns,
                event.process.pid,
                event.exec_event_id,
                event.summary(),
                event.limitation()
            )
            .map_err(|e| format!("failed to write interpreter evidence: {e}"))?;
        }
        Event::ProcessFork(event) => {
            writeln!(output,
                "TASK_FORK time_unix_ns={} task={} generation={} parent_tgid={} parent_generation={} role=process_or_thread_unknown event_id={}",
                event.timestamp.observed_unix_ns, event.process.pid,
                event.process.start_time_monotonic_ns.map_or_else(|| "unavailable".to_owned(), |v| v.to_string()),
                event.parent.pid,
                event.parent.start_time_monotonic_ns.map_or_else(|| "unavailable".to_owned(), |v| v.to_string()),
                event.event_id,
            ).map_err(|error| format!("failed to write event: {error}"))?;
        }
        Event::ProcessExec(event) => {
            let path = event.executable.path.as_deref().unwrap_or("unavailable");
            let parent_pid = event
                .parent
                .as_ref()
                .map_or_else(|| "unavailable".to_owned(), |parent| parent.pid.to_string());
            writeln!(
                output,
                "{}EXEC{} {}time_unix_ns={}{} {}pid={}{} {}ppid={}{} {}uid={}{} {}gid={}{} {}command={}{}{:?}{} {}path={:?}{} {}event_id={}{}",
                style.exec_event(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                parent_pid,
                style.reset(),
                style.label(),
                event.user.user_id,
                style.reset(),
                style.label(),
                event
                    .user
                    .primary_group_id
                    .as_deref()
                    .unwrap_or("unavailable"),
                style.reset(),
                style.warning(),
                style.reset(),
                style.command(),
                event.executable.command,
                style.reset(),
                style.label(),
                path,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::ExecutableImage(event) => {
            writeln!(
                output,
                "{}IMAGE{} {}time_unix_ns={}{} {}pid={}{} {}role={}{} {}path={:?}{} {}format={}{} {}pie={}{} {}stack_policy={}{} {}runtime_stack={}{} {}relro={}{} {}control_flow_mechanisms={}{} {}evidence={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.role,
                style.reset(),
                style.label(),
                event.path.escaped_display(),
                style.reset(),
                style.label(),
                event.format,
                style.reset(),
                style.label(),
                event.elf.position_independent,
                style.reset(),
                style.label(),
                event.elf.stack_policy,
                style.reset(),
                style.label(),
                event.elf.runtime_stack,
                style.reset(),
                style.label(),
                event.elf.relro,
                style.reset(),
                style.label(),
                event.elf.control_flow_protections.len(),
                style.reset(),
                style.label(),
                event.evidence,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
            if let Some(backing) = event.backing {
                writeln!(
                    output,
                    "  IMAGE_BACKING backing={backing} evidence={} event_id={}",
                    event.evidence, event.event_id
                )
                .map_err(|error| format!("failed to write image backing: {error}"))?;
            }
            for protection in &event.elf.control_flow_protections {
                writeln!(
                    output,
                    "  {}CONTROL_FLOW{} {}mechanism={}{} {}declared_compatibility={}{} {}host_capability={}{} {}process_activation={}{}",
                    style.warning(),
                    style.reset(),
                    style.label(),
                    protection.mechanism,
                    style.reset(),
                    style.label(),
                    protection.declared_compatibility,
                    style.reset(),
                    style.label(),
                    protection.host_capability,
                    style.reset(),
                    style.label(),
                    protection.process_activation,
                    style.reset(),
                )
                .map_err(|error| format!("failed to write event output: {error}"))?;
            }
        }
        Event::ProcessExit(event) => {
            let start_time = event
                .process
                .start_time_monotonic_ns
                .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
            writeln!(
                output,
                "{}EXIT{} {}time_unix_ns={}{} {}pid={}{} {}start_monotonic_ns={}{} {}event_id={}{}",
                style.exit_event(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                start_time,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::ProcessFault(event) => {
            let (signal, raw_exit_code, core_dump_flag) = match &event.platform {
                ProcessFaultPlatformMetadata::Linux(metadata) => (
                    metadata.signal.to_string(),
                    metadata.raw_exit_code.to_string(),
                    metadata.core_dump_flag.to_string(),
                ),
                _ => (
                    "unavailable".to_owned(),
                    "unavailable".to_owned(),
                    "unavailable".to_owned(),
                ),
            };
            writeln!(
                output,
                "{}FAULT{} {}time_unix_ns={}{} {}pid={}{} {}fault={}{} {}signal={}{} {}raw_exit_code={}{} {}core_dump_flag={}{} {}evidence={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.fault,
                style.reset(),
                style.label(),
                signal,
                style.reset(),
                style.label(),
                raw_exit_code,
                style.reset(),
                style.label(),
                core_dump_flag,
                style.reset(),
                style.label(),
                event.evidence,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::PrivilegeChange(event) => {
            let target_user = event
                .target_identity
                .as_ref()
                .map_or("unavailable", |identity| identity.user_id.as_str());
            let target_effective_user = event
                .target_identity
                .as_ref()
                .and_then(|identity| identity.effective_user_id.as_deref())
                .unwrap_or("unavailable");
            let requesting_effective_user = event
                .requesting_identity
                .effective_user_id
                .as_deref()
                .unwrap_or("unavailable");
            let mechanism_detail = event.mechanism_detail.as_deref().unwrap_or("unavailable");
            let tty = event.tty_present.map_or(
                "unavailable",
                |present| {
                    if present { "yes" } else { "no" }
                },
            );
            let outcome_style = match event.outcome {
                PrivilegeOutcome::Succeeded => style.success(),
                PrivilegeOutcome::Failed | PrivilegeOutcome::Denied => style.warning(),
                PrivilegeOutcome::Unknown => style.muted(),
            };
            writeln!(
                output,
                "{}PRIVILEGE{} {}kind={}{} {}pid={}{} {}request_uid={}{} {}request_euid={}{} {}target_uid={}{} {}target_euid={}{} {}mechanism={}{} {}detail={:?}{} {}outcome={}{}{} {}tty={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.event_kind,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.requesting_identity.user_id,
                style.reset(),
                style.label(),
                requesting_effective_user,
                style.reset(),
                style.label(),
                target_user,
                style.reset(),
                style.label(),
                target_effective_user,
                style.reset(),
                style.label(),
                event.mechanism,
                style.reset(),
                style.label(),
                mechanism_detail,
                style.reset(),
                style.label(),
                outcome_style,
                event.outcome,
                style.reset(),
                style.label(),
                tty,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::NetworkConnect(event) => {
            let source = event
                .source
                .as_ref()
                .map_or_else(|| "unavailable".to_owned(), ToString::to_string);
            let outcome_style = match event.outcome {
                NetworkConnectionOutcome::Succeeded => style.success(),
                NetworkConnectionOutcome::Failed => style.warning(),
                NetworkConnectionOutcome::Unknown => style.muted(),
            };
            writeln!(
                output,
                "{}NETWORK{} {}time_unix_ns={}{} {}pid={}{} {}protocol={}{} {}direction={}{} {}source={}{} {}destination={}{} {}outcome={}{}{} {}event_id={}{}",
                outcome_style,
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.protocol,
                style.reset(),
                style.label(),
                event.direction,
                style.reset(),
                style.label(),
                source,
                style.reset(),
                style.label(),
                event.destination,
                style.reset(),
                style.label(),
                outcome_style,
                event.outcome,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::NetworkFlow(event) => {
            writeln!(output,
                "NETWORK_FLOW time_unix_ns={} pid={} direction={} source={} destination={} duration_ms={:.3} tcp_bytes_acked={} tcp_bytes_received={} connection_event_id={} event_id={}",
                event.timestamp.observed_unix_ns, event.process.pid, event.direction,
                event.source, event.destination, event.duration_ns as f64 / 1_000_000.0,
                event.tcp_bytes_acked, event.tcp_bytes_received,
                event.connection_event_id, event.event_id,
            ).map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::FileActivity(event) => {
            let previous_path = event
                .previous_path
                .as_ref()
                .map_or_else(|| "unavailable".to_owned(), |path| path.escaped_display());
            writeln!(
                output,
                "{}FILE{} {}time_unix_ns={}{} {}pid={}{} {}operation={}{} {}path={:?}{} {}previous_path={:?}{} {}object_type={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.operation,
                style.reset(),
                style.label(),
                event.path.escaped_display(),
                style.reset(),
                style.label(),
                previous_path,
                style.reset(),
                style.label(),
                event.object_type,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::MemoryActivity(event) => {
            let previous = event
                .previous_protection
                .map_or_else(|| "unavailable".to_owned(), memory_protection_display);
            writeln!(
                output,
                "{}MEMORY{} {}time_unix_ns={}{} {}pid={}{} {}operation={}{} {}address=0x{:x}{} {}length={}{} {}protection={}{} {}previous_protection={}{} {}backing={}{} {}evidence={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.process.pid,
                style.reset(),
                style.label(),
                event.operation,
                style.reset(),
                style.label(),
                event.address,
                style.reset(),
                style.label(),
                event.length,
                style.reset(),
                style.label(),
                memory_protection_display(event.protection),
                style.reset(),
                style.label(),
                previous,
                style.reset(),
                style.label(),
                event.backing,
                style.reset(),
                style.label(),
                event.evidence,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
        Event::ProcessAccess(event) => {
            let (mechanism, request) = match &event.platform {
                Some(ProcessAccessPlatformMetadata::Linux(metadata)) => (
                    metadata.mechanism.to_string(),
                    metadata
                        .ptrace_request
                        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                ),
                None => ("unavailable".to_owned(), "unavailable".to_owned()),
                #[allow(unreachable_patterns)]
                Some(_) => ("unavailable".to_owned(), "unavailable".to_owned()),
            };
            writeln!(
                output,
                "{}PROCESS_ACCESS{} {}time_unix_ns={}{} {}actor_pid={}{} {}target_pid={}{} {}mechanism={}{} {}request={}{} {}operation={}{} {}evidence={}{} {}event_id={}{}",
                style.warning(),
                style.reset(),
                style.label(),
                event.timestamp.observed_unix_ns,
                style.reset(),
                style.label(),
                event.actor.pid,
                style.reset(),
                style.label(),
                event.target.pid,
                style.reset(),
                style.label(),
                mechanism,
                style.reset(),
                style.label(),
                request,
                style.reset(),
                style.label(),
                event.operation,
                style.reset(),
                style.label(),
                event.evidence,
                style.reset(),
                style.muted(),
                event.event_id,
                style.reset(),
            )
            .map_err(|error| format!("failed to write event output: {error}"))?;
        }
    }
    Ok(())
}

fn write_human_signal_context(
    output: &mut impl Write,
    context: &SecuritySignalContext,
    style: OutputStyle,
) -> Result<(), String> {
    writeln!(
        output,
        "{}CONTEXT{} {}signal={}{} {}time_unix_ns={}{} {}signal_event_id={}{}",
        style.warning(),
        style.reset(),
        style.label(),
        context.signal_kind,
        style.reset(),
        style.label(),
        context.signal_timestamp.observed_unix_ns,
        style.reset(),
        style.muted(),
        context.signal_event_id,
        style.reset(),
    )
    .map_err(|error| format!("failed to write signal context: {error}"))?;
    write_human_process_context(output, "subject", &context.subject, style)?;
    if let Some(target) = &context.target {
        write_human_process_context(output, "target", target, style)?;
    }
    Ok(())
}

fn write_human_host_baseline_assessment(
    output: &mut impl Write,
    assessment: &HostBaselineAssessment,
    style: OutputStyle,
) -> Result<(), String> {
    let learning = assessment
        .learning_status
        .map_or("not_applicable", host_baseline_learning_status);
    writeln!(
        output,
        "{}BASELINE{} {}expectation={}{} {}phase={}{} {}maturity={}{} {}learning={}{} {}decay_cycles={}{} {}monitoring_refreshed={}{} {}event_id={}{}",
        style.warning(),
        style.reset(),
        style.label(),
        host_baseline_expectation(assessment.expectation),
        style.reset(),
        style.label(),
        host_baseline_phase(assessment.baseline.phase),
        style.reset(),
        style.label(),
        host_baseline_maturity(assessment.baseline.maturity),
        style.reset(),
        style.label(),
        learning,
        style.reset(),
        style.label(),
        assessment.decay_cycles_applied,
        style.reset(),
        style.label(),
        assessment.monitoring_refreshed,
        style.reset(),
        style.muted(),
        assessment.event_id,
        style.reset(),
    )
    .map_err(|error| format!("failed to write baseline assessment: {error}"))?;
    writeln!(
        output,
        "  frequencies process={} path={} parent_child={} user_process={}",
        host_baseline_frequency_class(assessment.process_frequency.class),
        host_baseline_frequency_class(assessment.executable_path_frequency.class),
        host_baseline_frequency_class(assessment.parent_child_frequency.class),
        host_baseline_frequency_class(assessment.user_process_frequency.class),
    )
    .map_err(|error| format!("failed to write baseline assessment: {error}"))
}

fn write_human_host_network_baseline_assessment(
    output: &mut impl Write,
    assessment: &HostNetworkBaselineAssessment,
    style: OutputStyle,
) -> Result<(), String> {
    let learning = assessment
        .learning_status
        .map_or("not_applicable", host_baseline_learning_status);
    writeln!(
        output,
        "{}NETWORK_BASELINE{} {}expectation={}{} {}phase={}{} {}maturity={}{} {}learning={}{} {}decay_cycles={}{} {}monitoring_refreshed={}{} {}event_id={}{}",
        style.warning(),
        style.reset(),
        style.label(),
        host_baseline_expectation(assessment.expectation),
        style.reset(),
        style.label(),
        host_baseline_phase(assessment.baseline.phase),
        style.reset(),
        style.label(),
        host_baseline_maturity(assessment.baseline.maturity),
        style.reset(),
        style.label(),
        learning,
        style.reset(),
        style.label(),
        assessment.decay_cycles_applied,
        style.reset(),
        style.label(),
        assessment.monitoring_refreshed,
        style.reset(),
        style.muted(),
        assessment.event_id,
        style.reset(),
    )
    .map_err(|error| format!("failed to write network baseline assessment: {error}"))?;
    writeln!(
        output,
        "  frequencies process_destination={} destination_ip={} destination_port={}",
        host_baseline_frequency_class(assessment.process_destination_frequency.class),
        host_baseline_frequency_class(assessment.destination_ip_frequency.class),
        host_baseline_frequency_class(assessment.destination_port_frequency.class),
    )
    .map_err(|error| format!("failed to write network baseline assessment: {error}"))
}

fn write_human_host_file_baseline_assessment(
    output: &mut impl Write,
    assessment: &HostFileBaselineAssessment,
    style: OutputStyle,
) -> Result<(), String> {
    let learning = assessment
        .learning_status
        .map_or("not_applicable", host_baseline_learning_status);
    writeln!(
        output,
        "{}FILE_BASELINE{} {}expectation={}{} {}phase={}{} {}maturity={}{} {}learning={}{} {}decay_cycles={}{} {}monitoring_refreshed={}{} {}event_id={}{}",
        style.warning(),
        style.reset(),
        style.label(),
        host_baseline_expectation(assessment.expectation),
        style.reset(),
        style.label(),
        host_baseline_phase(assessment.baseline.phase),
        style.reset(),
        style.label(),
        host_baseline_maturity(assessment.baseline.maturity),
        style.reset(),
        style.label(),
        learning,
        style.reset(),
        style.label(),
        assessment.decay_cycles_applied,
        style.reset(),
        style.label(),
        assessment.monitoring_refreshed,
        style.reset(),
        style.muted(),
        assessment.event_id,
        style.reset(),
    )
    .map_err(|error| format!("failed to write file baseline assessment: {error}"))?;
    writeln!(
        output,
        "  frequencies process_file_path={}",
        host_baseline_frequency_class(assessment.process_file_path_frequency.class),
    )
    .map_err(|error| format!("failed to write file baseline assessment: {error}"))
}

fn write_human_baseline_inspection(
    output: &mut impl Write,
    inspection: &HostBaselineInspection,
    style: OutputStyle,
) -> Result<(), String> {
    let next_offset = inspection
        .next_offset
        .map_or_else(|| "none".to_owned(), |value| value.to_string());
    writeln!(
        output,
        "{}Host baseline inspection:{} dimension={}, offset={}, returned={}/{}, next_offset={}, key_bytes={}",
        style.heading(),
        style.reset(),
        host_baseline_dimension(inspection.dimension),
        inspection.offset,
        inspection.entries.len(),
        inspection.total_entries,
        next_offset,
        inspection.returned_key_bytes,
    )
    .map_err(|error| format!("failed to write baseline inspection: {error}"))?;
    for entry in &inspection.entries {
        let components = serde_json::to_string(&entry.components)
            .map_err(|error| format!("failed to encode baseline key: {error}"))?;
        writeln!(
            output,
            "  key={} observations={}",
            components, entry.observations
        )
        .map_err(|error| format!("failed to write baseline inspection: {error}"))?;
    }
    Ok(())
}

const fn host_baseline_dimension(value: HostBaselineDimension) -> &'static str {
    match value {
        HostBaselineDimension::Process => "process",
        HostBaselineDimension::ExecutablePath => "executable_path",
        HostBaselineDimension::ParentChild => "parent_child",
        HostBaselineDimension::UserProcess => "user_process",
        HostBaselineDimension::ProcessDestination => "process_destination",
        HostBaselineDimension::DestinationIp => "destination_ip",
        HostBaselineDimension::DestinationPort => "destination_port",
        HostBaselineDimension::ProcessFilePath => "process_file_path",
    }
}

fn write_human_baseline_reset(
    output: &mut impl Write,
    before: &HostBaselineSnapshot,
    after: &HostBaselineSnapshot,
    style: OutputStyle,
) -> Result<(), String> {
    writeln!(
        output,
        "{}Host baseline reset:{} before_phase={}, before_accepted={}, before_processes={}, after_phase={}, after_accepted={}, after_processes={}",
        style.warning(),
        style.reset(),
        host_baseline_phase(before.phase),
        before.accepted_learning_observations,
        before.retained_processes,
        host_baseline_phase(after.phase),
        after.accepted_learning_observations,
        after.retained_processes,
    )
    .map_err(|error| format!("failed to write baseline reset: {error}"))
}

fn write_human_baseline_maintenance(
    output: &mut impl Write,
    response: &HostBaselineMaintenanceResponse,
    style: OutputStyle,
) -> Result<(), String> {
    let action = match response.action {
        HostBaselineMaintenanceAction::Started => "started",
        HostBaselineMaintenanceAction::Stopped => "stopped",
    };
    writeln!(
        output,
        "{}Host baseline maintenance {action}:{} active={}, remaining_seconds={}, allowed_paths={}, admitted={}, capacity_rejected={}",
        style.warning(),
        style.reset(),
        response.maintenance.active,
        response
            .maintenance
            .remaining_seconds
            .map_or_else(|| "inactive".to_owned(), |value| value.to_string()),
        response.maintenance.allowed_executable_paths,
        response.maintenance.admitted_observations,
        response.maintenance.capacity_rejections,
    )
    .map_err(|error| format!("failed to write baseline maintenance result: {error}"))
}

const fn host_baseline_expectation(value: HostBaselineExpectation) -> &'static str {
    match value {
        HostBaselineExpectation::Learning => "learning",
        HostBaselineExpectation::InsufficientBaseline => "insufficient_baseline",
        HostBaselineExpectation::PreviouslyUnseen => "previously_unseen",
        HostBaselineExpectation::Rare => "rare",
        HostBaselineExpectation::Common => "common",
    }
}

const fn host_baseline_frequency_class(value: HostBaselineFrequencyClass) -> &'static str {
    match value {
        HostBaselineFrequencyClass::Unavailable => "unavailable",
        HostBaselineFrequencyClass::PreviouslyUnseen => "previously_unseen",
        HostBaselineFrequencyClass::Rare => "rare",
        HostBaselineFrequencyClass::Common => "common",
    }
}

const fn host_baseline_learning_status(value: HostBaselineLearningStatus) -> &'static str {
    match value {
        HostBaselineLearningStatus::Learned => "learned",
        HostBaselineLearningStatus::Updated => "updated",
        HostBaselineLearningStatus::HighRiskRejected => "high_risk_rejected",
        HostBaselineLearningStatus::AdministrativelyExcluded => "administratively_excluded",
        HostBaselineLearningStatus::PolicyExcluded => "policy_excluded",
        HostBaselineLearningStatus::CapacityRejected => "capacity_rejected",
        HostBaselineLearningStatus::ContextUnavailable => "context_unavailable",
        HostBaselineLearningStatus::MaintenanceLearned => "maintenance_learned",
        HostBaselineLearningStatus::MaintenanceUpdated => "maintenance_updated",
        HostBaselineLearningStatus::MaintenanceCapacityRejected => "maintenance_capacity_rejected",
    }
}

const fn host_baseline_phase(value: HostBaselinePhase) -> &'static str {
    match value {
        HostBaselinePhase::Learning => "learning",
        HostBaselinePhase::Monitoring => "monitoring",
    }
}

const fn host_baseline_maturity(value: HostBaselineMaturity) -> &'static str {
    match value {
        HostBaselineMaturity::Building => "building",
        HostBaselineMaturity::Ready => "ready",
    }
}

fn write_human_process_context(
    output: &mut impl Write,
    role: &str,
    context: &ProcessSignalContext,
    style: OutputStyle,
) -> Result<(), String> {
    let start_time = context
        .requested_process
        .start_time_monotonic_ns
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    writeln!(
        output,
        "  {}{}{} {}pid={}{} {}start_monotonic_ns={}{} {}availability={}{}",
        style.heading(),
        role,
        style.reset(),
        style.label(),
        context.requested_process.pid,
        style.reset(),
        style.label(),
        start_time,
        style.reset(),
        style.label(),
        context_availability_name(context.availability),
        style.reset(),
    )
    .map_err(|error| format!("failed to write signal context: {error}"))?;

    if let Some(identity) = &context.identity {
        let command = identity.command.as_deref().unwrap_or("unavailable");
        let execution_uid = identity
            .execution_user
            .as_ref()
            .map_or("unavailable", |identity| identity.user_id.as_str());
        let confirmed_uid = identity
            .confirmed_credentials
            .as_ref()
            .map_or("unavailable", |identity| identity.user_id.as_str());
        writeln!(
            output,
            "    {}identity{} {}command={:?}{} {}execution_uid={}{} {}confirmed_uid={}{} {}privilege_mediator={}{}",
            style.label(),
            style.reset(),
            style.command(),
            command,
            style.reset(),
            style.label(),
            execution_uid,
            style.reset(),
            style.label(),
            confirmed_uid,
            style.reset(),
            style.label(),
            identity.privilege_mediator,
            style.reset(),
        )
        .map_err(|error| format!("failed to write signal context: {error}"))?;
    }

    for (depth, ancestor) in context.ancestry.iter().enumerate() {
        let start_time = ancestor
            .process
            .start_time_monotonic_ns
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
        writeln!(
            output,
            "    {}ancestor{} {}depth={}{} {}pid={}{} {}start_monotonic_ns={}{} {}command={:?}{}",
            style.label(),
            style.reset(),
            style.label(),
            depth + 1,
            style.reset(),
            style.label(),
            ancestor.process.pid,
            style.reset(),
            style.label(),
            start_time,
            style.reset(),
            style.command(),
            ancestor.command.as_deref().unwrap_or("unavailable"),
            style.reset(),
        )
        .map_err(|error| format!("failed to write signal context: {error}"))?;
    }
    writeln!(
        output,
        "    {}ancestry_termination={}{}",
        style.label(),
        ancestry_termination_name(context.ancestry_termination),
        style.reset(),
    )
    .map_err(|error| format!("failed to write signal context: {error}"))?;

    for activity in &context.privilege_activities {
        let target_uid = activity
            .target_identity
            .as_ref()
            .map_or("unavailable", |identity| identity.user_id.as_str());
        writeln!(
            output,
            "    {}PRIVILEGE{} {}kind={}{} {}request_uid={}{} {}target_uid={}{} {}mechanism={}{} {}outcome={}{}",
            style.warning(),
            style.reset(),
            style.label(),
            activity.event_kind,
            style.reset(),
            style.label(),
            activity.requesting_identity.user_id,
            style.reset(),
            style.label(),
            target_uid,
            style.reset(),
            style.label(),
            activity.mechanism,
            style.reset(),
            style.label(),
            activity.outcome,
            style.reset(),
        )
        .map_err(|error| format!("failed to write signal context: {error}"))?;
    }
    for connection in &context.connections {
        writeln!(
            output,
            "    {}NETWORK{} {}protocol={}{} {}direction={}{} {}destination={}{} {}outcome={}{}",
            style.warning(),
            style.reset(),
            style.label(),
            connection.protocol,
            style.reset(),
            style.label(),
            connection.direction,
            style.reset(),
            style.label(),
            connection.destination,
            style.reset(),
            style.label(),
            connection.outcome,
            style.reset(),
        )
        .map_err(|error| format!("failed to write signal context: {error}"))?;
    }
    for activity in &context.file_activities {
        writeln!(
            output,
            "    {}FILE{} {}operation={}{} {}path={:?}{} {}object_type={}{}",
            style.warning(),
            style.reset(),
            style.label(),
            activity.operation,
            style.reset(),
            style.label(),
            activity.path.escaped_display(),
            style.reset(),
            style.label(),
            activity.object_type,
            style.reset(),
        )
        .map_err(|error| format!("failed to write signal context: {error}"))?;
    }
    writeln!(
        output,
        "    {}evidence{} privilege={}/{} network={}/{} file={}/{} truncated=privilege:{},network:{},file:{}",
        style.label(),
        style.reset(),
        context.privilege_activities.len(),
        context.privilege_activities_observed,
        context.connections.len(),
        context.network_connections_observed,
        context.file_activities.len(),
        context.file_activities_observed,
        context.privilege_activities_truncated,
        context.connections_truncated,
        context.file_activities_truncated,
    )
    .map_err(|error| format!("failed to write signal context: {error}"))
}

const fn context_availability_name(value: ProcessContextAvailability) -> &'static str {
    match value {
        ProcessContextAvailability::Available => "available",
        ProcessContextAvailability::ProcessNotObserved => "process_not_observed",
        ProcessContextAvailability::GenerationMismatch => "generation_mismatch",
        ProcessContextAvailability::GenerationUnavailable => "generation_unavailable",
    }
}

const fn ancestry_termination_name(value: AncestryTermination) -> &'static str {
    match value {
        AncestryTermination::Root => "root",
        AncestryTermination::BoundReached => "bound_reached",
        AncestryTermination::ParentNotObserved => "parent_not_observed",
        AncestryTermination::GenerationMismatch => "generation_mismatch",
        AncestryTermination::GenerationUnavailable => "generation_unavailable",
        AncestryTermination::CycleDetected => "cycle_detected",
        AncestryTermination::SubjectUnavailable => "subject_unavailable",
    }
}

fn memory_protection_display(protection: MemoryProtection) -> String {
    [
        if protection.readable { 'r' } else { '-' },
        if protection.writable { 'w' } else { '-' },
        if protection.executable { 'x' } else { '-' },
    ]
    .into_iter()
    .collect()
}
