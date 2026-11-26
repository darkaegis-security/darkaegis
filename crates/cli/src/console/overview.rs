//! Operator summary of reported state, without a blanket health/privacy claim.

use darkaegis_protocol::{
    AlertPriorityResponse, CanonicalExecCoverageScope, CanonicalExecCoverageStatus,
    CanonicalExecPublisher, StatusResponse,
};
use serde_json::Value;

use super::render::safe;

fn on(value: bool) -> &'static str {
    if value { "active" } else { "inactive" }
}

fn collector(available: bool, active: bool) -> &'static str {
    match (available, active) {
        (true, true) => "active",
        (true, false) => "available, inactive",
        (false, false) => "unavailable",
        (false, true) => "inconsistent: active but unavailable",
    }
}

fn uptime(seconds: u64) -> String {
    format!(
        "{}d {:02}:{:02}:{:02}",
        seconds / 86400,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn selected(values: &[(&str, bool)]) -> String {
    let active = values
        .iter()
        .filter_map(|(name, enabled)| enabled.then_some(*name))
        .collect::<Vec<_>>();
    if active.is_empty() {
        "none".to_owned()
    } else {
        active.join(", ")
    }
}

fn retention_days(active: bool, days: Option<u16>) -> String {
    if active {
        days.map_or_else(
            || "not reported".to_owned(),
            |value| format!("{value} days"),
        )
    } else {
        "inactive".to_owned()
    }
}

fn store_disk_limit_scope(active: bool) -> &'static str {
    if active {
        "SQLite main-file cap only; no DarkAegis aggregate disk quota"
    } else {
        "inactive"
    }
}

fn exec_coverage_summary(coverage: &CanonicalExecCoverageStatus) -> &'static str {
    match (coverage.publisher, coverage.scope) {
        (CanonicalExecPublisher::Inactive, CanonicalExecCoverageScope::Inactive) => {
            "inactive; no execution coverage"
        }
        (
            CanonicalExecPublisher::ProcessCollector,
            CanonicalExecCoverageScope::CurrentAttachmentOnly,
        ) if coverage.prior_history_gap_unproven => {
            "process collector; current attachment only; earlier history unproven"
        }
        _ => "inconsistent coverage status; do not infer completeness",
    }
}

/// Effective state only. Status does not include every requested TOML setting,
/// off-host sink or downstream IPC subscriber, so never present it as a consent
/// audit or a complete data-flow inventory.
pub(super) fn privacy(status: &StatusResponse) -> Vec<String> {
    let network = &status.network;
    let file = &status.filesystem;
    let signals = &status.signal_context;
    let lines = vec![
        "CAPTURE & PRIVACY — daemon-reported effective state".to_owned(),
        "Requested configuration values are not exposed by status; this is not a config diff."
            .to_owned(),
        format!("Configuration source: {}", safe(&status.config_source)),
        String::new(),
        "EFFECTIVE COLLECTION".to_owned(),
        format!(
            "Process lifecycle: {}",
            on(status
                .telemetry_modules
                .iter()
                .any(|name| name == "processes"))
        ),
        format!(
            "Canonical exec: {}",
            exec_coverage_summary(&status.canonical_exec_coverage)
        ),
        format!(
            "Execs without exact generation (this attachment): {}",
            status
                .canonical_exec_coverage
                .generation_unavailable_execs_observed
                .map_or_else(|| "inactive".to_owned(), |count| count.to_string())
        ),
        format!(
            "Network collector: {} | directions: {}",
            collector(network.collector_available, network.collector_active),
            selected(&[
                ("inbound", network.effective_capture.inbound),
                ("outbound", network.effective_capture.outbound),
            ])
        ),
        format!(
            "Network protocols/attempts: {}",
            selected(&[
                ("TCP", network.effective_capture.tcp),
                ("UDP", network.effective_capture.udp),
                ("failed attempts", network.effective_capture.failed_attempts),
            ])
        ),
        format!(
            "Network enrichments: {}",
            selected(&[
                (
                    "DNS association",
                    network.active_enrichments.dns_association
                ),
                ("ASN", network.active_enrichments.asn),
                ("GeoIP", network.active_enrichments.geo_ip),
                ("reputation", network.active_enrichments.threat_reputation),
                ("TLS metadata", network.active_enrichments.tls_metadata),
                (
                    "destination rarity",
                    network.active_enrichments.destination_rarity
                ),
                (
                    "process-destination baseline",
                    network.active_enrichments.process_destination_baseline,
                ),
            ])
        ),
        format!(
            "Filesystem collector: {} | extra watch roots: {}",
            collector(file.collector_available, file.collector_active),
            file.effective_capture.additional_watch_paths
        ),
        format!(
            "Filesystem write scope: {}",
            selected(&[
                (
                    "system config",
                    file.effective_capture.system_configuration_writes
                ),
                ("service units", file.effective_capture.service_unit_writes),
                (
                    "service creation",
                    file.effective_capture.service_unit_creation
                ),
                (
                    "scheduled tasks",
                    file.effective_capture.scheduled_task_writes
                ),
                (
                    "SSH config",
                    file.effective_capture.ssh_configuration_writes
                ),
                (
                    "authorized keys",
                    file.effective_capture.authorized_keys_writes
                ),
                ("sudoers", file.effective_capture.sudoers_writes),
                ("shell startup", file.effective_capture.shell_startup_writes),
                (
                    "privileged binaries",
                    file.effective_capture.privileged_binary_writes
                ),
            ])
        ),
        format!(
            "Temporary execution capture: {}",
            on(file.effective_capture.temporary_execution)
        ),
        format!(
            "Signal-context collector: {} | selected: {}",
            collector(signals.collector_available, signals.collector_active),
            selected(&[
                ("process faults", signals.effective_capture.process_faults),
                ("privilege", signals.effective_capture.privilege_changes),
                (
                    "executable memory",
                    signals.effective_capture.memory_activity
                ),
                (
                    "executable images",
                    signals.effective_capture.executable_images
                ),
                ("process access", signals.effective_capture.process_access),
            ])
        ),
        format!(
            "Sensitive process arguments: {} | retained in memory: {} | loss: read={}, ring={}, decode={} | no fork: {}",
            on(status.process_arguments.active),
            status.process_arguments.retained,
            status.process_arguments.read_failures,
            status.process_arguments.ring_drops,
            status.process_arguments.decode_failures,
            status.process_arguments.graph_skips,
        ),
        String::new(),
        "LOCAL RETENTION".to_owned(),
        format!(
            "Alert-summary checkpoint: {} | retention: {}",
            on(status.alert_history.active),
            retention_days(
                status.alert_history.active,
                status.alert_history.retention_days
            )
        ),
        format!(
            "Full-alert store: {} | retention: {}",
            collector(
                status.local_alert_store.available,
                status.local_alert_store.active
            ),
            retention_days(
                status.local_alert_store.active,
                status.local_alert_store.retention_days
            )
        ),
        format!(
            "Store disk limit: {}",
            store_disk_limit_scope(status.local_alert_store.active)
        ),
        format!(
            "Host-baseline persistence: {} | experimental ordered-exec journal: {}",
            on(status.baseline.persistence_active),
            on(status.current_exec.graph_ordered_journal.active)
        ),
        "Supporting source-event bodies are not generally retrievable through this console."
            .to_owned(),
        String::new(),
        "DISCLOSURE & LIMITS".to_owned(),
        format!(
            "External network lookups: {}",
            on(network.external_lookups_active)
        ),
        format!(
            "Live local IPC subscribers: {} | console: local IPC",
            status.event_stream_subscribers
        ),
        "Status does not inventory other off-host sinks, logs or downstream subscribers."
            .to_owned(),
        "Inactive collection is not proof of no host activity or no risk.".to_owned(),
    ];
    lines
}

// These are reported counters/flags, not a synthesized incident score. Expected
// expiry, eviction, suppression and filtering deliberately do not match.
fn indicators(value: &Value, prefix: &str, output: &mut Vec<String>) {
    let Some(map) = value.as_object() else {
        return;
    };
    for (key, value) in map {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if value.is_object() {
            indicators(value, &path, output);
            continue;
        }
        let count_issue = (key.ends_with("_dropped")
            || key.ends_with("_drops")
            || key.ends_with("_losses")
            || key.ends_with("_failures")
            || key.ends_with("_overflows")
            || key.ends_with("_refusals")
            || key.ends_with("stale_or_missing")
            || key.ends_with("_unconfirmed_candidates"))
            && value.as_u64().is_some_and(|count| count > 0);
        let flag_issue = matches!(key.as_str(), "read_error" | "writer_stopped")
            && value.as_bool() == Some(true);
        let source_issue = value.as_bool() == Some(false)
            && match key.as_str() {
                "source_healthy" => {
                    map.get("collector_active").and_then(Value::as_bool) == Some(true)
                }
                "graph_bridge_source_healthy" => {
                    map.get("graph_bridge_active").and_then(Value::as_bool) == Some(true)
                }
                _ => false,
            };
        let stopped = key == "stop_reason" && value.as_str().is_some();
        if count_issue || flag_issue || source_issue || stopped {
            let shown = value.as_str().map_or_else(|| value.to_string(), safe);
            output.push(format!("{}: {shown}", safe(&path)));
        }
    }
}

pub(super) fn summary(
    status: &StatusResponse,
    priority: Option<&AlertPriorityResponse>,
    priority_error: Option<&str>,
    priority_age_seconds: Option<u64>,
) -> Vec<String> {
    let modules = if status.telemetry_modules.is_empty() {
        "none".to_owned()
    } else {
        let shown = status
            .telemetry_modules
            .iter()
            .take(32)
            .map(|name| safe(name))
            .collect::<Vec<_>>()
            .join(", ");
        if status.telemetry_modules.len() > 32 {
            format!("{shown} [display truncated]")
        } else {
            shown
        }
    };
    let mut issues = Vec::new();
    if let Ok(value) = serde_json::to_value(status) {
        indicators(&value, "", &mut issues);
    }
    let mut lines = vec![
        format!(
            "Agent {:?} | PID {} | uptime {}",
            status.state,
            status.pid,
            uptime(status.uptime_seconds)
        ),
        format!(
            "Version {} | protocol {} | modules: {modules}",
            safe(&status.agent_version),
            status.protocol_version
        ),
    ];
    lines.push(String::new());
    lines.push("ALERT PRIORITY — retained detector findings, not unread incidents".to_owned());
    if let Some(priority) = priority {
        let scope = if priority.scope == "stored_history" {
            format!(
                "committed SQLite history | retention {}",
                priority
                    .retention_days
                    .map_or_else(|| "unreported".to_owned(), |days| format!("{days} days"))
            )
        } else {
            format!(
                "summary ring (max 128) | {} evicted",
                priority.evicted.unwrap_or(0)
            )
        };
        lines.push(format!("Scope: {scope}"));
        let age = priority_age_seconds.map_or_else(
            || "check age unavailable".to_owned(),
            |seconds| {
                if seconds >= 60 {
                    format!("checked {seconds}s ago; refresh due")
                } else {
                    format!("checked {seconds}s ago")
                }
            },
        );
        lines.push(format!(
            "{age} | diagnostics excluded: {}",
            priority.diagnostic_count
        ));
        for (key, label) in [
            ('c', "CRITICAL"),
            ('h', "HIGH"),
            ('m', "MEDIUM"),
            ('l', "LOW"),
            ('i', "INFO"),
        ] {
            let band = priority.bands.iter().find(|band| {
                band.severity
                    .to_string()
                    .eq_ignore_ascii_case(if label == "INFO" {
                        "informational"
                    } else {
                        label
                    })
            });
            if let Some(band) = band {
                let latest = band.latest.as_ref().map_or_else(
                    || "none retained".to_owned(),
                    |alert| {
                        let name = safe(&alert.rule_name);
                        let short = name.chars().take(30).collect::<String>();
                        let name = if name.chars().count() > 30 {
                            format!("{short}…")
                        } else {
                            short
                        };
                        format!(
                            "{} | {}",
                            crate::timestamp::local_inbox_minute(alert.timestamp_unix_ms),
                            name
                        )
                    },
                );
                lines.push(format!(
                    "[{key}] {label:<8} {:>5} | latest: {latest}",
                    band.count
                ));
            } else {
                lines.push(format!("[{key}] {label:<8} unavailable"));
            }
        }
        lines.push("c/h/m/l/i: open severity inbox | checks on changes or after 60s.".to_owned());
    } else {
        lines.push(format!(
            "Priority unavailable: {}",
            priority_error
                .map(safe)
                .unwrap_or_else(|| "waiting for first read".to_owned())
        ));
    }
    lines.extend([
        String::new(),
        format!(
            "Alerts: emitted {} | suppressed {} (since agent start)",
            status.local_alerts_emitted, status.local_alerts_suppressed
        ),
        format!(
            "Reported gap/failure indicators: {} | d opens detailed status",
            issues.len()
        ),
    ]);
    if issues.is_empty() {
        lines.push(
            "No nonzero gap/failure indicators reported; NOT proof of complete coverage."
                .to_owned(),
        );
    } else {
        let remaining = issues.len().saturating_sub(8);
        lines.push(
            "ATTENTION: cumulative counters/flags; not necessarily a current failure.".to_owned(),
        );
        lines.extend(issues.into_iter().take(8).map(|issue| format!("  {issue}")));
        if remaining > 0 {
            lines.push(format!(
                "  {remaining} additional indicators; d opens detailed status."
            ));
        }
    }
    let history = &status.alert_history;
    let store = &status.local_alert_store;
    lines.extend([
        String::new(),
        "RETENTION AND REPORTED PRIVACY STATE".to_owned(),
        format!(
            "Full-alert store: {} | retained {} | writer_stopped {}",
            collector(store.available, store.active),
            store.records_retained,
            store.writer_stopped
        ),
        format!("Store disk limit: {}", store_disk_limit_scope(store.active)),
        format!(
            "Cited faults: {} | pairs {} | missing {} | queue drops {} | write failures {}",
            collector(store.fault_evidence_available, store.fault_evidence_active),
            store.fault_evidence_pairs_committed,
            store.fault_evidence_missing_source,
            store.fault_evidence_queue_drops,
            store.fault_evidence_write_failures
        ),
        format!(
            "Summary checkpoint: {} | retained {} | dirty {} | NOT full evidence",
            on(history.active),
            history.retained,
            history.dirty
        ),
        format!(
            "External network lookups: {}",
            on(status.network.external_lookups_active)
        ),
        "These fields do NOT inventory every off-host destination or consent.".to_owned(),
        "Console itself: local reads only; no collection, retention or export changes.".to_owned(),
        String::new(),
        "COLLECTION AND DETECTION (counters are cumulative)".to_owned(),
        format!(
            "Processes: {} | records {} ({} exits) | kernel drops {}",
            on(status
                .telemetry_modules
                .iter()
                .any(|name| name == "processes")),
            status.process_events_normalized,
            status.process_exit_events_normalized,
            status.process_events_dropped
        ),
        format!(
            "Network: {} | events {} | queue {}",
            collector(
                status.network.collector_available,
                status.network.collector_active
            ),
            status.network.events_normalized,
            status
                .network
                .queue_capacity
                .map_or_else(|| "inactive".to_owned(), |n| n.to_string())
        ),
        format!(
            "Filesystem: {} | events {} | filtered {}",
            collector(
                status.filesystem.collector_available,
                status.filesystem.collector_active
            ),
            status.filesystem.events_normalized,
            status.filesystem.events_filtered
        ),
        format!(
            "Signal context: {} | faults {} | memory {} | images {} | access {}",
            collector(
                status.signal_context.collector_available,
                status.signal_context.collector_active
            ),
            status.signal_context.process_faults_normalized,
            status.signal_context.memory_events_normalized,
            status.signal_context.executable_images_normalized,
            status.signal_context.process_access_events_normalized
        ),
        format!(
            "Exact-exec source: {} | source_healthy {}",
            collector(
                status.current_exec.collector_available,
                status.current_exec.collector_active
            ),
            status.current_exec.source_healthy
        ),
        "Source health is not inferred from an inactive collector.".to_owned(),
        format!(
            "Detection: download-exec {} | real-root {} | effective-root {} | memory-fault {}",
            on(status.detection.download_to_execute_active),
            on(status.detection.root_real_uid_transition_active),
            on(status.detection.effective_root_transition_active),
            on(status.detection.executable_memory_fault_active)
        ),
        format!(
            "Host baseline: {} | published assessments {}",
            on(status.baseline.active),
            status.baseline.assessments_published
        ),
        format!(
            "Control requests denied {} | live subscribers {}",
            status.ipc_requests_denied, status.event_stream_subscribers
        ),
        String::new(),
        "Scroll for all summary sections; d shows detailed counters/effective policy.".to_owned(),
        "Missing collection is not missing risk; absence of alerts is not proof of safety."
            .to_owned(),
        format!("Config source: {}", safe(&status.config_source)),
    ]);
    if let Some(coverage) = &status.alert_rate_limit {
        if coverage.omissions.total() > 0 {
            lines.push(format!("ALERT RECORDING GAP: {} withheld since agent start; 4 Health shows causes and sampled scopes.",coverage.omissions.total()));
        }
    }
    lines
}

pub(super) fn reported_issue_count(status: &StatusResponse) -> Option<usize> {
    let value = serde_json::to_value(status).ok()?;
    let mut issues = Vec::new();
    indicators(&value, "", &mut issues);
    Some(issues.len())
}
