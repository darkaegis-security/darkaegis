//! Concise recording gaps, shared by command output and console views.
use darkaegis_protocol::{EventHistoryStatus, FilesystemAttributionLosses};

pub(crate) fn file_actor_lines(
    status: Option<&darkaegis_protocol::FileActorSourceStatus>,
) -> Vec<String> {
    let Some(s) = status else {
        return vec!["File actor recovery: not reported.".into()];
    };
    if !s.valid() {
        return vec!["File actor recovery: invalid status; coverage unknown.".into()];
    }
    if !s.configured {
        return vec![
            "File actor recovery: off; requires filesystem and exact-generation collection.".into(),
        ];
    }
    let mut lines = vec![format!(
        "File actor recovery: {} · verified reads {} · recovered records {} · witness refusals {}.",
        if s.active {
            "active"
        } else {
            "unavailable; original pidfd checks continue"
        },
        s.verified_reads,
        s.recovered_events,
        s.refused_reads
    )];
    if let Some(error) = &s.last_error {
        lines.push(format!(
            "Recovery capability: {error}. Existing attribution gaps remain visible."
        ));
    }
    if let Some(k) = s.kernel_counters {
        if [k[3], k[4], k[5], k[7]].iter().any(|v| *v > 0) {
            lines.push(format!("Recovery source: missing cached birth {} · read errors {} · tracking refusals {} · invalid read shape {}.",k[3],k[4],k[5],k[7]));
        }
    }
    lines.push("Recovery identifies the original notification actor; operation-time executable/credentials remain unverified. Historical identity grants no live control.".into());
    lines
}

pub(crate) fn alert_lines(
    status: Option<&darkaegis_protocol::AlertRateLimitStatus>,
) -> Vec<String> {
    let Some(status) = status else {
        return vec!["Alert recording allowances: not reported; coverage unknown.".into()];
    };
    if !status.valid() {
        return vec!["Alert recording allowances: invalid status; coverage unknown.".into()];
    }
    let mut lines = vec![
        format!(
            "Alert recording: {}/{} real findings, {}/{} diagnostics admitted in this {}s window; renews in {}s.",
            status.admitted,
            status.host_absolute_limit,
            status.diagnostics_admitted,
            status.diagnostic_limit,
            status.window_seconds,
            status.remaining_ms.div_ceil(1_000)
        ),
        format!(
            "Allowances: repeat {} · actor {} (+severity headroom to {}) · host {} (+new actor/escalation headroom to {}) · unattributed {}.",
            status.repeat_limit,
            status.actor_limit,
            status.actor_absolute_limit,
            status.host_regular_limit,
            status.host_absolute_limit,
            status.unattributed_limit
        ),
    ];
    let c = &status.omissions;
    if c.total() > 0 {
        lines.push(format!("ALERT RECORDING GAP: {} findings withheld since agent start ({} this window). Withheld findings are absent from alert history.",c.total(),status.withheld));
        lines.push(format!("Withheld: repeat {} · actor {} · host {} · unattributed {} · tracking capacity {} · diagnostics {}.",
            c.repeat_scope,c.actor_quota,c.host_budget,c.unattributed_budget,c.tracking_capacity,c.diagnostic_quota));
        lines.push("Canonical collection and prevention are independent; these counters reset on restart. Recent samples are incomplete.".into());
        for s in &status.recent_samples {
            let actor = s.process.as_ref().map_or_else(
                || "actor unknown".into(),
                |p| {
                    format!(
                        "PID {} · birth {} · boot {}",
                        p.pid, p.start_time_monotonic_ns, p.boot_session_id
                    )
                },
            );
            lines.push(format!(
                "Sample: {} · {} · {:?} · {} · {}{} · {} sampled omissions",
                &s.rule_id,
                s.severity,
                s.cause,
                actor,
                s.target
                    .clone()
                    .unwrap_or_else(|| "target unavailable".into()),
                if s.target_truncated {
                    " [truncated]"
                } else {
                    ""
                },
                s.sampled_omissions
            ));
        }
    }
    lines
}

pub(crate) fn history_lines(status: &EventHistoryStatus) -> Vec<String> {
    if !status.enabled {
        return vec![];
    }
    let losses = &status.losses;
    let mut lines = Vec::new();
    if status.dropped_events > 0 {
        let classified = [
            losses.queue_full,
            losses.record_too_large,
            losses.invalid_record,
            losses.writer_failure,
            losses.writer_unavailable,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add);
        let parts = [
            ("queue capacity", losses.queue_full),
            ("oversized metadata", losses.record_too_large),
            ("invalid records", losses.invalid_record),
            ("write failures", losses.writer_failure),
            ("writer unavailable", losses.writer_unavailable),
            (
                "earlier cause unknown",
                status.dropped_events.saturating_sub(classified),
            ),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(label, count)| format!("{label} {count}"))
        .collect::<Vec<_>>();
        lines.push(format!(
            "Recording omissions: {}. Retention eviction is separate.",
            parts.join(" · ")
        ));
    }
    if losses.persisted_total < status.dropped_events {
        lines.push(format!("{} recent omission count(s) not confirmed saved; they may be unavailable after restart.",status.dropped_events-losses.persisted_total));
    }
    lines
}

pub(crate) fn file_line(total: u64, causes: &FilesystemAttributionLosses) -> Option<String> {
    if total == 0 {
        return None;
    }
    let known = causes
        .missing_pid
        .saturating_add(causes.missing_pidfd)
        .saturating_add(causes.generation_unavailable);
    let parts = [
        ("missing actor PID", causes.missing_pid),
        ("missing event pidfd", causes.missing_pidfd),
        (
            "unverified process generation",
            causes.generation_unavailable,
        ),
        ("cause unknown", total.saturating_sub(known)),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    .map(|(label, count)| format!("{label} {count}"))
    .collect::<Vec<_>>();
    Some(format!(
        "File attribution gaps since startup: {}. Actor identity remains unknown.",
        parts.join(" · ")
    ))
}
