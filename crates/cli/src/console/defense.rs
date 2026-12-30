//! Local protection posture and original bounded response receipts.
use super::model::App;
use super::render::safe;
use darkaegis_protocol::ProtectionMode;

fn mode(mode: ProtectionMode, active: bool, reason: Option<&str>) -> String {
    if mode == ProtectionMode::Off {
        return "Off".into();
    }
    if let Some(reason) = reason {
        return format!("{} · degraded: {}", mode.as_str(), safe(reason));
    }
    if !active {
        return format!("{} requested · unavailable", mode.as_str());
    }
    mode.as_str().to_ascii_uppercase()
}

pub(super) fn summary(app: &App) -> Vec<String> {
    let mut rows = vec!["DEFENSE · 5 opens protection and response".into()];
    if app.error.is_some() || app.defense_checked.is_none() {
        rows.push(
            "Protection status unavailable; agent health does not establish enforcement.".into(),
        );
        return rows;
    }
    let age = app
        .defense_checked
        .map(|at| at.elapsed().as_secs())
        .unwrap_or(0);
    rows.push(format!(
        "Protection read {age}s ago{}; configured scopes only.",
        if age > 45 { " · STALE" } else { "" }
    ));
    rows.push(match &app.protection {
        Some(p) => format!(
            "Execution prevention: {}",
            match p.mode.as_str() {
                "off" => mode(ProtectionMode::Off, p.active, None),
                "enforce" => mode(
                    ProtectionMode::Enforce,
                    p.active,
                    p.degraded_reason.as_deref()
                ),
                "audit" => mode(
                    ProtectionMode::Audit,
                    p.active,
                    p.degraded_reason.as_deref()
                ),
                _ => "Unknown mode".into(),
            }
        ),
        None => format!(
            "Execution prevention unavailable: {}",
            safe(app.protection_error.as_deref().unwrap_or("not reported"))
        ),
    });
    if let Some(w) = app.protection.as_ref().and_then(|p| p.file_write.as_ref()) {
        rows.push(crate::behavior_policy::file_write_heading(w));
    }
    if let Some(w) = &app.workload {
        let label = |p: &Option<darkaegis_protocol::BehaviorPolicyStatus>| {
            p.as_ref()
                .map(|p| mode(p.mode, p.active, p.degraded_reason.as_deref()))
                .unwrap_or_else(|| "Unavailable".into())
        };
        rows.push(format!(
            "Behavior / {}: {}",
            w.profile_id.as_deref().unwrap_or("default"),
            label(&w.status.behavior_policy)
        ));
        for named in &w.profiles {
            rows.push(format!(
                "Behavior / {}: {}",
                safe(&named.id),
                label(&named.status.behavior_policy)
            ));
        }
    } else {
        rows.push(format!(
            "Behavior response unavailable: {}",
            safe(app.workload_error.as_deref().unwrap_or("not reported"))
        ));
    }
    if let Some(n) = &app.isolation {
        let s = &n.status;
        rows.push(format!(
            "Network: {}{}",
            match s.active {
                Some(true) => "isolated at verification",
                Some(false) if !s.enabled => "capability Off",
                Some(false) => "not isolated at verification",
                None => "unconfirmed",
            },
            s.verified_unix_ms
                .map(|at| format!(" · {}", crate::timestamp::local_datetime(at)))
                .unwrap_or_default()
        ));
        if let Some(at) = s.lease_expires_unix_ms {
            rows.push(format!(
                "Lease deadline {} · inspect to verify release",
                crate::timestamp::local_datetime(at)
            ));
        }
        if let Some(reason) = &s.degraded_reason {
            rows.push(format!("Network state unavailable: {}", safe(reason)));
        }
    } else {
        rows.push("Network isolation unavailable.".into());
    }
    rows
}
pub(super) fn lines(app: &App) -> Vec<String> {
    let mut rows = summary(app);
    rows.insert(
        0,
        "f  File quarantine · inspect, hold, verify, restore and review recovery".into(),
    );
    if let Some(p) = &app.protection {
        rows.push(
            "Execution checks configured digests on selected mounts only. Audit records matches."
                .into(),
        );
        if p.mount_paths.is_empty() {
            rows.push("No execution mounts reported.".into());
        }
        for mount in &p.mount_paths {
            rows.push(format!("Execution mount · {}", safe(mount)));
        }
        rows.push("Unsupported coverage cannot promise prevention. A score alone does not block execution.".into());
        rows.push(
            "Behavior response acts after activity. Quarantine leaves running processes alone."
                .into(),
        );
    }
    if let Some(w) = app.protection.as_ref().and_then(|p| p.file_write.as_ref()) {
        rows.extend(
            crate::behavior_policy::file_write_lines(w)
                .into_iter()
                .skip(1)
                .map(|s| safe(&s)),
        );
    }

    rows.extend([
        String::new(),
        "CONTROLS".into(),
        "o/a/e execution mode · b behavior · [/] select behavior profile · n network".into(),
        "3 opens processes: t normal / Shift+T force response; reason and confirmation required."
            .into(),
        "4 opens collection health. No action occurs from viewing Defense.".into(),
        String::new(),
        "EXECUTION DECISIONS · retained local records".into(),
    ]);
    if let Some(p) = &app.protection {
        rows.push(format!(
            "Agent counters: blocked {} · Audit matches {} · unavailable {} · overflows {}",
            p.blocked, p.would_block, p.unavailable, p.queue_overflows
        ));
        for d in p.recent.iter().rev().take(8) {
            rows.push(format!(
                "{} · PID {} · {}",
                crate::behavior_policy::decision_label(d),
                d.reported_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                safe(&d.reason.replace('_', " "))
            ));
            if let Some(why) = crate::behavior_policy::block_explanation(d) {
                rows.push(format!("  Why blocked · {why}"));
                rows.push(
                    "  Outcome · Enforce requested denial. Kernel confirmed execution was denied."
                        .into(),
                );
                rows.push(format!(
                    "  Receipt ID · {}",
                    crate::behavior_policy::execution_receipt_id(d)
                ));
                if d.reason == "blocked_digest_match" {
                    let note = d.context.as_ref().and_then(|c| c.policy_reason.as_deref());
                    rows.push(format!(
                        "  Administrator reason · {}",
                        note.map(safe)
                            .unwrap_or_else(|| "No reason recorded".into())
                    ));
                }
                if let Some(hash) = &d.sha256 {
                    rows.push(format!("  Executable SHA-256 · {}", safe(hash)));
                }
            }
            rows.extend(crate::behavior_policy::approval_lines(d));
            if let Some(c) = &d.context {
                let path = |p: &Option<darkaegis_events::FilePath>| {
                    p.as_ref()
                        .map(|p| p.escaped_display())
                        .unwrap_or_else(|| "Unavailable".into())
                };
                rows.push(format!("  Executable · {}", path(&c.executable_path)));
                rows.push(format!(
                    "  Working directory · {}",
                    path(&c.working_directory)
                ));
                if let Some(actor) = &c.actor {
                    let account =
                        |v: &darkaegis_protocol::ExecutionBlockAccount, kind| match &v.name {
                            Some(name) => format!("{} ({kind} {})", safe(name), v.id),
                            None => format!("{kind} {}", v.id),
                        };
                    rows.push(format!(
                        "  Requesting user · {} · {}",
                        account(&actor.user, "UID"),
                        account(&actor.group, "GID")
                    ));
                    if actor.user.id != actor.effective_user.id
                        || actor.group.id != actor.effective_group.id
                    {
                        rows.push(format!(
                            "  Effective credentials · {} · {}",
                            account(&actor.effective_user, "UID"),
                            account(&actor.effective_group, "GID")
                        ));
                    }
                    if let Some(login) = &actor.login_user {
                        rows.push(format!("  Login user · {}", account(login, "UID")));
                    }
                } else {
                    rows.push("  Requesting user · Unavailable".into());
                }
            } else if d.disposition == "blocked" {
                rows.push("  Executable path, working directory and credentials unavailable for this receipt.".into());
            }
        }
        if p.recent.is_empty() {
            rows.push("No recent execution decisions retained; this does not establish complete coverage.".into());
        }
    }
    rows.extend([
        String::new(),
        "BEHAVIOR DECISIONS · selected profile".into(),
    ]);
    if let Some(w) = &app.workload {
        for d in &w.behavior_decisions {
            rows.push(format!(
                "{} · PID {} · {} · {} · {}",
                crate::timestamp::local_datetime(d.updated_unix_ms),
                d.process.pid,
                crate::behavior_policy::outcome_label(&d.outcome, d.signal_sent, d.exit_confirmed),
                d.action.signal_name(),
                safe(&d.reason)
            ));
        }
    }
    rows.extend([
        String::new(),
        "PROCESS RESPONSE · retained local receipts".into(),
    ]);
    if let Some(r) = &app.defense_responses {
        if r.history.is_empty() {
            rows.push("No process response receipts retained.".into());
        }
        for r in &r.history {
            rows.push(format!(
                "{} · {} · PID {} · {} · {}",
                crate::timestamp::local_datetime(r.updated_unix_ms),
                if r.request.origin == darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy {
                    "Automatic policy"
                } else {
                    "Operator"
                },
                r.request.preview.target.pid,
                crate::behavior_policy::outcome_label(&r.outcome, r.signal_sent, r.exit_confirmed),
                safe(&r.request.reason)
            ));
        }
    } else {
        rows.push(format!(
            "Response history unavailable: {}",
            safe(app.defense_error.as_deref().unwrap_or("not loaded"))
        ));
    }
    rows.extend([
        String::new(),
        "NETWORK RESPONSE · retained local receipts".into(),
    ]);
    if let Some(i) = &app.isolation {
        for r in &i.history {
            rows.extend(crate::network_isolation::receipt_lines(r));
        }
    }
    rows.extend([String::new(),"COVERAGE".into(),"Audit records without stopping execution. Stopping an actor does not undo completed file changes.".into()]);
    if let Some(s) = &app.status {
        if !s.process_identity.healthy {
            rows.push("Exact process identity source unavailable or degraded.".into());
        }
        if s.persistence_evidence.configured && !s.persistence_evidence.active {
            rows.push("Selected file-mutation source configured but inactive.".into());
        }
        if s.interpreter_evidence.configured && !s.interpreter_evidence.active {
            rows.push("Interpreter source configured but inactive.".into());
        }
        if s.event_history.dropped_events > 0 {
            rows.push(format!("Cumulative history omissions: {}. Inspect Health for causes; not assigned to these actions.",s.event_history.dropped_events));
        }
    }
    rows
}
