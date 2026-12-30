//! Read-only retained process path and chronological activity, entirely local.
use super::model::{ActivitySnapshot, App};
use super::render::safe;
use darkaegis_behavior::ProcessTreeNode;
use darkaegis_events::{Event, FilePath};

fn path(value: &FilePath) -> String {
    match value {
        FilePath::UnixBytes { value, .. } => match std::str::from_utf8(value) {
            Ok(text) => safe(text),
            Err(_) => format!(
                "Unix path bytes 0x{}",
                value.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
        },
        FilePath::WindowsUtf16 { value, .. } => safe(&String::from_utf16_lossy(value)),
    }
}
fn descendants(lines: &mut Vec<String>, process: &ProcessTreeNode, depth: usize) {
    for child in &process.children {
        let label = child
            .command
            .as_deref()
            .unwrap_or(if child.creation.is_some() {
                "fork-only process"
            } else {
                "execution unavailable"
            });
        lines.push(format!(
            "{}└─ {} · PID {}{}",
            "  ".repeat(depth.min(8)),
            safe(label),
            child.pid,
            if child.exit_observed_unix_ns.is_some() {
                " · exit observed"
            } else {
                ""
            }
        ));
        descendants(lines, child, depth + 1);
    }
}
pub(super) fn lines(app: &App) -> Vec<String> {
    let Some(snapshot) = &app.activity else {
        return vec!["Reading exact process scope and retained activity…".into()];
    };
    render(snapshot)
}
fn render(snapshot: &ActivitySnapshot) -> Vec<String> {
    let identities = match &snapshot.identity_context {
        Ok(r) => crate::identity_context::lines(r)
            .into_iter()
            .map(|s| safe(&s))
            .collect(),
        Err(reason) => vec![format!("User/group context unavailable: {}", safe(reason))],
    };
    let identities = snapshot
        .authentication
        .iter()
        .cloned()
        .chain(identities)
        .collect::<Vec<String>>();
    let Some(p) = &snapshot.node else {
        let mut lines = vec![
            "PROCESS ACTIVITY · RETAINED EVIDENCE".into(),
            format!(
                "PID {} · {}",
                snapshot.requested.pid,
                snapshot.requested.generation_domain.as_str()
            ),
            format!(
                "Boot {} | birth {}",
                safe(&snapshot.requested.boot_session_id),
                snapshot.requested.start_time_monotonic_ns
            ),
            snapshot
                .coverage
                .as_deref()
                .map(safe)
                .unwrap_or_else(|| "Process graph unavailable.".into()),
            String::new(),
        ];
        lines.extend(identities);
        lines.extend(history_lines(snapshot));
        if !snapshot.interpreter_activities.is_empty() {
            lines.push("RECENT INTERPRETER OBSERVATIONS · bounded memory".into());
            for evidence in &snapshot.interpreter_activities {
                lines.push(format!(
                    "{} · {}",
                    safe(&evidence.summary()),
                    evidence.limitation()
                ));
            }
            lines.push(String::new());
        }
        if !snapshot.file_mutations.is_empty() {
            lines.push("RECENT FILE MUTATIONS · bounded memory".into());
            for evidence in &snapshot.file_mutations {
                lines.push(format!(
                    "{} · {}",
                    safe(&evidence.summary()),
                    evidence.limitation()
                ));
            }
            lines.push(String::new());
        }
        if let Some(alert) = &snapshot.retained_finding {
            lines.push(format!(
                "{} · {}",
                crate::timestamp::local_datetime(alert.timestamp_unix_ms),
                safe(&alert.rule_name)
            ));
            if let Some(executable) = &alert.process.executable {
                lines.push(format!("Executable: {}", safe(executable)));
            }
            lines.push(safe(&alert.rationale));
            lines.extend(
                crate::evidence_story::lines(alert)
                    .iter()
                    .map(|line| safe(line)),
            );
        } else {
            lines.push(
                "The full finding is no longer retained locally. No event details inferred.".into(),
            );
        }
        lines.extend([String::new(),"The in-memory graph is not restored from historical records.".into(),
            "The finding's citations do not reconstruct a complete timeline. No current PID was substituted.".into(),
            "Esc returns; r retries the local reads.".into()]);
        return lines;
    };
    let mut lines = vec![
        "PROCESS ACTIVITY SNAPSHOT".into(),
        format!(
            "PID {} · {} · {}",
            p.pid,
            safe(p.command.as_deref().unwrap_or(if p.creation.is_some() {
                "fork-only process"
            } else {
                "execution unavailable"
            })),
            snapshot.requested.generation_domain.as_str()
        ),
        format!(
            "Boot {} | birth {}",
            safe(&snapshot.requested.boot_session_id),
            snapshot.requested.start_time_monotonic_ns
        ),
        format!(
            "Observed execution UID {}{}",
            p.user_id
                .as_deref()
                .map(safe)
                .unwrap_or_else(|| "unavailable".into()),
            snapshot
                .local_user_name
                .as_ref()
                .map(|n| format!(" · {} (current local account mapping)", safe(n)))
                .unwrap_or_default()
        ),
        String::new(),
        "OBSERVED PROCESS PATH".into(),
    ];
    lines.splice(1..1, identities);
    lines.splice(1..1, history_lines(snapshot));
    match &snapshot.ancestry {
        Ok(chain) => {
            for (depth, entry) in chain.entries.iter().rev().enumerate() {
                lines.push(format!(
                    "{}└─ {} · PID {}{}",
                    "  ".repeat(depth.min(8)),
                    safe(entry.command.as_deref().unwrap_or("execution unavailable")),
                    entry.process.pid,
                    if entry.process == snapshot.requested {
                        " · selected"
                    } else {
                        ""
                    }
                ));
            }
            lines.push(format!("Older ancestry: {}", chain.stop.label()));
        }
        Err(error) => lines.push(format!("Ancestry unavailable: {}", safe(error))),
    }
    descendants(&mut lines, p, 1);
    lines.extend([
        String::new(),
        "ACTIVITY TIMELINE · chronological observations".into(),
    ]);
    let mut events: Vec<(u64, String)> = Vec::new();
    for evidence in &snapshot.interpreter_activities {
        events.push((
            evidence.timestamp.observed_unix_ns,
            format!("{} · {}", safe(&evidence.summary()), evidence.limitation()),
        ));
    }
    for evidence in &snapshot.file_mutations {
        events.push(event_line(&Event::FileMutation(evidence.clone())));
    }
    if let Some(fork) = &p.creation {
        events.push((
            fork.timestamp.observed_unix_ns,
            format!("Process created · creator TID {}", fork.parent_task_id),
        ));
    }
    if let Some(at) = p.last_exec_observed_unix_ns {
        events.push((
            at,
            format!(
                "Executed {} · UID {}",
                safe(p.command.as_deref().unwrap_or("unknown")),
                p.user_id
                    .as_deref()
                    .map(safe)
                    .unwrap_or_else(|| "unknown".into())
            ),
        ));
    }
    for c in &p.connections {
        events.push((
            c.timestamp.observed_unix_ns,
            format!(
                "Network {} · {} → {} · {} {}",
                c.direction,
                c.source
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "local endpoint unknown".into()),
                c.destination,
                c.protocol,
                c.outcome
            ),
        ));
        if let Some(flow) = c.flow {
            events.push((
                flow.timestamp.observed_unix_ns,
                format!(
                    "TCP closed · {} · {} ms · ACKed {} B / received {} B",
                    c.destination,
                    flow.duration_ns / 1_000_000,
                    flow.tcp_bytes_acked,
                    flow.tcp_bytes_received
                ),
            ));
        }
    }
    for file in &p.file_activities {
        events.push((
            file.timestamp.observed_unix_ns,
            format!(
                "File {} · {}{}",
                file.operation,
                path(&file.path),
                file.previous_path
                    .as_ref()
                    .map(|old| format!(" · previously {}", path(old)))
                    .unwrap_or_default()
            ),
        ));
    }
    if p.file_activities
        .iter()
        .any(|file| file.operation == darkaegis_events::FileOperation::Accessed)
    {
        lines.push("File access does not prove script execution. Access times are delivery times; the execution epoch is unavailable.".into());
    }
    if let Some(at) = p.exit_observed_unix_ns {
        events.push((at, "Process exit observed".into()));
    }
    events.sort_by_key(|(time, _)| *time);
    for (time, description) in events.iter().take(128) {
        lines.push(format!(
            "{}  {}",
            crate::timestamp::local_datetime(*time / 1_000_000),
            description
        ));
    }
    if events.is_empty() {
        lines.push("No activity detail retained for this process.".into());
    }
    lines.extend([String::new(),format!("Retained network {}/{} · files {}/{} · response truncated {}",p.connections.len(),p.network_connections_observed,p.file_activities.len(),p.file_activities_observed,snapshot.truncated||p.connections_truncated||p.file_activities_truncated),
        "Latest exec and bounded graph evidence; earlier execs and omitted observations may be unavailable.".into(),
        "Order describes observation time, not proof of causation. Ancestors are read sequentially.".into(),
        "An absent exit does not prove the process is still running. Press i for memory/image features.".into(),
        "Snapshot stays stable until r refreshes it. All reads use the local agent.".into()]);
    lines
}

fn history_lines(snapshot: &ActivitySnapshot) -> Vec<String> {
    let page = match &snapshot.history {
        Ok(page) => page,
        Err(error) => return vec![format!("Persistent history unavailable: {}", safe(error))],
    };
    let s = &page.status;
    if !s.enabled {
        return vec!["VOLATILE HISTORY · event persistence is off.".into(),
        "This run's process context resets on restart and can be evicted from memory. Persistent records are not loaded while persistence is off.".into()];
    }
    let date = |at: Option<u64>| {
        at.map(crate::timestamp::local_datetime)
            .unwrap_or_else(|| "none".into())
    };
    let mut lines = vec![
        format!(
            "PERSISTENT LOCAL HISTORY · up to {} hours · {} / {} MiB",
            s.retention_hours,
            s.disk_bytes / 1_048_576,
            s.max_bytes / 1_048_576
        ),
        format!(
            "Available commits: {} → {} · expired/evicted {} · dropped {} · pending {}",
            date(s.oldest_unix_ms),
            date(s.newest_unix_ms),
            s.evicted_events,
            s.dropped_events,
            s.pending_events
        ),
    ];
    lines.extend(crate::recording_health::history_lines(s));
    if !s.active {
        lines.push(format!(
            "History recording stopped: {}. Detection continues; newer evidence may be missing.",
            safe(s.last_error.as_deref().unwrap_or("writer unavailable"))
        ));
    }
    if s.unclean_shutdowns > 0 {
        lines.push(format!(
            "{} interrupted history session(s); uncommitted events may be missing.",
            s.unclean_shutdowns
        ));
    }
    if page.sessions.len() > 1 {
        lines.push("Agent restarts interrupt collection. Stored observations survive; the intervals between sessions are gaps.".into());
    }
    if page.events.is_empty() {
        lines.push("No persisted observations for this exact process on this page. It may predate opt-in or have expired under retention/disk limits.".into());
    } else {
        if page.events.iter().any(|item|matches!(&item.event,Event::FileActivity(file) if file.operation==darkaegis_events::FileOperation::Accessed)){
            lines.push("File access does not prove script execution. Access times are delivery times; the execution epoch is unavailable.".into());
        }
        lines.push("STORED ACTIVITY · observations within this page".into());
        let mut events = page
            .events
            .iter()
            .map(|item| event_line(&item.event))
            .collect::<Vec<_>>();
        events.sort_by_key(|(at, _)| *at);
        for (at, description) in events {
            lines.push(format!(
                "{}  {}",
                crate::timestamp::local_datetime(at / 1_000_000),
                description
            ));
        }
        lines.push(format!("n older{} · p previous · r newest. Page follows ingestion order; timestamps are observations.",if page.next_before.is_some(){" available"}else{" unavailable"}));
    }
    lines.push("Only enabled telemetry is stored; command arguments, file contents and packet payloads are excluded.".into());
    lines.push(String::new());
    lines
}
fn event_line(event: &Event) -> (u64, String) {
    let (at, text) = match event {
        Event::ProcessFork(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Process created · PID {} ← parent PID {}",
                e.process.pid, e.parent.pid
            ),
        ),
        Event::ProcessExec(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Executed {} · PID {} · UID {}",
                safe(
                    e.executable
                        .path
                        .as_deref()
                        .unwrap_or(&e.executable.command)
                ),
                e.process.pid,
                safe(&e.user.user_id)
            ),
        ),
        Event::ProcessExit(e) => (
            e.timestamp.observed_unix_ns,
            format!("Process exit observed · PID {}", e.process.pid),
        ),
        Event::FileActivity(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "File {} · {} · PID {}",
                e.operation,
                path(&e.path),
                e.process.pid
            ),
        ),
        Event::IdentityContext(e) => (
            e.timestamp.observed_unix_ns,
            format!("{} · PID {}", safe(&e.summary()), e.process.pid),
        ),
        Event::InterpreterActivity(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "{} · PID {} · {}",
                safe(&e.summary()),
                e.process.pid,
                e.limitation()
            ),
        ),
        Event::FileMutation(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "{} · PID {} thread {} · {}",
                safe(&e.summary()),
                e.process.pid,
                e.thread_id,
                e.limitation()
            ),
        ),
        Event::NetworkConnect(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Network {} {} · {} → {} · PID {}",
                e.direction,
                e.protocol,
                e.source
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "unknown local endpoint".into()),
                e.destination,
                e.process.pid
            ),
        ),
        Event::NetworkFlow(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "TCP closed · {} → {} · {} ms · ACKed {} B / received {} B",
                e.source,
                e.destination,
                e.duration_ns / 1_000_000,
                e.tcp_bytes_acked,
                e.tcp_bytes_received
            ),
        ),
        Event::MemoryActivity(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Memory {:?} · PID {} · {} bytes · executable {}",
                e.operation, e.process.pid, e.length, e.protection.executable
            ),
        ),
        Event::ProcessAccess(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Process access {:?} · actor PID {} → target PID {}{} · attribution {}",
                e.operation,
                e.actor.pid,
                e.target.pid,
                if matches!(&e.platform,Some(darkaegis_events::ProcessAccessPlatformMetadata::Linux(meta)) if meta.write_confirmed)
                {
                    " · write kernel-confirmed"
                } else {
                    ""
                },
                e.evidence
            ),
        ),
        Event::ExecutableImage(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Executable image · {} · PID {}",
                path(&e.path),
                e.process.pid
            ),
        ),
        Event::ProcessFault(e) => (
            e.timestamp.observed_unix_ns,
            format!("Process fault {:?} · PID {}", e.fault, e.process.pid),
        ),
        Event::PrivilegeChange(e) => (
            e.timestamp.observed_unix_ns,
            format!(
                "Credential {:?} · UID {} → {} · PID {}",
                e.outcome,
                safe(&e.requesting_identity.user_id),
                e.target_identity
                    .as_ref()
                    .map(|i| safe(&i.user_id))
                    .unwrap_or_else(|| "unknown".into()),
                e.process.pid
            ),
        ),
    };
    (at, text)
}
