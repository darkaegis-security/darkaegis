//! Explicit local process-response command and console helpers.
use darkaegis_protocol::{
    ProcessResponse, ProcessResponseOrigin, ProcessResponsePreview, ProcessResponseTarget,
    ProcessTerminationAction, ProcessTerminationRequest, Request,
};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn inspect(
    socket: &Path,
    target: ProcessResponseTarget,
) -> Result<ProcessResponsePreview, String> {
    crate::client::process_response(socket, Request::ProcessResponseInspect { target })?
        .preview
        .ok_or("agent omitted live preview".into())
}
pub(crate) fn terminate(
    socket: &Path,
    preview: ProcessResponsePreview,
    reason: String,
) -> Result<ProcessResponse, String> {
    terminate_action(socket, preview, reason, ProcessTerminationAction::Terminate)
}
pub(crate) fn terminate_action(
    socket: &Path,
    preview: ProcessResponsePreview,
    reason: String,
    action: ProcessTerminationAction,
) -> Result<ProcessResponse, String> {
    if !preview.ready {
        return Err(preview.refusal.unwrap_or("response is unavailable".into()));
    }
    if action == ProcessTerminationAction::Kill && !preview.force_termination_available {
        return Err("force termination is disabled or the execution epoch is unavailable".into());
    }
    let id = fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map_err(|_| "response identity unavailable")?
        .trim()
        .replace('-', "");
    crate::client::process_response(
        socket,
        Request::ProcessTerminate {
            request: ProcessTerminationRequest {
                action,
                id,
                preview,
                reason,
                origin: ProcessResponseOrigin::Local,
                expires_unix_ms: now_ms() + 60_000,
            },
        },
    )
}
pub(crate) fn run(arguments: Vec<OsString>) -> Result<(), String> {
    let mut args = arguments.into_iter();
    let action = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or("expected inspect, terminate, kill or history")?;
    let mut pid = None;
    let mut start = None;
    let mut boot = None;
    let mut domain = None;
    let mut reason = None;
    let mut socket = PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH);
    let mut json = false;
    let mut confirm = false;
    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid response option")?;
        if !seen.insert(flag.clone()) {
            return Err(format!("duplicate response option {flag}"));
        }
        match flag.as_str() {
            "--json" => json = true,
            "--confirm" => confirm = true,
            "--socket" => socket = PathBuf::from(args.next().ok_or("missing socket path")?),
            "--pid" => {
                pid = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("missing PID")?
                        .parse::<u32>()
                        .map_err(|_| "invalid PID")?,
                )
            }
            "--start-monotonic-ns" => {
                start = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("missing generation")?
                        .parse::<u64>()
                        .map_err(|_| "invalid generation")?,
                )
            }
            "--boot-session-id" => {
                boot = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("missing boot identity")?,
                )
            }
            "--generation-domain" => {
                domain = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("missing generation domain")?
                        .parse::<darkaegis_events::ProcessGenerationDomain>()?,
                );
            }
            "--reason" => {
                reason = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("missing reason")?,
                )
            }
            _ => return Err(format!("unknown response option {flag}")),
        }
    }
    let target = match (pid, start, boot) {
        (None, None, None) if domain.is_none() => None,
        (Some(pid), Some(start_time_monotonic_ns), Some(boot_session_id))
            if pid > 1 && start_time_monotonic_ns > 0 =>
        {
            Some(ProcessResponseTarget {
                generation_domain: domain.unwrap_or_default(),
                pid,
                start_time_monotonic_ns,
                boot_session_id,
            })
        }
        _ => return Err("provide PID, nonzero generation and boot identity together".into()),
    };
    if !matches!(action.as_str(), "terminate" | "kill") && (confirm || reason.is_some()) {
        return Err("--reason and --confirm apply only to termination".into());
    }
    let result = match action.as_str() {
        "history" => {
            crate::client::process_response(&socket, Request::ProcessResponseHistory { target })?
        }
        "inspect" => crate::client::process_response(
            &socket,
            Request::ProcessResponseInspect {
                target: target.ok_or("exact target required")?,
            },
        )?,
        "terminate" | "kill" => {
            if !confirm {
                return Err("termination requires --confirm".into());
            }
            let reason = reason
                .filter(|s| {
                    !s.trim().is_empty() && s.len() <= 500 && !s.chars().any(char::is_control)
                })
                .ok_or("provide a reason of 1–500 bytes")?;
            let preview = inspect(&socket, target.ok_or("exact target required")?)?;
            if action == "kill" {
                terminate_action(&socket, preview, reason, ProcessTerminationAction::Kill)?
            } else {
                terminate(&socket, preview, reason)?
            }
        }
        _ => return Err("expected inspect, terminate, kill or history".into()),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
        );
    } else {
        if let Some(p) = &result.preview {
            println!(
                "PID {} · UID {} · {} · {}",
                p.target.pid,
                p.user_id.map_or("unknown".into(), |u| u.to_string()),
                p.executable
                    .as_deref()
                    .unwrap_or("executable unavailable")
                    .escape_debug(),
                p.refusal.as_deref().unwrap_or("ready for explicit SIGTERM")
            );
        }
        for record in result.record.iter().chain(result.history.iter()) {
            println!(
                "{} · PID {} · {} · {} · signal acknowledged={} · exit confirmed={}{}",
                record.request.id,
                record.request.preview.target.pid,
                record.request.action.signal_name(),
                crate::behavior_policy::outcome_label(
                    &record.outcome,
                    record.signal_sent,
                    record.exit_confirmed
                ),
                record.signal_sent,
                record.exit_confirmed,
                record
                    .detail
                    .as_ref()
                    .map_or(String::new(), |s| format!(" · {s}"))
            );
        }
    }
    if result.record.as_ref().is_some_and(|r| !r.exit_confirmed) {
        return Err("termination was not confirmed; inspect the recorded outcome".into());
    }
    Ok(())
}
