//! Standalone behavior-policy status and versioned local mode control.
use crate::client;
use darkaegis_common::config::DEFAULT_SOCKET_PATH;
use darkaegis_protocol::ProtectionMode;
use std::{ffi::OsString, path::PathBuf};

pub(crate) fn outcome_label(outcome: &str, signal_sent: bool, exit_confirmed: bool) -> &str {
    match outcome {
        "exited" if signal_sent && exit_confirmed => "Execution stopped",
        "exited" => "Response outcome unverified",
        "audit" => "Would stop — Audit mode",
        "excepted" => "Response skipped — maintenance exception",
        "refused" | "rejected" => "Response refused",
        "exit_unconfirmed" | "signal_sent" => "Signal sent — exit unconfirmed",
        "already_exited" => "Process had already exited",
        "requested" => "Response requested — awaiting outcome",
        _ => outcome,
    }
}

pub(crate) fn execution_label(disposition: &str) -> &str {
    match disposition {
        "blocked" => "Execution blocked",
        "would_block" => "Would block — Audit mode",
        "allowed" => "Execution allowed",
        "unavailable" => "Execution decision unavailable",
        _ => disposition,
    }
}

pub(crate) fn decision_label(d: &darkaegis_protocol::ProtectionDecision) -> &str {
    if d.reason == "allowed_by_path_exception" && d.disposition == "allowed" {
        if d.mode == "audit" {
            "Path approval matched (Audit)"
        } else {
            "Allowed by exception"
        }
    } else {
        execution_label(&d.disposition)
    }
}

/// Identifier used by both the local decision display and the shared finding.
pub(crate) fn execution_receipt_id(d: &darkaegis_protocol::ProtectionDecision) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(d.decision_id.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn approval_lines(d: &darkaegis_protocol::ProtectionDecision) -> Vec<String> {
    let Some(p) = d
        .context
        .as_ref()
        .and_then(|c| c.path_approval.as_ref())
        .filter(|p| p.valid())
    else {
        return vec![];
    };
    let expiry = if p.expires_unix_ms == 1 {
        "Revoked".into()
    } else {
        crate::timestamp::local_datetime(p.expires_unix_ms)
    };
    let mut lines = vec![
        format!("Approved SHA-256 · {}", p.sha256),
        format!("Approved by {} · expires {expiry}", p.approved_by),
        format!("Approval reason · {}", p.reason),
    ];
    if let Some(id) = &p.source_receipt {
        lines.push(format!("Original blocked receipt · {id}"));
    }
    lines
}

pub(crate) fn block_explanation(d: &darkaegis_protocol::ProtectionDecision) -> Option<String> {
    use darkaegis_protocol::{ProtectionAction, ProtectionKernelResponse, ProtectionVerdict};
    if d.mode == "enforce"
        && d.disposition == "blocked"
        && d.verdict == ProtectionVerdict::PolicyMatch
        && d.requested_action == ProtectionAction::Deny
        && d.kernel_response == ProtectionKernelResponse::Confirmed
    {
        let explanation = match d.reason.as_str() {
            "blocked_digest_match" => "File SHA-256 matched the host blocklist",
            "pinned_digest_changed" => "The file at the approved path has a different SHA-256",
            "pinned_digest_unverified" => "The approved path’s SHA-256 could not be verified",
            "path_approval_expired" => "The path approval expired or was revoked",
            "execution_path_unverified" => {
                "The path could not be verified while path approvals were active"
            }
            _ => return None,
        };
        Some(format!("{explanation} (policy v{}).", d.policy_version))
    } else {
        None
    }
}

pub(crate) fn run(arguments: Vec<OsString>) -> Result<(), String> {
    let mut args = arguments.into_iter().peekable();
    let operation = if args
        .peek()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.starts_with("--"))
    {
        "status".into()
    } else {
        args.next()
            .and_then(|s| s.into_string().ok())
            .unwrap_or_else(|| "status".into())
    };
    let requested = if operation == "mode" {
        Some(match args.next().and_then(|s|s.into_string().ok()).as_deref(){
        Some("off")=>ProtectionMode::Off,Some("audit")=>ProtectionMode::Audit,Some("enforce")=>ProtectionMode::Enforce,
        _=>return Err("usage: dactl behavior mode off|audit|enforce [--confirm] [--socket PATH] [--json]".into()),
    })
    } else {
        None
    };
    if !matches!(operation.as_str(), "status" | "history" | "mode") {
        return Err("usage: dactl behavior status|history|mode off|audit|enforce".into());
    }
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut json = false;
    let mut confirm = false;
    let mut profile = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => {
                socket = PathBuf::from(args.next().ok_or("--socket requires a path")?)
            }
            Some("--profile") => {
                let id = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .ok_or("--profile requires an ID")?;
                profile = if id == "default" { None } else { Some(id) };
            }
            Some("--json") => json = true,
            Some("--confirm") => confirm = true,
            _ => return Err("unknown behavior policy option".into()),
        }
    }
    let mut response = client::query_workload_profile(&socket, profile.as_deref())?;
    if let Some(mode) = requested {
        if mode == ProtectionMode::Enforce && !confirm {
            return Err("Enforce sends the configured signal to verified targets; pass --confirm to enable this scoped policy".into());
        }
        let status = response
            .status
            .behavior_policy
            .as_ref()
            .ok_or("behavior policy unavailable in this agent")?;
        response = client::set_behavior_profile_mode(
            &socket,
            profile.as_deref(),
            mode,
            status.policy_version,
            status.mode_generation,
            &status.policy_fingerprint,
        )?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let p = response
        .status
        .behavior_policy
        .as_ref()
        .ok_or("behavior policy unavailable in this agent")?;
    println!(
        "Profile: {}",
        response.profile_id.as_deref().unwrap_or("default")
    );
    for other in &response.profiles {
        println!(
            "Profile {}: {} · {}",
            other.id,
            other.status.service_unit,
            other
                .status
                .behavior_policy
                .as_ref()
                .map_or("unavailable", |p| p.mode.as_str())
        );
    }
    println!(
        "Behavior response: {} | {} | policy v{} | mode revision {} | active {}",
        p.mode.as_str(),
        p.action.signal_name(),
        p.policy_version,
        p.mode_generation,
        p.active
    );
    for line in crate::service_verification::lines(response.status.service_verification.as_ref()) {
        println!("{line}");
    }
    println!(
        "Response classes: network/write/execute={}; process writes={}; anonymous RWX={}; unlinked execution={}; approved network/process write={}; interpreter/process write={}; selected program/process write={}; qualified persistence={}; file tampering={}; legacy persistence=detection only",
        p.network_execution_enabled,
        p.process_write_enabled,
        p.executable_memory_enabled,
        p.unlinked_execution_enabled,
        p.approved_process_write_enabled,
        p.interpreter_process_write_enabled,
        p.selected_process_write_enabled,
        p.persistence_mutation_enabled,
        p.file_tampering_enabled
    );
    println!(
        "Approved network-chain roots: {} | approved-image response requires the separate network/process-write permission",
        response.status.approved_network_roots
    );
    println!(
        "SSH payload permission: {} | internal network/write/execute policy only; manual management guards remain",
        response.status.ssh_payload_response_opt_in
    );
    if let Some(reason) = &p.degraded_reason {
        println!("Unavailable: {reason}");
    }
    println!(
        "Retained {} | Audit {} | Exceptions {} | Refused {} | Signals {} | Exit confirmed {} | Unconfirmed {}",
        p.retained_decisions,
        p.would_terminate,
        p.excepted,
        p.refused,
        p.signal_sent,
        p.exit_confirmed,
        p.unconfirmed
    );
    if operation == "history" {
        for record in response.behavior_decisions {
            println!(
                "{} · {} · {} · PID {} · {} · {} · {}",
                crate::timestamp::local_datetime(record.updated_unix_ms),
                record.mode.as_str(),
                record.action.signal_name(),
                record.process.pid,
                record.rule_id,
                outcome_label(&record.outcome, record.signal_sent, record.exit_confirmed),
                record.reason
            );
        }
    }
    Ok(())
}

pub(crate) fn file_write_heading(s: &darkaegis_protocol::FileWriteStatus) -> String {
    let readiness = match (&s.mode[..], s.active, s.unavailable.as_deref()) {
        ("off", _, _) => "Off", (_, _, Some(reason)) => reason,
        (_, true, _) => "active", _ => "waiting for attachment",
    };
    format!("File-write protection · {} · {}", s.mode, readiness)
}
pub(crate) fn file_write_lines(s: &darkaegis_protocol::FileWriteStatus) -> Vec<String> {
    let mut lines = vec![file_write_heading(s)];
    if s.storage_error { lines.push("File-write evidence may be incomplete. Check journal storage and agent logs.".into()); }
    if s.lost > 0 { lines.push(format!("Missing kernel receipts · {}", s.lost)); }
    for d in s.recent.iter().rev() {
        let outcome = if d.blocked {"File write blocked · EPERM"} else {"Would block file write · Audit permitted"};
        lines.push(format!("{outcome} · {} · {} · {}",d.observed_unix_ms,d.operation.label(),d.path));
        lines.push(format!("  {} · {} · PID {} · UID {} · GID {}",d.service_unit,d.executable.as_deref().unwrap_or("executable unavailable"),d.pid,d.uid,d.gid));
        lines.push(format!("  Policy reason · {}",d.reason));
    }
    lines
}
