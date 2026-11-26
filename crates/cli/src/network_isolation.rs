//! Local leased containment.
use crate::client;
use darkaegis_common::config::DEFAULT_SOCKET_PATH;
use darkaegis_protocol::{
    NetworkIsolationAction as Action, NetworkIsolationPreview, NetworkIsolationRequest,
    ProcessResponseOrigin, Request,
};
use std::{ffi::OsString, io::Read, path::PathBuf};

pub(crate) fn action(
    socket: &std::path::Path,
    preview: NetworkIsolationPreview,
    action: Action,
    seconds: u32,
    reason: String,
) -> Result<darkaegis_protocol::NetworkIsolationResponse, String> {
    let mut nonce = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|e| e.to_string())?;
    let id = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let expires_unix_ms = preview.expires_unix_ms;
    let request = NetworkIsolationRequest {
        id,
        action,
        preview,
        lease_seconds: seconds,
        reason,
        origin: ProcessResponseOrigin::Local,
        expires_unix_ms,
    };
    let result = client::network_isolation(
        socket,
        Request::NetworkIsolationApply {
            request: request.clone(),
            detailed: true,
        },
    );
    match result {
        Err(e) if e.starts_with("invalid_request:") => client::network_isolation(
            socket,
            Request::NetworkIsolationApply {
                request,
                detailed: false,
            },
        ),
        other => other,
    }
}
pub(crate) fn history(
    socket: &std::path::Path,
) -> Result<darkaegis_protocol::NetworkIsolationResponse, String> {
    match client::network_isolation(
        socket,
        Request::NetworkIsolationEvidence {
            before_generation: None,
        },
    ) {
        Err(e) if e.starts_with("invalid_request:") => {
            client::network_isolation(socket, Request::NetworkIsolationHistory)
        }
        other => other,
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
    if !matches!(
        operation.as_str(),
        "status" | "inspect" | "history" | "isolate" | "release"
    ) {
        return Err("usage: dactl isolation status|inspect|history|isolate|release [--seconds N] [--reason TEXT --confirm] [--socket PATH] [--json]".into());
    }
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut json = false;
    let mut confirm = false;
    let mut reason = None;
    let mut seconds = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => {
                socket = PathBuf::from(args.next().ok_or("--socket requires a path")?)
            }
            Some("--json") => json = true,
            Some("--confirm") => confirm = true,
            Some("--reason") => {
                reason = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("--reason requires UTF-8 text")?,
                )
            }
            Some("--seconds") => {
                seconds = Some(
                    args.next()
                        .and_then(|s| s.into_string().ok())
                        .ok_or("--seconds requires a duration")?
                        .parse::<u32>()
                        .map_err(|_| "--seconds requires an integer")?,
                )
            }
            _ => return Err("unknown isolation option".into()),
        }
    }
    let changing = matches!(operation.as_str(), "isolate" | "release");
    if changing && (!confirm || reason.as_ref().is_none_or(|s| s.trim().is_empty())) {
        return Err("Network isolation changes require --reason TEXT --confirm; isolation uses a finite lease.".into());
    }
    if operation != "isolate" && seconds.is_some() {
        return Err("--seconds applies only to isolate (including explicit renewal)".into());
    }
    let mut response = if operation == "history" {
        history(&socket)
    } else {
        client::network_isolation(
            &socket,
            match operation.as_str() {
                "inspect" | "isolate" | "release" => Request::NetworkIsolationInspect,
                _ => Request::NetworkIsolationStatus,
            },
        )
    }?;
    if changing {
        let preview = response
            .preview
            .take()
            .ok_or("agent did not return a namespace preview")?;
        if operation == "isolate" && !preview.ready {
            return Err(format!(
                "Isolation unavailable: {}",
                preview
                    .refusal
                    .as_deref()
                    .unwrap_or("preflight unavailable")
            ));
        }
        let duration = if operation == "isolate" {
            seconds.unwrap_or(response.status.default_lease_seconds)
        } else {
            0
        };
        response = action(
            &socket,
            preview,
            if operation == "isolate" {
                Action::Isolate
            } else {
                Action::Release
            },
            duration,
            reason.unwrap_or_default(),
        )?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let s = &response.status;
    println!(
        "Network isolation: {} | active {} | revision {}",
        s.state,
        s.active.map_or("unknown", |v| if v { "yes" } else { "no" }),
        s.generation
    );
    if let Some(reason) = &s.degraded_reason {
        println!("Unavailable: {reason}");
    }
    if let Some(seconds) = s.remaining_seconds {
        println!(
            "Kernel lease: approximately {seconds}s remaining; expiry does not depend on the agent."
        );
    }
    if let Some(preview) = &response.preview {
        println!(
            "Boot {} | network namespace {}",
            preview.target.boot_session_id, preview.target.namespace_id
        );
        for rule in &preview.management_allow {
            println!("Management exception: {rule}");
        }
        if preview.management_allow != preview.active_management_allow
            && !preview.active_management_allow.is_empty()
        {
            for rule in &preview.active_management_allow {
                println!("Existing lease exception: {rule}");
            }
        }
    }
    let records = response
        .record
        .iter()
        .chain(response.history.iter().filter(|_| operation == "history"));
    for r in records {
        for line in receipt_lines(r) {
            println!("{line}");
        }
    }
    Ok(())
}

pub(crate) fn receipt_lines(r: &darkaegis_protocol::NetworkIsolationRecord) -> Vec<String> {
    let action = match r.request.action {
        Action::Isolate => "Isolate",
        Action::Release => "Release",
    };
    let origin = match r.request.origin {
        ProcessResponseOrigin::Local => "Local operator",
        ProcessResponseOrigin::BehaviorPolicy => "Behavior policy",
    };
    let state = match r.active {
        Some(true) => "isolated",
        Some(false) => "inactive",
        None => "unconfirmed",
    };
    let time = crate::timestamp::local_datetime;
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
    let mut lines = vec![
        format!(
            "{} · {action} · {} · kernel state {state}",
            time(r.updated_unix_ms),
            clean(&r.outcome)
        ),
        format!(
            "  Requested by · {origin} · agent socket UID {}",
            r.actor_uid
        ),
        format!("  Reason · {}", clean(&r.request.reason)),
        format!(
            "  Verification · {} · receipt {}",
            clean(r.detail.as_deref().unwrap_or("unavailable")).replace('_', " "),
            if r.outcome_durable {
                "saved"
            } else {
                "not durable"
            }
        ),
        format!(
            "  Receipt · {} · requested {}",
            clean(&r.request.id),
            time(r.requested_unix_ms)
        ),
        format!(
            "  Scope · host IPv4/IPv6 · network namespace {}",
            clean(&r.request.preview.target.namespace_id)
        ),
    ];
    if r.request.action == Action::Isolate {
        lines.push(format!(
            "  Requested lease · {} seconds",
            r.request.lease_seconds
        ));
    }
    if let Some(c) = &r.confirmation {
        lines.push(format!(
            "  {} confirmed · {}",
            if c.renewed { "Renewal" } else { "Isolation" },
            time(c.observed_unix_ms)
        ));
    }
    if let Some(at) = r.lease_expires_unix_ms {
        lines.push(format!("  Lease deadline at observation · {}", time(at)));
    }
    let paths = if r.request.action == Action::Release {
        &r.request.preview.active_management_allow
    } else {
        &r.request.preview.management_allow
    };
    for path in paths {
        lines.push(format!("  Management exception · {}", clean(path)));
    }
    lines.push(match &r.packet_counts{
        Some(c)=>format!("  Dropped packets through {} · inbound {} · outbound {} · forwarded {} (includes renewals)",time(c.sampled_unix_ms),c.inbound,c.outbound,c.forwarded),
        None=>"  Dropped packets · counts unavailable".into(),
    });
    lines
}
