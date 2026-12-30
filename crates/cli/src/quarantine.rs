//! File response CLI and shared presentation for the console.
use darkaegis_protocol::quarantine::{Action, CHECKS, Identity, Report};
use std::{ffi::OsString, path::PathBuf};
const HELP: &str = "dactl quarantine list [BEFORE_ID]
dactl quarantine inspect ABSOLUTE_PATH
dactl quarantine hold TICKET --reason TEXT --confirm
dactl quarantine check ITEM_ID
dactl quarantine restore TICKET --reason TEXT --confirm
dactl quarantine sign-off TICKET --check TEXT (six times, in order) --confirm
All accept --socket PATH and --json. Tickets expire in two minutes.
Inspect before hold. Check before restore or sign-off. Nothing stops running processes.";

pub(crate) fn describe(i: &Identity) -> Vec<String> {
    vec![
        format!("File  {}", i.path),
        format!("SHA-256  {}", i.sha256),
        format!(
            "UID {}   GID {}   mode {:04o}   {} bytes",
            i.uid, i.gid, i.mode, i.size
        ),
        format!(
            "Device:inode {}   parent {}   modified {}.{:09} UTC epoch",
            i.file, i.parent, i.mtime, i.nanos
        ),
    ]
}
pub(crate) fn lines(r: &Report) -> Vec<String> {
    let mut lines=vec![format!("Outcome  {}",r.outcome),
        format!("Direct files in {}", r.directories.join(", ")),
        "Manual only. Holding a file does not stop running processes. Restore never overwrites a destination.".into()];
    if let Some(i) = &r.preview {
        lines.extend(describe(i))
    }
    if r.outcome == "catalog" && r.items.is_empty() {
        lines.push("No quarantine records.".into());
    }
    for (n, item) in r.items.iter().enumerate() {
        lines.push(format!(
            "{}  {}   {}   {}",
            n + 1,
            item.state,
            item.id,
            item.original.path
        ));
        if r.outcome != "catalog" {
            lines.extend(describe(&item.original));
            if let Some(id) = &item.restored {
                lines.push(format!("Restored device:inode {id}"));
            }
            lines.push(
                if item.signed_off {
                    "Last disposition signed off"
                } else {
                    "Recovery sign-off outstanding"
                }
                .into(),
            );
        }
    }
    for event in &r.history {
        lines.push(format!(
            "{}   {}   {}   {}",
            event.at_ms, event.actor, event.outcome, event.detail
        ));
        if let Some(checks) = &event.checks {
            for (key, value) in CHECKS.iter().zip(checks.iter()) {
                lines.push(format!("  {key} · {value}"));
            }
        }
    }
    lines
}
pub(crate) fn run(args: Vec<OsString>) -> Result<(), String> {
    let mut args = args
        .into_iter()
        .map(|v| v.into_string().map_err(|_| "expected UTF-8".to_owned()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let mut socket = PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH);
    let (mut json, mut confirm, mut reason, mut checks, mut words) =
        (false, false, None, Vec::new(), Vec::new());
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{HELP}\nRecovery fields: {}", CHECKS.join(" / "));
                return Ok(());
            }
            "--socket" => socket = PathBuf::from(args.next().ok_or(HELP)?),
            "--reason" if reason.is_none() => reason = Some(args.next().ok_or(HELP)?),
            "--check" => checks.push(args.next().ok_or(HELP)?),
            "--confirm" => confirm = true,
            "--json" => json = true,
            s if s.starts_with('-') => return Err(HELP.into()),
            _ => words.push(arg),
        }
    }
    let op = words.first().map(String::as_str).unwrap_or("list");
    let arg = words.get(1).cloned();
    let change = matches!(op, "hold" | "restore" | "sign-off");
    if words.len() > 2
        || confirm != change
        || reason.is_some() != matches!(op, "hold" | "restore")
        || (!checks.is_empty() && op != "sign-off")
    {
        return Err(HELP.into());
    }
    let action = match op {
        "list" => Action::List { before: arg },
        "inspect" => Action::Inspect {
            path: arg.ok_or(HELP)?,
        },
        "check" => Action::Check {
            id: arg.ok_or(HELP)?,
        },
        "hold" => Action::Hold {
            ticket: arg.ok_or(HELP)?,
            reason: reason.ok_or(HELP)?,
        },
        "restore" => Action::Restore {
            ticket: arg.ok_or(HELP)?,
            reason: reason.ok_or(HELP)?,
        },
        "sign-off" => Action::SignOff {
            ticket: arg.ok_or(HELP)?,
            checks: Box::new(checks.try_into().map_err(|_| HELP)?),
        },
        _ => return Err(HELP.into()),
    };
    let r = crate::client::quarantine(&socket, action)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?
        )
    } else {
        for line in lines(&r) {
            println!("{}", line.escape_debug());
        }
        if let Some(ticket) = &r.ticket {
            println!("One-use ticket {ticket} (expires in at most 120 seconds)");
        }
        if let Some(next) = &r.next {
            println!("Next page: dactl quarantine list {next}");
        }
    }
    if !matches!(
        r.outcome.as_str(),
        "catalog" | "inspected" | "verified" | "held" | "restored" | "signed_off"
    ) {
        return Err(r.outcome);
    }
    Ok(())
}
