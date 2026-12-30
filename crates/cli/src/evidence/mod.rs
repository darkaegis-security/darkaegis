//! Explicit evidence capture and independent offline review.
mod capture;
mod storage;
pub(crate) use capture::{capture, capture_verified};
pub(crate) use storage::save;

use crate::follow_up::{display_date, printable};
use darkaegis_evidence::{Disclosure, MAX_PACKAGE, Snapshot};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub disclosure: Disclosure,
    pub activity: bool,
    pub inspect: bool,
    pub days: u16,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            disclosure: Disclosure::default(),
            activity: true,
            inspect: false,
            days: 7,
        }
    }
}
fn exporter() -> String {
    format!("uid {}", rustix::process::geteuid().as_raw())
}
// Distinguish the local account from a kernel login UID when sudo is involved.
// Environment variables and account names aren't trusted for attribution.
fn login_uid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/loginuid")
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|uid| *uid != u32::MAX)
}

const HELP: &str = "dactl evidence preview ALERT_ID [options]
dactl evidence export ALERT_ID [options] [--confirm PREVIEW_SHA256]
  --socket PATH      agent socket for the selected finding
  --details          include selected commands, names, paths and IP addresses
  --notes            include the bookmark note and linked operator reasons
  --no-activity      omit related process activity
  --event EVENT_ID   restrict activity to a previewed event (repeat up to 32)
  --inspect          request a fresh, read-only process identity check
  --days 1..90       managed local lifetime, default 7 days
dactl evidence list
dactl evidence remove PACKAGE_ID
dactl evidence verify|show FILE --key KEY_FILE [--sha256 TRUSTED_RECEIPT]
All commands accept --json. Export requires interactive confirmation or the
exact preview digest. Live inspections are time-specific. Keep keys private
and deliver them separately. Offline review does not need a running agent.";

pub(crate) fn safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if printable(c) { c } else { '�' })
        .collect()
}
pub(crate) fn lines(s: &Snapshot) -> Vec<String> {
    let mut lines = vec![
        format!("{} · {} · {}", s.scope, s.reference, s.exporter),
        format!(
            "{} records · {} gaps · {}",
            s.records.len(),
            s.gaps.len(),
            if s.retention_days == 0 {
                "Download only".into()
            } else {
                format!("{} days managed retention", s.retention_days)
            }
        ),
    ];
    for message in &s.gaps {
        lines.push(format!("GAP · {message}"));
    }
    for redaction in &s.redactions {
        lines.push(format!("Excluded · {redaction}"));
    }
    for (i, r) in s.records.iter().enumerate() {
        lines.push(String::new());
        lines.push(format!(
            "{}. {} · {}",
            i + 1,
            r.kind.replace('_', " "),
            r.observed_unix_ms
                .map(display_date)
                .unwrap_or_else(|| "Observation time unavailable".into())
        ));
        lines.push(format!("  {} · {} · {}", r.source, r.host, r.id));
        for (k, v) in &r.fields {
            lines.push(format!("  {k}  {v}"));
        }
    }
    lines.into_iter().map(|s| safe(&s)).collect()
}
fn read(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    let file = std::fs::File::from(
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| "Cannot open the specified evidence or key file.")?,
    );
    let m = file
        .metadata()
        .map_err(|_| "Cannot inspect the input file.")?;
    if !m.is_file() || m.len() > limit as u64 {
        return Err("Invalid evidence or key file type or size.".into());
    }
    if private
        && (m.nlink() != 1
            || m.mode() & 0o077 != 0
            || m.uid() != rustix::process::geteuid().as_raw())
    {
        return Err("Use a key file owned by this account with mode 0600 and a single link.".into());
    }
    let mut data = vec![];
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Cannot read the input file.")?;
    if data.len() > limit {
        return Err("Invalid input length.".into());
    }
    Ok(data)
}
fn json(v: &impl serde::Serialize) -> Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, v).map_err(|_| "Cannot write evidence output.")?;
    writeln!(stdout).map_err(|_| "Cannot write evidence output.".into())
}
fn offline(
    file: &Path,
    key: &Path,
    expected: Option<&str>,
    show: bool,
    machine: bool,
) -> Result<()> {
    storage::expire_managed_inputs(file, key)?;
    let file = read(file, MAX_PACKAGE, false)?;
    let key = read(key, 160, true)?;
    let package = darkaegis_evidence::open(&file, &key, expected)?;
    let sha256 = darkaegis_evidence::sha256(&file);
    if machine {
        return json(
            &serde_json::json!({"verified":true,"external_receipt_checked":expected.is_some(),
            "id":package.id,"sha256":sha256,"preview_sha256":package.preview_sha256,"exporter":package.evidence.exporter,
            "created_unix_ms":package.created_unix_ms,"expires_unix_ms":package.expires_unix_ms,
            "records":package.evidence.records.len(),"gaps":package.evidence.gaps.len(),"package":show.then_some(&package)}),
        );
    }
    println!(
        "Integrity verified · {} · {} · {}",
        package.id,
        display_date(package.created_unix_ms),
        safe(&package.evidence.exporter)
    );
    println!("SHA-256  {sha256}");
    if expected.is_some() {
        println!("Matches the supplied export receipt.");
    } else {
        println!(
            "No independent receipt supplied. Check the digest against the exporter’s audit record."
        );
    }
    println!(
        "{} records · {} gaps",
        package.evidence.records.len(),
        package.evidence.gaps.len()
    );
    if let Some(expiry) = package.expires_unix_ms {
        println!(
            "Managed copy expiry · {}. External copies have an independent lifetime.",
            display_date(expiry)
        );
    }
    if show {
        println!("{}", lines(&package.evidence).join("\n"));
    }
    Ok(())
}
pub(crate) fn run(args: Vec<OsString>) -> Result<()> {
    if args.is_empty()
        || matches!(
            args.first().and_then(|v| v.to_str()),
            Some("help" | "--help" | "-h")
        )
    {
        println!("{HELP}");
        return Ok(());
    }
    let mut args = args.into_iter();
    let command = args.next().and_then(|s| s.into_string().ok()).ok_or(HELP)?;
    let capture_cmd = matches!(command.as_str(), "preview" | "export");
    let review = matches!(command.as_str(), "show" | "verify");
    let mut options = Options::default();
    let (mut socket, mut confirm, mut key, mut digest, mut subject) =
        (None, None, None, None, None);
    let mut machine = false;
    let mut days = false;
    let mut events = std::collections::BTreeSet::new();
    while let Some(v) = args.next() {
        match v.to_str() {
            Some("--json") if !machine => machine = true,
            Some("--key") if review && key.is_none() => {
                key = Some(PathBuf::from(args.next().ok_or(HELP)?))
            }
            Some("--sha256") if review && digest.is_none() => {
                digest = Some(args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?)
            }
            Some("--socket") if capture_cmd && socket.is_none() => {
                socket = Some(PathBuf::from(args.next().ok_or(HELP)?))
            }
            Some("--details") if capture_cmd && !options.disclosure.details => {
                options.disclosure.details = true
            }
            Some("--notes") if capture_cmd && !options.disclosure.notes => {
                options.disclosure.notes = true
            }
            Some("--no-activity") if capture_cmd && options.activity => options.activity = false,
            Some("--event") if capture_cmd && events.len() < 32 => {
                let id = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .filter(|id| {
                        !id.is_empty()
                            && id.len() <= darkaegis_events::MAX_EVENT_ID_CHARS
                            && !id.chars().any(char::is_control)
                    })
                    .ok_or(HELP)?;
                if !events.insert(id) {
                    return Err("Duplicate event selection.".into());
                }
            }
            Some("--inspect") if capture_cmd && !options.inspect => options.inspect = true,
            Some("--days") if capture_cmd && !days => {
                days = true;
                options.days = args
                    .next()
                    .and_then(|v| v.to_str()?.parse::<u16>().ok())
                    .filter(|d| (1..=90).contains(d))
                    .ok_or(HELP)?;
            }
            Some("--confirm") if command == "export" && confirm.is_none() => {
                confirm = Some(args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?)
            }
            Some(s) if !s.starts_with('-') && subject.is_none() => subject = Some(v),
            _ => return Err(HELP.into()),
        }
    }
    if command == "list" && subject.is_none() || command == "remove" && subject.is_some() {
        let id = subject
            .as_ref()
            .map(|s| s.to_str().ok_or(HELP))
            .transpose()?;
        let entries = storage::list(id)?;
        if machine {
            return json(&entries);
        }
        if entries.is_empty() {
            println!("No exports recorded for this account.");
        }
        for e in entries {
            println!(
                "{} · {} · {} · {} · {} records · {} gaps",
                e.id,
                e.state,
                display_date(e.created_unix_ms),
                e.exporter,
                e.rows,
                e.gaps
            );
            if let Some(uid) = e.login_uid {
                println!("  Audit login UID  {uid}");
            }
            println!(
                "  SHA-256  {} · Managed expiry {}",
                e.sha256,
                display_date(e.expires_unix_ms)
            );
        }
        return Ok(());
    }
    let subject = subject.ok_or(HELP)?;
    if review {
        return offline(
            Path::new(&subject),
            &key.ok_or(HELP)?,
            digest.as_deref(),
            command == "show",
            machine,
        );
    }
    if !capture_cmd || !options.activity && (options.inspect || !events.is_empty()) {
        return Err(HELP.into());
    }
    let path = socket.unwrap_or_else(|| darkaegis_common::config::DEFAULT_SOCKET_PATH.into());
    let mut s = capture(&path, subject.to_str().ok_or(HELP)?, options)?;
    if !events.is_empty() {
        let n = events.len();
        s.records.retain(|r| match r.source.as_str() {
            "journal" if r.kind == "agent_session" => true,
            "journal" | "identity_context" => events.remove(&r.id),
            "agent_graph"
                if matches!(
                    r.kind.as_str(),
                    "file_activity" | "file_mutation" | "interpreter_activity"
                ) =>
            {
                events.remove(&r.id)
            }
            "agent_graph" | "service_audit" => false,
            _ => true,
        });
        if !events.is_empty() {
            return Err(
                "An event is absent from the exact activity sample. Preview the finding again."
                    .into(),
            );
        }
        s.redactions.push(format!("Activity restricted to {n} selected events. Other graph and service observations omitted."));
    }
    let preview = s.fingerprint()?;
    if command == "preview" {
        if machine {
            return json(&serde_json::json!({"preview_sha256":preview,"evidence":s}));
        }
        println!(
            "{}\n\nPreview SHA-256  {preview}\nNo files saved.",
            lines(&s).join("\n")
        );
        return Ok(());
    }
    if let Some(expected) = confirm {
        if expected != preview {
            return Err("Evidence changed or preview digest differs. Preview again.".into());
        }
    } else {
        if machine || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err("Use --confirm with the exact digest from dactl evidence preview, or export interactively.".into());
        }
        println!("{}\n\nPreview SHA-256  {preview}", lines(&s).join("\n"));
        print!("Type SAVE to preserve this selection with a separate key, or Enter to cancel. ");
        io::stdout()
            .flush()
            .map_err(|_| "Cannot display confirmation.")?;
        let mut text = String::new();
        io::stdin()
            .read_line(&mut text)
            .map_err(|_| "Cannot read confirmation.")?;
        if text.trim() != "SAVE" {
            return Err("Export cancelled.".into());
        }
    }
    let result = save(s, &preview)?;
    if machine {
        return json(&result);
    }
    println!(
        "Encrypted package  {}\nPrivate key file   {}\nSHA-256  {}\nManaged expiry  {}\nKeep the key private and transfer it separately.",
        safe(&result.file.to_string_lossy()),
        safe(&result.key.to_string_lossy()),
        result.receipt.sha256,
        display_date(result.receipt.expires_unix_ms)
    );
    Ok(())
}
