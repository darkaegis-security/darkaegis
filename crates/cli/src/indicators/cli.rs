use super::*;
use darkaegis_protocol::{DigestCursor, DigestKind};
use std::{ffi::OsString, path::PathBuf};

const HELP: &str = "dactl hunt sha256 DIGEST [filters]
dactl watch add DIGEST --source LABEL --reason TEXT --hours N
dactl watch list
dactl watch matches DIGEST [filters]
dactl watch remove DIGEST
Filters   --uid UID  --hours N  --limit 1..32  --before MS/ID
          --kind executed|interpreter_read|blocked|allowed|would_block|unconfirmed
Options   --socket PATH  --json
Use the full SHA-256. Without --hours a hunt checks all indexed evidence.
Watches last 1–8760 hours and are private to this account and socket.
They flag observations only. They never allow or block a file.
Permission decisions alone cannot establish successful execution.";

fn print(value: &impl Serialize) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|_| "Cannot format results.")?
    );
    Ok(())
}

pub(crate) fn run(watch: bool, args: Vec<OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let mut socket = PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH);
    let mut json = false;
    let mut words = vec![];
    let mut values = std::collections::BTreeMap::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(raw) = args.next() {
        let arg = raw.into_string().map_err(|_| HELP)?;
        if arg.starts_with('-') && !seen.insert(arg.clone()) {
            return Err(HELP.into());
        }
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                println!("{HELP}");
                return Ok(());
            }
            "--json" => json = true,
            "--socket" => socket = PathBuf::from(args.next().ok_or(HELP)?),
            "--hours" | "--uid" | "--kind" | "--limit" | "--source" | "--reason" | "--before" => {
                values.insert(
                    arg,
                    args.next().ok_or(HELP)?.into_string().map_err(|_| HELP)?,
                );
            }
            _ if arg.starts_with('-') => return Err(HELP.into()),
            _ => words.push(arg),
        }
    }
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    if watch && words == ["list"] && values.is_empty() {
        let rows = summaries(&socket)?;
        if json {
            return print(&rows);
        }
        if rows.is_empty() {
            println!("No local watches.");
        }
        for row in rows {
            let w = row.watch;
            println!(
                "{}  {}  expires {}",
                row.state,
                w.sha256,
                display_date(w.expires_ms)
            );
            println!("  {} · {}", w.source, w.reason);
            let last = row.last_match_ms.map(display_date).unwrap_or_else(|| {
                if row.comparable {
                    "No retained match".into()
                } else {
                    "No comparable digests".into()
                }
            });
            if let Some(error) = row.error {
                println!("  Unavailable · {error}");
            } else {
                println!(
                    "  {}{}",
                    last,
                    if row.incomplete {
                        " · partial coverage"
                    } else {
                        ""
                    }
                );
            }
        }
        return Ok(());
    }
    let [op, value] = words.as_slice() else {
        return Err(HELP.into());
    };
    let hash = digest(value)?;
    let at = now()?;
    let hours = values
        .remove("--hours")
        .map(|s| s.parse::<u64>())
        .transpose()
        .map_err(|_| HELP)?;
    let mut q = search(hash.clone(), at);
    if watch && *op == "add" {
        let w = Watch::new(
            &hash,
            &values.remove("--source").ok_or(HELP)?,
            &values.remove("--reason").ok_or(HELP)?,
            hours.ok_or(HELP)?,
            at,
        )?;
        if !values.is_empty() {
            return Err(HELP.into());
        }
        // Obtain the retained match history before committing an addition.
        let page = query_digest(&socket, &q)?;
        update(&socket, &w, false)?;
        if json {
            return print(&serde_json::json!({"watch":w,"history":page}));
        }
        println!(
            "Advisory watch added through {} · {} · {}",
            display_date(w.expires_ms),
            w.source,
            w.reason
        );
        return show(&page, Some(&w));
    }
    let mut selected = None;
    match (watch, *op) {
        (true, "matches" | "remove") => {
            let w = list(&socket)?
                .into_iter()
                .find(|w| w.sha256 == hash)
                .ok_or("No watch for this SHA-256.")?;
            if *op == "remove" {
                if !values.is_empty() || hours.is_some() {
                    return Err(HELP.into());
                }
                update(&socket, &w, true)?;
                if json {
                    return print(&serde_json::json!({"removed":hash}));
                }
                println!("Watch removed. Evidence retention is unchanged.");
                return Ok(());
            }
            q = w.query(at);
            if !json {
                println!(
                    "{} · {} · expires {}",
                    w.source,
                    w.reason,
                    display_date(w.expires_ms)
                );
            }
            selected = Some(w);
        }
        (false, "sha256") => {}
        _ => return Err(HELP.into()),
    }
    if let Some(n) = hours {
        if n == 0 {
            return Err(HELP.into());
        }
        q.from_ms = q
            .through_ms
            .saturating_sub(n.checked_mul(HOUR).ok_or(HELP)?);
    }
    if let Some(v) = values.remove("--kind") {
        q.kind = Some(serde_json::from_value::<DigestKind>(v.into()).map_err(|_| HELP)?);
    }
    if let Some(v) = values.remove("--uid") {
        q.uid = Some(v.parse().map_err(|_| HELP)?);
    }
    if let Some(v) = values.remove("--limit") {
        q.limit = v.parse().map_err(|_| HELP)?;
    }
    if let Some(v) = values.remove("--before") {
        let (ms, id) = v.split_once('/').ok_or(HELP)?;
        q.before = Some(DigestCursor {
            observed_ms: ms.parse().map_err(|_| HELP)?,
            source: id.into(),
        });
    }
    if !values.is_empty() || !q.valid() {
        return Err(HELP.into());
    }
    let page = query_digest(&socket, &q)?;
    if json {
        print(&page)
    } else {
        show(&page, selected.as_ref())
    }
}

fn show(page: &DigestPage, watch: Option<&Watch>) -> Result<()> {
    println!("SHA-256  {}", page.sha256);
    for line in lines(page, watch) {
        println!("{line}");
    }
    if let Some(c) = &page.next {
        println!(
            "More results · repeat with --before {}/{}",
            c.observed_ms, c.source
        );
    }
    Ok(())
}
