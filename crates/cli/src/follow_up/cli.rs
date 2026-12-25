use super::*;
use std::{
    ffi::OsString,
    io::{self, Read},
    path::PathBuf,
};

const HELP: &str = "dactl follow-up list
dactl follow-up save ALERT_ID [--note-stdin]
dactl follow-up show|receipts|remove ALERT_ID
dactl follow-up link|unlink ALERT_ID process|network REQUEST_ID
All commands accept --socket PATH and --json.
Use one line on standard input to replace the private handoff note.
A bookmark does not preserve expiring evidence or take a response action.";

fn print_json(value: &impl Serialize) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|_| "Cannot format follow-up result.")?
    );
    Ok(())
}
fn note(input: impl Read) -> Result<String> {
    let mut text = String::new();
    input
        .take(NOTE_LIMIT as u64 + 3)
        .read_to_string(&mut text)
        .map_err(|_| "Cannot read a UTF-8 note.")?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.len() > NOTE_LIMIT || !text.chars().all(printable) {
        return Err("Use a single note line of up to 500 UTF-8 bytes.".into());
    }
    Ok(text)
}

fn summary(book: &Bookmark) {
    println!(
        "{} · {} · {} · {} linked",
        book.rule_id,
        display_date(book.observed_ms),
        book.alert_id,
        book.links.len()
    );
    if !book.note.is_empty() {
        println!("  {}", book.note);
    }
}

pub(crate) fn run(args: Vec<OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let mut path = None;
    let mut json = false;
    let mut read_note = false;
    let mut words = vec![];
    while let Some(word) = args.next() {
        let value = word.into_string().map_err(|_| HELP)?;
        match value.as_str() {
            "--socket" if path.is_none() => path = Some(PathBuf::from(args.next().ok_or(HELP)?)),
            "--json" if !json => json = true,
            "--note-stdin" if !read_note => read_note = true,
            "--help" | "-h" | "help" if words.is_empty() => {
                println!("{HELP}");
                return Ok(());
            }
            _ if value.starts_with("--") || !id(&value) => return Err(HELP.into()),
            _ => words.push(value),
        }
    }
    let socket =
        path.unwrap_or_else(|| PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH));
    let store = Store::local(&socket)?;
    let words: Vec<_> = words.iter().map(String::as_str).collect();
    if read_note && words.first() != Some(&"save") {
        return Err(HELP.into());
    }
    let (message, book) = match words.as_slice() {
        ["list"] => {
            let items = store.list()?;
            if json {
                return print_json(&items);
            }
            if items.is_empty() {
                println!("No local follow-ups saved.");
            }
            for row in &items {
                summary(row);
            }
            return Ok(());
        }
        ["save", key] => {
            let before = store.list()?.into_iter().find(|b| b.alert_id == *key);
            let input = if read_note {
                Some(note(io::stdin().lock())?)
            } else {
                None
            };
            let data = crate::client::show_alert(&socket, key)?;
            let book = Bookmark::save(&data.alert, before.as_ref(), input.as_deref())?;
            store.replace(before.as_ref(), Some(&book))?;
            ("Saved local bookmark", book)
        }
        ["remove", key] => {
            let old = store.find(key)?;
            store.replace(Some(&old), None)?;
            ("Removed local bookmark", old)
        }
        ["show" | "receipts", key] => {
            let book = store.find(key)?;
            let show = words[0] == "show";
            let detail = crate::client::show_alert(&socket, key).and_then(|d| {
                book.verify(&d.alert)?;
                Ok(d)
            });
            if let Err(error) = &detail {
                if json {
                    print_json(
                        &serde_json::json!({"bookmark":book,"available":false,"error":error}),
                    )?;
                } else {
                    summary(&book);
                }
                return Err(format!(
                    "Original finding unavailable. Check local retention and agent status. {error}"
                ));
            }
            let detail = detail?;
            let mut receipts = if show && book.links.is_empty() {
                Receipts::default()
            } else {
                Receipts::read(&socket, &detail.alert, None)?
            };
            if show {
                receipts.items.retain(|c| book.links.contains(&c.reference));
            }
            let unavailable: Vec<_> = book
                .links
                .iter()
                .filter(|r| receipts.resolve(r).is_none())
                .collect();
            if json {
                return print_json(&serde_json::json!({"bookmark":book,"available":true,
                    "finding":show.then_some(&detail.alert),"receipts":receipts,"unavailable_links":unavailable}));
            }
            summary(&book);
            if show {
                crate::write_human_alert_detail(&mut io::stdout().lock(), &detail)?;
            }
            if !show {
                println!(
                    "Candidates from retained history. Network responses apply to the host on this boot."
                );
            }
            for item in &receipts.items {
                let marker = if book.links.contains(&item.reference) {
                    "linked"
                } else {
                    "candidate"
                };
                println!(
                    "  {marker} · {} · {}",
                    item.summary(),
                    item.reference.request_id
                );
            }
            for r in unavailable {
                println!(
                    "  {} · {} · original receipt unavailable",
                    r.kind.label(),
                    r.request_id
                );
            }
            for gap in &receipts.gaps {
                println!("  {gap}");
            }
            if !show && receipts.items.is_empty() {
                println!("No matching retained receipts.");
            }
            return Ok(());
        }
        [action @ ("link" | "unlink"), key, kind, request] => {
            let kind = match *kind {
                "process" => Kind::Process,
                "network" => Kind::Network,
                _ => return Err(HELP.into()),
            };
            let old = store.find(key)?;
            let mut updated = old.clone();
            let message = if *action == "link" {
                let detail = crate::client::show_alert(&socket, key)?;
                old.verify(&detail.alert)?;
                let rows = Receipts::read(&socket, &detail.alert, Some(&kind))?;
                updated.link(
                    &rows
                        .find(&kind, request)
                        .map_err(|e| {
                            if rows.gaps.is_empty() {
                                e
                            } else {
                                rows.gaps.join(" ")
                            }
                        })?
                        .reference,
                )?;
                "Linked existing receipt"
            } else {
                updated.unlink(&kind, request)?;
                "Removed receipt link"
            };
            store.replace(Some(&old), Some(&updated))?;
            (message, updated)
        }
        _ => return Err(HELP.into()),
    };
    if json {
        return print_json(&serde_json::json!({"result":message,"alert_id":book.alert_id}));
    }
    println!("{message} · {}", book.alert_id);
    Ok(())
}
