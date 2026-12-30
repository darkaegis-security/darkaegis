//! Operator-initiated, local-only evidence vault. No automatic deletion or execution.
mod files;
use darkaegis_protocol::quarantine::*;
use files::{Target, hash, same};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const VAULT: &str = "/var/lib/darkaegis/quarantine";
const POLICY: &str = "/etc/darkaegis/quarantine.json";
const PAGE: usize = 10;
const MAX_HELD: u64 = 256 * 1024 * 1024;
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    directories: Vec<String>,
}
fn trusted(path: &Path) -> Result<()> {
    for dir in path.ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("untrusted state or configuration directory".into());
        }
    }
    Ok(())
}
fn policy() -> Result<Policy> {
    let path = Path::new(POLICY);
    let f = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Policy {
                directories: vec!["/tmp".into(), "/var/tmp".into()],
            });
        }
        f => f?,
    };
    trusted(Path::new("/etc/darkaegis"))?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 4096 {
        return Err("unsafe quarantine policy".into());
    }
    let p: Policy =
        serde_json::from_reader(f.take(4097)).map_err(|_| "invalid quarantine policy")?;
    if p.directories.len() > 12 || !p.directories.iter().all(|s| files::scope_ok(s)) {
        return Err("unsupported quarantine scope".into());
    }
    Ok(p)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn random() -> Result<String> {
    let mut id = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(id.iter().map(|b| format!("{b:02x}")).collect())
}
fn valid_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
fn note(s: &str) -> bool {
    (3..=240).contains(&s.trim().len()) && s.len() <= 240 && !s.chars().any(char::is_control)
}

pub(crate) fn execute(cmd: Command, uid: u32) -> std::result::Result<Report, String> {
    if uid != 0 || !rustix::process::geteuid().is_root() {
        return Err("root owner socket required".into());
    }
    let _guard = LOCK.try_lock().map_err(|_| "vault busy, retry")?;
    let p = policy().map_err(|e| e.to_string())?;
    let path = Path::new(VAULT);
    trusted(Path::new("/var/lib/darkaegis")).map_err(|e| e.to_string())?;
    serve(path, p, cmd).map_err(|e| e.to_string())
}
fn connect(root: &Path) -> Result<Connection> {
    match fs::DirBuilder::new().mode(0o700).create(root) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let m = fs::symlink_metadata(root)?;
    if !m.is_dir() || m.mode() & 0o7777 != 0o700 || m.uid() != rustix::process::geteuid().as_raw() {
        return Err("unsafe vault".into());
    }
    let path = root.join("catalog.sqlite");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != m.uid() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("unsafe catalog".into());
    }
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
        CREATE TABLE IF NOT EXISTS items(seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,item TEXT NOT NULL,bytes BLOB);
        CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY,id TEXT NOT NULL,event TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS log_item ON log(id,seq);
        CREATE TABLE IF NOT EXISTS tickets(token TEXT PRIMARY KEY,actor TEXT,expires INTEGER,preview TEXT);")?;
    Ok(db)
}
fn save(
    db: &mut Connection,
    item: &Item,
    actor: &str,
    outcome: &str,
    detail: &str,
    checks: Option<Box<[String; 6]>>,
    data: Option<&[u8]>,
) -> Result<()> {
    let tx = db.transaction()?;
    let row = serde_json::to_string(item)?;
    if let Some(bytes) = data {
        tx.execute(
            "INSERT INTO items(id,item,bytes) VALUES(?,?,?)",
            params![item.id, row, bytes],
        )?;
    } else {
        tx.execute(
            "UPDATE items SET item=?,bytes=CASE WHEN ? THEN NULL ELSE bytes END WHERE id=?",
            params![row, item.state == "restored", item.id],
        )?;
    }
    let receipt = Receipt {
        at_ms: now(),
        actor: actor.into(),
        outcome: outcome.into(),
        detail: detail.chars().take(240).collect(),
        checks,
    };
    tx.execute(
        "INSERT INTO log(id,event) VALUES(?,?)",
        params![item.id, serde_json::to_string(&receipt)?],
    )?;
    tx.commit()?;
    Ok(())
}
fn load(db: &Connection, id: &str) -> Result<Item> {
    if !valid_id(id) {
        return Err("invalid item ID".into());
    }
    let json: String = db
        .query_row("SELECT item FROM items WHERE id=?", [id], |r| r.get(0))
        .optional()?
        .ok_or("unknown item")?;
    let item: Item = serde_json::from_str(&json)?;
    if item.id != id
        || item.original.mode > 0o777
        || item.original.uid == u32::MAX
        || item.original.gid == u32::MAX
        || item.original.size > files::MAX_BYTES
        || item.original.nanos >= 1_000_000_000
    {
        return Err("invalid catalog record".into());
    }
    Ok(item)
}
fn checked(db: &Connection, t: &Target, item: &Item) -> Result<Vec<u8>> {
    t.parent_matches(&item.original)?;
    match item.state.as_str() {
        "held" => {
            let data: Vec<u8> = db.query_row(
                "SELECT bytes FROM items WHERE id=? AND length(bytes)<=?",
                params![item.id, files::MAX_BYTES as i64],
                |r| r.get(0),
            )?;
            if data.len() as u64 != item.original.size || hash(&data) != item.original.sha256 {
                return Err("vault digest mismatch".into());
            }
            t.absent()?;
            Ok(data)
        }
        "restored" => {
            let (current, _) = t.snapshot()?;
            if Some(&current.file) != item.restored.as_ref() || !same(&current, &item.original) {
                return Err("restored file changed".into());
            }
            Ok(vec![])
        }
        _ => Err("unconfirmed operation, review protected staging and vault locally".into()),
    }
}

fn issue(db: &Connection, r: &mut Report, actor: &str, item: &Item) -> Result<()> {
    let token = random()?;
    let end = now() + 120_000;
    db.execute("DELETE FROM tickets WHERE expires<=? OR rowid IN (SELECT rowid FROM tickets ORDER BY rowid DESC LIMIT -1 OFFSET 127)",[now() as i64])?;
    db.execute(
        "INSERT INTO tickets VALUES(?,?,?,?)",
        params![token, actor, end as i64, serde_json::to_string(item)?],
    )?;
    r.ticket = Some(token);
    r.expires_ms = Some(end);
    Ok(())
}
fn consume(db: &Connection, token: &str, actor: &str) -> Result<Item> {
    if !valid_id(token) {
        return Err("invalid preview".into());
    }
    let json: String = db
        .query_row(
            "DELETE FROM tickets WHERE token=? AND actor=? AND expires>? RETURNING preview",
            params![token, actor, now() as i64],
            |r| r.get(0),
        )
        .optional()?
        .ok_or("preview expired, used or issued to another operator")?;
    Ok(serde_json::from_str(&json)?)
}
fn serve(root: &Path, p: Policy, cmd: Command) -> Result<Report> {
    let actor = "local/uid-0".to_owned();
    let mut db = connect(root)?;
    let mut r = Report {
        protocol_version: darkaegis_protocol::PROTOCOL_VERSION,
        directories: p.directories.clone(),
        outcome: String::new(),
        preview: None,
        ticket: None,
        expires_ms: None,
        items: vec![],
        next: None,
        history: vec![],
    };
    let item = match cmd.operation {
        Action::List { before } => {
            let cursor = if let Some(id) = before {
                db.query_row("SELECT seq FROM items WHERE id=?", [id], |r| {
                    r.get::<_, i64>(0)
                })?
            } else {
                i64::MAX
            };
            let mut q =
                db.prepare("SELECT item FROM items WHERE seq<? ORDER BY seq DESC LIMIT ?")?;
            for row in q.query_map(params![cursor, PAGE as i64 + 1], |row| {
                row.get::<_, String>(0)
            })? {
                if r.items.len() == PAGE {
                    r.next = r.items.last().map(|i| i.id.clone());
                    break;
                }
                r.items.push(serde_json::from_str(&row?)?);
            }
            r.outcome = "catalog".into();
            return Ok(r);
        }
        Action::Inspect { path } => {
            let (original, _) = Target::open(&path, &p)?.snapshot()?;
            let item = Item {
                id: random()?,
                original,
                state: "preview".into(),
                restored: None,
                signed_off: false,
            };
            issue(&db, &mut r, &actor, &item)?;
            r.preview = Some(item.original);
            r.outcome = "inspected".into();
            return Ok(r);
        }
        Action::Check { id } => {
            let item = load(&db, &id)?;
            match Target::open(&item.original.path, &p).and_then(|t| checked(&db, &t, &item)) {
                Ok(_) => {
                    issue(&db, &mut r, &actor, &item)?;
                    r.outcome = "verified".into()
                }
                Err(e) => {
                    save(
                        &mut db,
                        &item,
                        &actor,
                        "verification_failed",
                        &e.to_string(),
                        None,
                        None,
                    )?;
                    r.outcome = format!("verification failed: {e}");
                }
            }
            item
        }
        Action::Hold { ticket, reason } => {
            if !note(&reason) {
                return Err("supply a 3–240 byte reason".into());
            }
            let mut item = consume(&db, &ticket, &actor)?;
            if item.state != "preview" || !valid_id(&item.id) {
                return Err("inspect the file before quarantine".into());
            }
            let target = Target::open(&item.original.path, &p)?;
            let result = (|| -> Result<()> {
                let (live, data) = target.snapshot()?;
                if live != item.original {
                    return Err("file changed since preview".into());
                }
                let used: i64 = db.query_row(
                    "SELECT COALESCE(sum(length(bytes)),0) FROM items",
                    [],
                    |r| r.get(0),
                )?;
                if used as u64 + live.size > MAX_HELD {
                    return Err("256 MiB vault limit".into());
                }
                let stat = rustix::fs::statvfs(root)?;
                if stat.f_bavail.saturating_mul(stat.f_frsize) < 128 * 1024 * 1024 + live.size * 3 {
                    return Err("insufficient free space".into());
                }
                item.state = "hold_pending".into();
                save(
                    &mut db,
                    &item,
                    &actor,
                    "hold_requested",
                    &reason,
                    None,
                    Some(&data),
                )?;
                target.hold(&item)?;
                item.state = "held".into();
                save(&mut db, &item, &actor, "held", &reason, None, None)?;
                Ok(())
            })();
            match result {
                Ok(()) => r.outcome = "held".into(),
                Err(e) if item.state == "preview" => {
                    item.state = "refused".into();
                    r.outcome = format!("quarantine refused: {e}");
                    save(
                        &mut db,
                        &item,
                        &actor,
                        "hold_refused",
                        &format!("{e} · {reason}"),
                        None,
                        Some(&[]),
                    )?;
                }
                Err(e) => {
                    item.state = "needs_review".into();
                    r.outcome = format!("quarantine unconfirmed: {e}");
                    save(
                        &mut db,
                        &item,
                        &actor,
                        "unconfirmed",
                        &e.to_string(),
                        None,
                        None,
                    )?;
                }
            }
            item
        }
        operation => {
            let (ticket, reason, checks) =
                match operation {
                    Action::Restore { ticket, reason } if note(&reason) => (ticket, reason, None),
                    Action::SignOff { ticket, checks } if checks.iter().all(|s| note(s)) => {
                        (ticket, "Recovery reviewed".into(), Some(checks))
                    }
                    _ => return Err(
                        "a reason or all six recovery observations are required (3–240 bytes each)"
                            .into(),
                    ),
                };
            let preview = consume(&db, &ticket, &actor)?;
            let mut item = load(&db, &preview.id)?;
            if item != preview
                || (checks.is_none() && item.state != "held")
                || (checks.is_some() && item.signed_off)
            {
                return Err("stale review, verify the current item".into());
            }
            let mut published = false;
            let result = (|| -> Result<()> {
                let t = Target::open(&item.original.path, &p)?;
                let data = checked(&db, &t, &item)?;
                if checks.is_some() {
                    item.signed_off = true;
                    r.outcome = "signed_off".into();
                } else {
                    item.state = "restore_pending".into();
                    save(
                        &mut db,
                        &item,
                        &actor,
                        "restore_requested",
                        &reason,
                        None,
                        None,
                    )?;
                    item.restored = Some(t.restore(&item, &data, &mut published)?);
                    item.state = "restored".into();
                    item.signed_off = false;
                    r.outcome = "restored".into();
                }
                Ok(())
            })();
            if let Err(e) = result {
                item = preview;
                let outcome = if published {
                    // No rollback by pathname. Another file could already be there.
                    item.state = "needs_review".into();
                    item.signed_off = false;
                    r.outcome = format!("restore unconfirmed: {e}");
                    "unconfirmed"
                } else {
                    r.outcome = format!("response refused: {e}");
                    "response_refused"
                };
                save(
                    &mut db,
                    &item,
                    &actor,
                    outcome,
                    &format!("{e} · {reason}"),
                    None,
                    None,
                )?;
            } else {
                save(&mut db, &item, &actor, &r.outcome, &reason, checks, None)?
            }
            item
        }
    };
    let mut q = db.prepare("SELECT event FROM log WHERE id=? ORDER BY seq DESC LIMIT 8")?;
    for row in q.query_map([&item.id], |row| row.get::<_, String>(0))? {
        r.history.push(serde_json::from_str(&row?)?)
    }
    r.items.push(item);
    Ok(r)
}

#[cfg(test)]
mod tests;
