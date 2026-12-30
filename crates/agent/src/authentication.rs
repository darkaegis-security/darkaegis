//! Opt-in authentication metadata. Only typed facts leave this worker.
//! No command argument, terminal, key fingerprint or original log line is retained.
use darkaegis_protocol::authentication::*;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
};

const POLICY: &str = "/etc/darkaegis/authentication.json";
const LIMIT: usize = 2048;
const DAY: u64 = 86_400_000;
const LINE: u64 = 32 * 1024;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    enabled: bool,
}
fn trusted_file(path: &Path, limit: u64) -> io::Result<(String, u64)> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if m.uid() != 0 || !m.is_file() || m.mode() & 0o022 != 0 || m.len() > limit {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((
        text,
        m.modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
    ))
}
fn policy() -> io::Result<(Policy, u64)> {
    let path = Path::new(POLICY);
    for dir in path.parent().unwrap().ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if m.uid() != 0 || !m.is_dir() || m.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let (text, since) = trusted_file(path, 4096)?;
    let p: Policy = serde_json::from_str(&text).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok((p, since))
}

#[derive(Default)]
struct State {
    status: Status,
    items: VecDeque<(u64, Outcome)>,
    ids: HashSet<String>,
}
impl State {
    fn expire(&mut self, time: u64) {
        self.items.retain(|(_, item)| {
            if item.time_ms >= time.saturating_sub(DAY) {
                return true;
            }
            self.ids.remove(&item.id);
            false
        });
    }
    fn retain(&mut self, r: Outcome, time: u64) {
        if !r.valid()
            || r.time_ms < time.saturating_sub(DAY)
            || r.time_ms > time + 30_000
            || !self.ids.insert(r.id.clone())
        {
            return;
        }
        self.status.sequence += 1;
        self.items.push_back((self.status.sequence, r));
        if self.items.len() > LIMIT {
            if let Some((_, old)) = self.items.pop_front() {
                self.ids.remove(&old.id);
            }
            self.status.evicted += 1;
        }
    }
    fn page(&self, after: Option<u64>, session: Option<&Session>, time: u64) -> Page {
        let first = self
            .items
            .front()
            .map(|(n, _)| *n)
            .unwrap_or(self.status.sequence + 1);
        let mut page = Page {
            protocol_version: darkaegis_protocol::PROTOCOL_VERSION,
            status: self.status.clone(),
            items: vec![],
            more: false,
            conflict: false,
            missed: after.is_some_and(|v| v < first - 1),
            through: after.unwrap_or(self.status.sequence),
        };
        let mut origin = None;
        for (n, item) in &self.items {
            if after.is_some_and(|v| *n <= v) {
                continue;
            }
            if item.time_ms < time.saturating_sub(DAY) {
                continue;
            }
            if let Some(s) = session {
                if item.boot != s.boot || item.audit_id != Some(s.audit_id) {
                    continue;
                }
                if !item.matches(s)
                    || (item.kind == Kind::SshSession && origin.replace(item).is_some())
                {
                    page.conflict = true;
                    page.items.clear();
                    return page;
                }
            }
            if page.items.len() == PAGE {
                page.more = true;
                if after.is_some() {
                    break;
                }
                page.items.remove(0);
            }
            page.items.push(item.clone());
            page.through = *n;
        }
        if !page.more {
            page.through = self.status.sequence
        }
        if after.is_none() {
            page.items.reverse();
            if let Some(login) = origin {
                page.items.retain(|a| a.id != login.id);
                page.items.truncate(PAGE - 1);
                page.items.insert(0, login.clone());
            }
        }
        page
    }
}
type Shared = Arc<Mutex<State>>;
pub(crate) struct Runtime {
    shared: Shared,
    worker: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(t) = self.worker.take() {
            t.abort();
        }
    }
}
impl Runtime {
    pub(crate) fn start(config: &str, boot: String) -> Self {
        let mut runtime = Self {
            shared: Shared::default(),
            worker: None,
        };
        if config != "/etc/darkaegis/darkaegis.toml" || !rustix::process::geteuid().is_root() {
            return runtime;
        }
        let (p, since) = match policy() {
            Ok(v) => v,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    runtime.shared.lock().unwrap().status.source_failures = 1;
                }
                return runtime;
            }
        };
        if !p.enabled {
            return runtime;
        }
        let shared = runtime.shared.clone();
        shared.lock().unwrap().status = Status {
            enabled: true,
            ..Default::default()
        };
        runtime.worker = Some(tokio::spawn(async move {
            loop {
                shared.lock().unwrap().expire(now());
                let _ = observe(&shared, &boot, since).await;
                {
                    let mut state = shared.lock().unwrap();
                    state.status.journal_active = false;
                    state.status.source_failures += 1;
                }
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }));
        runtime
    }
    pub(crate) fn status(&self) -> Status {
        self.shared.lock().unwrap().status.clone()
    }
    pub(crate) fn page(
        &self,
        after: Option<u64>,
        session: Option<&Session>,
    ) -> Option<Page> {
        let state = self.shared.lock().ok()?;
        if (after.is_some() && session.is_some())
            || session.is_some_and(|s| !s.valid())
            || after.is_some_and(|a| a > state.status.sequence)
        {
            return None;
        }
        Some(state.page(after, session, now()))
    }
}
fn id(boot: &str, source: &str) -> String {
    Sha256::digest(format!("{boot}/{source}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn name(s: &str) -> Option<String> {
    safe_name(s).then(|| s.to_string())
}
fn number(s: &str) -> Option<u32> {
    s.parse::<u32>().ok().filter(|&v| v != u32::MAX)
}
fn ssh(m: &str, r: &mut Outcome) -> Option<()> {
    let mut w = m.split_ascii_whitespace();
    r.kind = match w.next()? {
        "Accepted" => Kind::SshAccepted,
        "Failed" => Kind::SshFailed,
        "Disconnected" => Kind::SshDisconnected,
        _ => return None,
    };
    if r.kind == Kind::SshDisconnected {
        if w.next()? != "from" || w.next()? != "user" {
            return None;
        }
    } else {
        if !matches!(
            w.next()?,
            "password"
                | "publickey"
                | "keyboard-interactive/pam"
                | "keyboard-interactive"
                | "hostbased"
                | "gssapi-with-mic"
                | "none"
        ) || w.next()? != "for"
        {
            return None;
        }
        if r.kind == Kind::SshFailed {
            r.login_uid = None;
            r.audit_id = None;
            if w.clone().next() == Some("invalid") {
                w.next();
                if w.next()? != "user" {
                    return None;
                }
            }
        }
    }
    r.account = name(w.next()?);
    if r.kind != Kind::SshDisconnected && w.next()? != "from" {
        return None;
    }
    r.address = Some(w.next()?.parse().ok()?);
    if w.next()? != "port" {
        return None;
    }
    r.port = Some(w.next()?.parse().ok()?);
    if r.kind != Kind::SshDisconnected && !matches!(w.next()?, "ssh2" | "ssh2:") {
        return None;
    }
    Some(())
}
fn sudo(m: &str, r: &mut Outcome) -> Option<()> {
    for prefix in ["pam_unix(sudo:session): ", "pam_unix(sudo-i:session): "] {
        if let Some(t) = m.strip_prefix(prefix) {
            let (kind, tail) = t
                .strip_prefix("session opened for user ")
                .map(|v| (Kind::SudoSessionOpened, v))
                .or_else(|| {
                    t.strip_prefix("session closed for user ")
                        .map(|v| (Kind::SudoSessionClosed, v))
                })?;
            r.kind = kind;
            r.target = name(tail.split([' ', '(']).next()?);
            return Some(());
        }
    }
    if m.starts_with("pam_unix(sudo:auth): authentication failure;")
        || m.starts_with("pam_unix(sudo-i:auth): authentication failure;")
    {
        r.kind = Kind::SudoAuthFailed;
        return Some(());
    }
    // Parse the prefix only. Reject extra delimiters in user-controlled fields.
    let (user, body) = m.trim_start().split_once(" : ")?;
    r.account = name(user.trim());
    let (prefix, command) = body.split_once(" ; COMMAND=")?;
    if command.contains(" ; COMMAND=") {
        return None;
    }
    let mut parts = prefix.trim_start_matches(' ').split(" ; ").peekable();
    let first = *parts.peek()?;
    r.kind = if first.starts_with("TTY=") || first.starts_with("PWD=") {
        Kind::SudoAllowed
    } else {
        parts.next();
        match first.trim() {
            "command not allowed"
            | "user NOT in sudoers"
            | "user not allowed to run sudo"
            | "a password is required"
            | "authentication failure" => Kind::SudoDenied,
            t if t.ends_with("incorrect password attempts")
                || t.ends_with("incorrect password attempt") =>
            {
                Kind::SudoAuthFailed
            }
            _ => return None,
        }
    };
    if parts.peek()?.starts_with("TTY=") {
        parts.next();
    }
    if !parts.next()?.starts_with("PWD=") {
        return None;
    }
    r.target = name(parts.next()?.strip_prefix("USER=")?);
    if parts.any(|s| !s.starts_with("GROUP=")) {
        return None;
    }
    Some(())
}
fn parse(j: &Value, boot: &str) -> Option<Outcome> {
    let f = |k: &str| j.get(k)?.as_str();
    if f("_BOOT_ID")? != boot.replace('-', "")
        || f("_TRANSPORT")? != "syslog"
        || !matches!(f("SYSLOG_FACILITY")?, "4" | "10")
    {
        return None;
    }
    let msg = f("MESSAGE")?;
    // sudo-rs can include newlines in its command suffix. Discard that
    // suffix without accepting a multiline prefix or relaxing SSH parsing.
    let prefix = msg
        .split_once(" ; COMMAND=")
        .map_or(msg, |(prefix, _)| prefix);
    if prefix.contains(['\r', '\n', '\0']) {
        return None;
    }
    let (login_uid, audit_id) = match (
        f("_AUDIT_LOGINUID").and_then(number),
        f("_AUDIT_SESSION").and_then(number),
    ) {
        (Some(u), Some(a)) => (Some(u), Some(a)),
        _ => (None, None),
    };
    let mut r = Outcome {
        id: id(boot, f("__CURSOR")?),
        boot: boot.to_owned(),
        source_pid: f("_PID")?.parse().ok()?,
        time_ms: f("_SOURCE_REALTIME_TIMESTAMP")
            .or_else(|| f("__REALTIME_TIMESTAMP"))?
            .parse::<u64>()
            .ok()?
            / 1000,
        login_uid,
        audit_id,
        kind: Kind::SshAccepted,
        account: None,
        target: None,
        address: None,
        port: None,
    };
    match f("_EXE")? {
        "/usr/bin/sudo"
        | "/usr/lib/cargo/bin/sudo"
        | "/usr/bin/sudo-rs"
        | "/usr/local/bin/sudo" => sudo(msg, &mut r)?,
        "/usr/sbin/sshd"
        | "/usr/bin/sshd"
        | "/usr/lib/openssh/sshd-session"
        | "/usr/lib/ssh/sshd-session"
        | "/usr/libexec/openssh/sshd-session"
        | "/usr/libexec/sshd-session"
        | "/usr/lib/ssh/sshd-auth"
        | "/usr/lib/openssh/sshd-auth"
        | "/usr/libexec/openssh/sshd-auth" => {
            if msg.contains(['\r', '\n', '\0']) {
                return None;
            }
            ssh(msg, &mut r)?;
            if r.kind != Kind::SshDisconnected && f("_UID")? != "0" {
                return None;
            }
        }
        _ => return None,
    }
    r.valid().then_some(r)
}
fn login(text: &str, boot: &str) -> Option<Outcome> {
    let mut values = std::collections::HashMap::new();
    for (key, value) in text.lines().filter_map(|s| s.split_once('=')) {
        if values.insert(key, value).is_some() {
            return None;
        }
    }
    let f = |key: &str| values.get(key).copied();
    if f("SERVICE")? != "sshd" || f("REMOTE")? != "1" {
        return None;
    }
    let uid = number(f("UID")?)?;
    let session = number(f("AUDIT")?)?;
    let time = f("REALTIME")?.parse::<u64>().ok()? / 1000;
    let r = Outcome {
        id: id(boot, &format!("logind:{session}:{time}")),
        boot: boot.to_owned(),
        time_ms: time,
        kind: Kind::SshSession,
        source_pid: f("LEADER")?.parse().ok()?,
        account: f("USER").and_then(name),
        target: None,
        address: f("REMOTE_HOST").and_then(|s| s.parse().ok()),
        port: None,
        audit_id: Some(session),
        login_uid: Some(uid),
    };
    r.valid().then_some(r)
}
fn scan(boot: &str) -> io::Result<Vec<Outcome>> {
    let mut out = vec![];
    let dir = Path::new("/run/systemd/sessions");
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for (index, path) in fs::read_dir(dir)?.enumerate() {
        if index >= 512 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let path = path?.path();
        if path.extension().is_some() {
            continue;
        }
        if let Ok((text, _)) = trusted_file(&path, 16384) {
            if let Some(r) = login(&text, boot) {
                out.push(r);
            }
        }
    }
    Ok(out)
}
async fn sessions(shared: &Shared, boot: &str, since: u64) {
    let b = boot.to_owned();
    let result = tokio::task::spawn_blocking(move || scan(&b)).await;
    let mut s = shared.lock().unwrap();
    s.expire(now());
    s.status.logind_available = result.as_ref().is_ok_and(|r| r.is_ok());
    if let Ok(Ok(rows)) = result {
        let time = now();
        for r in rows {
            if r.time_ms >= since {
                s.retain(r, time);
            }
        }
    }
}
async fn observe(shared: &Shared, boot: &str, since: u64) -> io::Result<()> {
    let start = since.max(now().saturating_sub(DAY));
    let mut child=Command::new("/usr/bin/journalctl").env_clear().env("LC_ALL","C")
      .args(["--no-pager","--boot","--follow","--lines=512","--output=json","--output-fields=_EXE,_UID,_PID,_BOOT_ID,_TRANSPORT,SYSLOG_FACILITY,_AUDIT_LOGINUID,_AUDIT_SESSION,_SOURCE_REALTIME_TIMESTAMP,MESSAGE",
      &format!("--since=@{}",start/1000),"_COMM=sshd","_COMM=sshd-session","_COMM=sshd-auth","_COMM=sudo","_COMM=systemd-logind"])
      .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn()?;
    shared.lock().unwrap().status.journal_active = true;
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut buf = Vec::new();
    let mut discard = false;
    let mut check = tokio::time::interval(Duration::from_secs(30));
    let mut last_scan = None;
    let mut rescan = false;
    let retry = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(retry);
    loop {
        let mut limited = (&mut reader).take(LINE);
        let n = tokio::select! {
           _=check.tick()=>{sessions(shared,boot,since).await;last_scan=Some(tokio::time::Instant::now());continue}
           _=&mut retry, if rescan => { rescan=false; sessions(shared,boot,since).await;last_scan=Some(tokio::time::Instant::now());continue }
           n=limited.read_until(b'\n',&mut buf)=>n?
        };
        if n == 0 {
            let _ = child.wait().await;
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if !buf.ends_with(b"\n") || buf.len() > LINE as usize {
            if !discard {
                shared.lock().unwrap().status.oversized += 1;
            }
            discard = !buf.ends_with(b"\n");
        } else if discard {
            discard = false;
        } else if let Ok(j) = serde_json::from_slice::<Value>(&buf) {
            if j["_EXE"]
                .as_str()
                .is_some_and(|s| s.ends_with("/systemd-logind"))
            {
                if last_scan.is_none_or(|t| t.elapsed() > Duration::from_millis(150)) {
                    sessions(shared, boot, since).await;
                    last_scan = Some(tokio::time::Instant::now());
                } else if !rescan {
                    rescan = true;
                    retry
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_millis(150));
                }
            } else if let Some(r) = parse(&j, boot) {
                if r.time_ms >= start {
                    shared.lock().unwrap().retain(r, now());
                }
            } else if j["MESSAGE"].is_null() {
                shared.lock().unwrap().status.oversized += 1;
            }
        }
        buf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const BOOT: &str = "test-boot-1";
    fn entry(m: &str) -> Value {
        json!({"_BOOT_ID":BOOT.replace('-',""),"_TRANSPORT":"syslog","SYSLOG_FACILITY":"10",
            "_EXE":"/usr/bin/sudo","_PID":"34","_UID":"1000","__CURSOR":"test","_SOURCE_REALTIME_TIMESTAMP":"2000000",
            "_AUDIT_LOGINUID":"1000","_AUDIT_SESSION":"2","MESSAGE":m})
    }
    fn session(id: u32) -> Outcome {
        login(&format!("SERVICE=sshd\nREMOTE=1\nUSER=svc_test\nUID=1000\nREMOTE_HOST=192.0.2.2\nREALTIME=2000000\nAUDIT={id}\nLEADER=42"),BOOT).unwrap()
    }
    #[test]
    fn ssh_source_and_failed_login() {
        let mut j = entry(
            "Accepted publickey for svc_test from 2001:db8::1 port 2222 ssh2: ED25519 SENSITIVE",
        );
        j["_EXE"] = json!("/usr/lib/openssh/sshd-session");
        assert!(parse(&j, BOOT).is_none());
        j["_UID"] = json!("0");
        j["_AUDIT_SESSION"] = json!("4294967295");
        let r = parse(&j, BOOT).unwrap();
        assert_eq!(r.kind, Kind::SshAccepted);
        assert_eq!((r.audit_id, r.login_uid), (None, None));
        assert!(!serde_json::to_string(&r).unwrap().contains("SENSITIVE"));
        j["_AUDIT_SESSION"] = json!("2");
        j["MESSAGE"] = json!("Failed password for invalid user test from 192.0.2.1 port 2200 ssh2");
        let r = parse(&j, BOOT).unwrap();
        assert_eq!(r.kind, Kind::SshFailed);
        assert_eq!((r.audit_id, r.login_uid), (None, None));
        j["_EXE"] = json!("/tmp/sshd-session");
        assert!(parse(&j, BOOT).is_none());
    }
    #[test]
    fn sudo_minimization() {
        for (message, kind) in [
            (
                "svc_test : TTY=pts/1 ; PWD=/private ; USER=root ; COMMAND=/secret",
                Kind::SudoAllowed,
            ),
            (
                "svc_test : user NOT in sudoers ; PWD=/private ; USER=root ; COMMAND=/secret",
                Kind::SudoDenied,
            ),
            (
                "pam_unix(sudo:auth): authentication failure; private",
                Kind::SudoAuthFailed,
            ),
            (
                "pam_unix(sudo:session): session opened for user root(uid=0) by private(uid=1000)",
                Kind::SudoSessionOpened,
            ),
            (
                "pam_unix(sudo:session): session closed for user root",
                Kind::SudoSessionClosed,
            ),
        ] {
            let r = parse(&entry(message), BOOT).unwrap();
            assert_eq!(r.kind, kind);
            assert_eq!(r.audit_id, Some(2));
            assert_eq!(r.time_ms, 2000);
            let wire = serde_json::to_string(&r).unwrap();
            assert!(!wire.contains("secret") && !wire.contains("private"));
        }
        for bad in [
            "svc : PWD=x ; USER=wrong ; COMMAND=x ; USER=root ; COMMAND=y",
            "svc : PWD=x\nspoof ; USER=root ; COMMAND=x",
        ] {
            assert!(parse(&entry(bad), BOOT).is_none());
        }
    }
    #[test]
    fn sudo_rs_command_lines_never_enter_evidence() {
        let mut j = entry("svc :  PWD=/private ; USER=root ; COMMAND=/secret\nsecond line");
        j["_EXE"] = json!("/usr/lib/cargo/bin/sudo");
        let row = parse(&j, BOOT).unwrap();
        assert_eq!(row.kind, Kind::SudoAllowed);
        assert_eq!(row.target.as_deref(), Some("root"));
        let wire = serde_json::to_string(&row).unwrap();
        assert!(
            ["private", "secret", "second line"]
                .iter()
                .all(|t| !wire.contains(t))
        );
    }
    #[test]
    fn busy_session_keeps_its_origin() {
        let mut s = State::default();
        let key = Session {
            boot: BOOT.into(),
            audit_id: 2,
            login_uid: 1000,
        };
        s.retain(session(2), 2000);
        for n in 0..PAGE + 3 {
            let mut item = parse(
                &entry("pam_unix(sudo:session): session closed for user root"),
                BOOT,
            )
            .unwrap();
            item.id = id(BOOT, &n.to_string());
            s.retain(item, 2000);
        }
        let p = s.page(None, Some(&key), 2000);
        assert!(p.valid(Some(&key)) && p.more);
        assert_eq!(p.items.len(), PAGE);
        assert_eq!(p.items[0].kind, Kind::SshSession);
    }
    #[test]
    fn simultaneous_sessions_and_conflicts() {
        let mut s = State::default();
        let key = Session {
            boot: BOOT.into(),
            audit_id: 2,
            login_uid: 1000,
        };
        for id in [2, 3, 2] {
            s.retain(session(id), 2000);
        }
        assert_eq!(s.status.sequence, 2);
        s.retain(
            parse(
                &entry("pam_unix(sudo:session): session closed for user root"),
                BOOT,
            )
            .unwrap(),
            2000,
        );
        let p = s.page(None, Some(&key), 2000);
        assert!(p.valid(Some(&key)));
        assert_eq!(p.items.len(), 2);
        let mut wrong = key.clone();
        wrong.login_uid = 0;
        let p = s.page(None, Some(&wrong), 2000);
        assert!(p.conflict && p.items.is_empty());
        wrong.boot = "other-boot".into();
        assert!(s.page(None, Some(&wrong), 2000).items.is_empty());
        let mut alt = session(2);
        alt.id = id(BOOT, "other-origin");
        s.retain(alt, 2000);
        assert!(s.page(None, Some(&key), 2000).conflict);
    }
    #[test]
    fn consent_retention_and_cursors() {
        let runtime = Runtime {
            shared: Shared::default(),
            worker: None,
        };
        assert!(!runtime.status().enabled);
        assert!(runtime.page(None, None).is_some());
        let mut s = State::default();
        for n in 1..=LIMIT + 1 {
            s.retain(session(n as u32), 2000);
        }
        let p = s.page(Some(0), None, 2000);
        assert!(p.missed && p.more && p.valid(None));
        assert_eq!(p.through, 1 + PAGE as u64);
        assert_eq!(
            s.page(Some(p.through), None, 2000).items[0].audit_id,
            Some(66)
        );
        s.expire(DAY + 2001);
        assert!(s.items.is_empty() && s.ids.is_empty());
    }
}
