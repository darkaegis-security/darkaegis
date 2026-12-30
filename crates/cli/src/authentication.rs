//! Read-only login evidence for the local client and process activity console.
use darkaegis_protocol::authentication::{Outcome, Page, scope};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

fn describe(r: &Outcome) -> String {
    let mut line = format!(
        "{} · {}",
        crate::timestamp::local_datetime(r.time_ms),
        r.kind.label()
    );
    if let Some(name) = &r.account {
        line.push_str(&format!(" · {name}"));
    }
    if let Some(target) = &r.target {
        line.push_str(&format!(" · target {target}"));
    }
    if let Some(addr) = r.address {
        line.push_str(&format!(" · from {addr}"));
    }
    if let Some(port) = r.port {
        line.push_str(&format!(" port {port}"));
    }
    match (r.audit_id, r.login_uid) {
        (Some(id), Some(uid)) => line.push_str(&format!(" · session {id} · login UID {uid}")),
        _ => line.push_str(" · no session link"),
    }
    line
}
fn lines(p: &Page) -> Vec<String> {
    let s = &p.status;
    let mut out = vec![];
    if !s.enabled {
        return vec![
            if s.source_failures > 0 {
                "Authentication policy unavailable."
            } else {
                "Authentication collection off."
            }
            .into(),
        ];
    }
    if !s.journal_active || !s.logind_available || s.source_failures + s.oversized + s.evicted > 0 {
        out.push(format!("Partial login history · journal {} · logind {} · source failures {} · oversized {} · evicted {}",s.journal_active,s.logind_available,s.source_failures,s.oversized,s.evicted));
    }
    if p.conflict {
        out.push("Conflicting session identities. Attribution withheld.".into());
    } else if p.items.is_empty() {
        out.push("No retained outcomes in this scope. Login activity remains unknown.".into());
    } else {
        out.extend(p.items.iter().map(describe));
    }
    if p.more {
        out.push("Only the newest retained outcomes are shown.".into());
    }
    out
}
pub(crate) fn for_process(
    socket: &Path,
    identity: &darkaegis_protocol::IdentityContextResponse,
) -> Vec<String> {
    let key = match scope(&identity.contexts) {
        Ok(Some(k)) => k,
        Ok(None) => {
            return vec![
                "Authentication · no verified subject audit session in retained snapshots.".into(),
            ];
        }
        Err(e) => return vec![format!("Authentication · {e}. No session link.")],
    };
    match crate::client::authentication(socket, Some(key)) {
        Ok(p) if p.status.enabled => {
            let mut result=vec!["RELATED LOGIN SESSION · subject snapshot, same boot and login UID".into(),
                "Session context only. A sudo decision does not prove this process ran through sudo.".into()];
            result.extend(lines(&p));
            result.push(String::new());
            result
        }
        Ok(p) => lines(&p),
        Err(_) => vec!["Authentication outcomes unavailable.".into()],
    }
}
pub(crate) fn run(arguments: Vec<OsString>) -> Result<(), String> {
    const HELP: &str =
        "dactl authentication [--json] [--socket PATH] · recent SSH and sudo outcomes on this boot";
    let mut socket = PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH);
    let mut json = false;
    let mut args = arguments.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--socket") => socket = args.next().ok_or(HELP)?.into(),
            Some("--help" | "-h") => {
                println!("{HELP}");
                return Ok(());
            }
            _ => return Err(HELP.into()),
        }
    }
    let page = crate::client::authentication(&socket, None)?;
    if json {
        println!(
            "{}",
            serde_json::to_string(&page).map_err(|e| e.to_string())?
        );
    } else {
        println!("SSH AND SUDO · current boot · up to 24 hours");
        for line in lines(&page) {
            println!("{line}");
        }
    }
    Ok(())
}

pub(crate) fn health(s: &darkaegis_protocol::authentication::Status) -> String {
    format!(
        "SSH and sudo | collection {} | journal {} | logind {} | observed {} | errors {} | oversized {} | evicted {}",
        s.enabled,
        s.journal_active,
        s.logind_available,
        s.sequence,
        s.source_failures,
        s.oversized,
        s.evicted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkaegis_protocol::authentication::*;
    #[test]
    fn failed_authentication_does_not_imply_an_actor() {
        let s = describe(&Outcome {
            id: "a".repeat(64),
            time_ms: 1,
            boot: "boot".into(),
            source_pid: 42,
            kind: Kind::SshFailed,
            account: None,
            target: None,
            port: Some(1111),
            address: Some("192.0.2.2".parse().unwrap()),
            audit_id: None,
            login_uid: None,
        });
        assert!(s.contains("SSH authentication failed") && s.contains("no session link"));
    }
    #[test]
    fn require_verified_subject_and_exact_process_generation() {
        let darkaegis_events::Event::IdentityContext(mut e) = serde_json::from_str(include_str!(
            "../../events/tests/fixtures/identity_context.v5.json"
        ))
        .unwrap() else {
            panic!()
        };
        let one =
            |e: &darkaegis_events::IdentityContextEvent| scope(std::slice::from_ref(e)).unwrap();
        assert_eq!(one(&e).unwrap().audit_id, 9);
        let orig = e.clone();
        e.snapshot.as_mut().unwrap().session_id = Some(7);
        assert!(scope(&[orig.clone(), e.clone()]).is_err());
        e = orig.clone();
        e.process.pid += 1;
        assert!(scope(&[orig.clone(), e]).is_err());
        e = orig;
        e.names.clear();
        assert!(one(&e).is_some());
        e.snapshot.as_mut().unwrap().login_uid = None;
        assert_eq!(one(&e), None);
        e.snapshot = None;
        assert_eq!(one(&e), None);
    }
}
