//! Consistent user/group wording shared by local console and command output.
use darkaegis_events::*;
use darkaegis_protocol::IdentityContextResponse;
fn label(e: &IdentityContextEvent, kind: AccountKind, id: Option<u32>) -> String {
    let Some(id) = id else {
        return "unavailable".into();
    };
    let tag = if kind == AccountKind::User {
        "UID"
    } else {
        "GID"
    };
    e.names
        .iter()
        .find(|n| n.kind == kind && n.id == id)
        .and_then(|n| n.name.as_deref())
        .map(|name| format!("{} ({tag} {id})", display_account_name(name)))
        .unwrap_or_else(|| format!("{tag} {id}"))
}
pub(crate) fn lines(response: &IdentityContextResponse) -> Vec<String> {
    if !response.status.configured && response.contexts.is_empty() {
        return vec!["User/group enrichment is off. Original numeric IDs remain in enabled source observations.".into(),String::new()];
    }
    if response.contexts.is_empty() {
        return vec!["No user/group context retained for this exact process. Missing attribution is unknown.".into(),String::new()];
    }
    let mut lines = vec!["USER AND GROUP CONTEXT".into()];
    for e in &response.contexts {
        for c in &e.event_credentials {
            let role = match c.role {
                CredentialRole::Execution => "at execution",
                CredentialRole::Before => "before transition",
                CredentialRole::After => "after transition",
                CredentialRole::MutationEntry => "at mutation entry (calling thread)",
                CredentialRole::MutationCompletion => "at mutation completion (calling thread)",
            };
            lines.push(format!(
                "User: {role} · {} · effective {}",
                label(e, AccountKind::User, c.uid),
                label(e, AccountKind::User, c.effective_uid)
            ));
            lines.push(format!(
                "Group: {role} · {} · effective {}",
                label(e, AccountKind::Group, c.gid),
                label(e, AccountKind::Group, c.effective_gid)
            ));
        }
        if e.snapshot_status == SnapshotStatus::RateLimited {
            lines.push("Current credential snapshot omitted by the configured rate limit.".into());
        }
        if let Some(s) = &e.snapshot {
            lines.push(format!(
                "Live snapshot: {} · execution epoch {}",
                crate::timestamp::local_datetime(s.observed_unix_ns / 1_000_000),
                s.execution_epoch
            ));
            for (kind, title, values) in [
                (AccountKind::User, "User", &s.uids),
                (AccountKind::Group, "Group", &s.gids),
            ] {
                lines.push(format!(
                    "{title}: snapshot · real {} · effective {}",
                    label(e, kind, Some(values.real)),
                    label(e, kind, Some(values.effective))
                ));
                lines.push(format!(
                    "{title}: snapshot · saved {} · filesystem {}",
                    label(e, kind, Some(values.saved)),
                    label(e, kind, Some(values.filesystem))
                ));
            }
            let groups = s
                .supplementary_gids
                .iter()
                .take(16)
                .map(|id| label(e, AccountKind::Group, Some(*id)))
                .collect::<Vec<_>>();
            lines.push(format!(
                "Group: supplementary · {}{}",
                if groups.is_empty() {
                    "none".into()
                } else {
                    groups.join(", ")
                },
                if s.supplementary_gids.len() > 16 || s.supplementary_gids_truncated {
                    " · additional groups omitted"
                } else {
                    ""
                }
            ));
            lines.push(format!(
                "Login UID: {} · audit session {}",
                if s.login_uid_readable {
                    s.login_uid
                        .map(|uid| label(e, AccountKind::User, Some(uid)))
                        .unwrap_or_else(|| "unset".into())
                } else {
                    "unavailable".into()
                },
                if s.session_id_readable {
                    s.session_id
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "unset".into())
                } else {
                    "unavailable".into()
                }
            ));
            if let Some(ns) = &s.user_namespace {
                lines.push(format!("User namespace: {ns}"));
            }
            lines.push("Snapshot credentials were observed later; they do not establish credentials at an earlier operation or identify a human.".into());
        }
        if e.names.iter().any(|n| n.name.is_some()) {
            lines.push(format!(
                "Names: source-host local account/group mapping observed {}",
                crate::timestamp::local_datetime(e.names_observed_unix_ns / 1_000_000)
            ));
        }
        lines.push(format!(
            "Identity source: {} · {:?}",
            e.source_event_id, e.subject_role
        ));
    }
    if response.truncated {
        lines.push("Further identity observations omitted by the bounded response; opted-in history can retain older records.".into());
    }
    lines.push(String::new());
    lines
}
