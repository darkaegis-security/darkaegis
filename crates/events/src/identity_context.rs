//! Explicitly sourced account/group evidence and separately timed live snapshots.
use super::*;

/// Which participant in the cited operation this observation describes.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySubjectRole {
    /// The primary actor/subject of the cited event.
    Subject,
    /// The independently identified parent or fork creator.
    Parent,
    /// The independently identified cross-process target.
    Target,
}
/// Credential facts already carried by the independently captured source event.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventCredentials {
    /// Execution, requesting credentials, or resulting credentials.
    pub role: CredentialRole,
    /// Real user, when the source captured it.
    pub uid: Option<u32>,
    /// Real/primary group, when captured.
    pub gid: Option<u32>,
    /// Effective user, independently captured rather than copied from real UID.
    pub effective_uid: Option<u32>,
    /// Effective group, independently captured rather than copied from primary GID.
    pub effective_gid: Option<u32>,
}
/// Position in the independently observed execution or credential transition.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRole {
    /// Calling-thread credentials at mutation entry; not a privilege-transition assertion.
    MutationEntry,
    /// Calling-thread credentials at mutation return, separately timed from entry.
    MutationCompletion,
    /// Credentials captured by the successful execution event.
    Execution,
    /// Credentials captured before the privilege transition.
    Before,
    /// Credentials captured after the privilege transition.
    After,
}
/// All four process credential slots, without conflating their meanings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CredentialSlots {
    /// Real identity.
    pub real: u32,
    /// Effective identity used for most permission checks.
    pub effective: u32,
    /// Saved set-ID identity.
    pub saved: u32,
    /// Filesystem identity.
    pub filesystem: u32,
}
/// A later live process observation; never retroactively treated as event credentials.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessCredentialSnapshot {
    /// Wall time of this bounded procfs read.
    pub observed_unix_ns: u64,
    /// Independently verified execution epoch around the read, as decimal text.
    pub execution_epoch: String,
    /// Real/effective/saved/filesystem UIDs.
    pub uids: CredentialSlots,
    /// Real/effective/saved/filesystem GIDs.
    pub gids: CredentialSlots,
    /// At most 64 supplementary process GIDs, not an account-directory membership list.
    pub supplementary_gids: Vec<u32>,
    /// Further supplementary process GIDs were omitted.
    pub supplementary_gids_truncated: bool,
    /// Audit login UID when set and readable; not proof of an authenticated human.
    pub login_uid: Option<u32>,
    /// Whether audit login UID was readable, including an unset sentinel.
    pub login_uid_readable: bool,
    /// Audit session ID when set and readable.
    pub session_id: Option<u32>,
    /// Whether audit session ID was readable, including an unset sentinel.
    pub session_id_readable: bool,
    /// Observed Linux user-namespace inode as lossless decimal text.
    pub user_namespace: Option<String>,
}
/// Numeric user vs group mapping; the same number can mean different identities.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// A numeric UID.
    User,
    /// A numeric GID.
    Group,
}
/// Why a human-readable source-host account/group name is or is not available.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AccountNameStatus {
    /// One unambiguous local mapping was available.
    Resolved,
    /// No readable matching local account/group mapping.
    Unknown,
    /// More than one different name mapped to this identifier.
    Ambiguous,
    /// This optional collection or lookup was disabled.
    Disabled,
    /// The account mapping namespace could not be established.
    NamespaceUnverified,
}
/// A bounded local source-host account mapping observed independently of the incident.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AccountName {
    /// Namespace of the numeric identifier: UID or GID.
    pub kind: AccountKind,
    /// Original numeric identity; never replaced by its display name.
    pub id: u32,
    /// Local account/group name, when unambiguous and enabled.
    pub name: Option<String>,
    /// Explicit missing/disabled/ambiguous outcome.
    pub status: AccountNameStatus,
}
/// Separate identity evidence shared by every relevant telemetry family.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IdentityContextEvent {
    /// Exact-process schema; currently 5.
    pub schema_version: u32,
    /// Unique context observation ID.
    pub event_id: String,
    /// Completion time; source event and snapshot clocks remain separate.
    pub timestamp: EventTimestamp,
    /// Source host and original boot.
    pub host: HostIdentity,
    /// Exact subject process identity, never numeric PID alone.
    pub process: ProcessIdentity,
    /// Independently captured observation that prompted this context.
    pub source_event_id: String,
    /// Original source observation time, not the enrichment completion time.
    #[serde(with = "super::interpreter_activity::timestamp_wire")]
    pub source_timestamp: EventTimestamp,
    /// Subject, fork/execution parent, or cross-process target.
    pub subject_role: IdentitySubjectRole,
    /// Event-proven credentials; empty when the source did not capture them.
    pub event_credentials: Vec<EventCredentials>,
    /// Later independently pinned snapshot, when enabled and available.
    pub snapshot: Option<ProcessCredentialSnapshot>,
    /// Explicit outcome when no current snapshot can be established.
    pub snapshot_status: SnapshotStatus,
    /// Mapping observation time. Historical records retain their original mapping.
    pub names_observed_unix_ns: u64,
    /// Local source-host names for only the numeric identities in this record.
    pub names: Vec<AccountName>,
}
/// Snapshot availability; a missing process is not proof it was benign.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotStatus {
    /// This optional live read was omitted by its bounded rate limit.
    RateLimited,
    /// A separately timed, exact live process snapshot was verified.
    LiveVerified,
    /// This optional collection or lookup was disabled.
    Disabled,
    /// No reliable current process snapshot could be obtained.
    Unavailable,
}
impl IdentityContextEvent {
    pub(super) fn validate(&self) -> Result<(), EventValidationError> {
        let fail = |s| EventValidationError::new("identity_context", s);
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        if self.schema_version != 5
            || self.host.operating_system != OperatingSystem::Linux
            || self.process.generation_domain
                != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            || self.timestamp.observed_unix_ns == 0
            || self.timestamp.source_monotonic_ns.is_some()
            || self.source_timestamp.observed_unix_ns == 0
            || self.names_observed_unix_ns == 0
        {
            return Err(fail(
                "requires exact Linux identity and separately observed clocks",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        validate_event_identifier("source_event_id", &self.source_event_id)?;
        if !self.event_id.starts_with("identity:")
            || source_event_boot_session_id(&self.event_id)
                != Some(self.host.boot_session_id.as_str())
            || source_event_boot_session_id(&self.source_event_id)
                != Some(self.host.boot_session_id.as_str())
            || self.source_event_id.starts_with("identity:")
        {
            return Err(fail(
                "source/context boot must match; recursive context is refused",
            ));
        }
        validate_process_identity("process", &self.process)?;
        if self
            .event_id
            .split(':')
            .nth(3)
            .and_then(|v| v.parse::<u32>().ok())
            != Some(self.process.pid)
        {
            return Err(fail("context source ID must identify this process"));
        }
        if self.event_credentials.len() > 2
            || self.names.len() > 88
            || self.snapshot.is_some() != (self.snapshot_status == SnapshotStatus::LiveVerified)
        {
            return Err(fail("invalid credential/name bounds or snapshot state"));
        }
        if self.subject_role != IdentitySubjectRole::Subject && !self.event_credentials.is_empty() {
            return Err(fail("source credentials must belong to the source subject"));
        }
        for (i, c) in self.event_credentials.iter().enumerate() {
            if [c.uid, c.gid, c.effective_uid, c.effective_gid]
                .iter()
                .all(Option::is_none)
                || self.event_credentials[..i]
                    .iter()
                    .any(|old| old.role == c.role)
            {
                return Err(fail("empty or duplicate credential role"));
            }
        }
        if self
            .event_credentials
            .iter()
            .any(|c| c.role == CredentialRole::Execution)
            && self.event_credentials.len() != 1
        {
            return Err(fail(
                "execution and transition credentials cannot be combined",
            ));
        }
        if self.event_credentials.iter().any(|c| {
            matches!(
                c.role,
                CredentialRole::MutationEntry | CredentialRole::MutationCompletion
            )
        }) && (!self.source_event_id.starts_with("mutation:")
            || self.event_credentials.len() != 2
            || !self.event_credentials.iter().all(|c| {
                matches!(
                    c.role,
                    CredentialRole::MutationEntry | CredentialRole::MutationCompletion
                )
            }))
        {
            return Err(fail(
                "mutation credentials require separate entry/completion roles on a mutation source",
            ));
        }
        if let Some(s) = &self.snapshot {
            let epoch = s.execution_epoch.parse::<u64>().ok();
            if epoch.is_none_or(|e| e.to_string() != s.execution_epoch)
                || s.observed_unix_ns == 0
                || s.supplementary_gids.len() > 64
                || s.login_uid == Some(u32::MAX)
                || s.session_id == Some(u32::MAX)
                || (s.login_uid.is_some() && !s.login_uid_readable)
                || (s.session_id.is_some() && !s.session_id_readable)
                || s.user_namespace.as_ref().is_some_and(|v| {
                    v.parse::<u64>()
                        .ok()
                        .is_none_or(|n| n == 0 || n.to_string() != *v)
                })
            {
                return Err(fail("invalid pinned snapshot metadata"));
            }
        }
        let referenced = |kind: AccountKind, id: u32| {
            let original = self.event_credentials.iter().any(|c| match kind {
                AccountKind::User => [c.uid, c.effective_uid].contains(&Some(id)),
                AccountKind::Group => [c.gid, c.effective_gid].contains(&Some(id)),
            });
            original
                || self.snapshot.as_ref().is_some_and(|s| {
                    let slots = match kind {
                        AccountKind::User => &s.uids,
                        AccountKind::Group => &s.gids,
                    };
                    [slots.real, slots.effective, slots.saved, slots.filesystem].contains(&id)
                        || match kind {
                            AccountKind::User => s.login_uid == Some(id),
                            AccountKind::Group => s.supplementary_gids.contains(&id),
                        }
                })
        };
        for (i, n) in self.names.iter().enumerate() {
            if !referenced(n.kind, n.id) {
                return Err(fail(
                    "account mapping is unrelated to the observed credentials",
                ));
            }
            if n.name.is_some() != (n.status == AccountNameStatus::Resolved)
                || self.names[..i]
                    .iter()
                    .any(|old| old.kind == n.kind && old.id == n.id)
            {
                return Err(fail("invalid or duplicate account mapping"));
            }
            if let Some(name) = &n.name {
                validate_event_text("identity_context.names.name", name, 128)?;
                if name.len() > 128 {
                    return Err(fail("account names exceed byte limit"));
                }
            }
        }
        Ok(())
    }
    /// Concise local and remote operator wording with original numeric identities.
    pub fn summary(&self) -> String {
        let label = |kind, id: Option<u32>| {
            id.map(|id| {
                let tag = if kind == AccountKind::User {
                    "UID"
                } else {
                    "GID"
                };
                self.names
                    .iter()
                    .find(|n| n.kind == kind && n.id == id)
                    .and_then(|n| n.name.as_deref())
                    .map(|n| format!("{} ({tag} {id})", display_account_name(n)))
                    .unwrap_or_else(|| format!("{tag} {id}"))
            })
            .unwrap_or_else(|| "unknown".into())
        };
        if let Some(c) = self.event_credentials.last() {
            format!(
                "User {} · group {} · {:?} credentials",
                label(AccountKind::User, c.uid),
                label(AccountKind::Group, c.gid),
                c.role
            )
        } else if let Some(s) = &self.snapshot {
            format!(
                "User {} · group {} · later live snapshot",
                label(AccountKind::User, Some(s.uids.real)),
                label(AccountKind::Group, Some(s.gids.real))
            )
        } else {
            "User/group context unavailable".into()
        }
    }
}

/// Render untrusted account labels without invisible terminal direction changes.
pub fn display_account_name(name: &str) -> String {
    name.chars().map(|c|if c.is_control() || matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}') {format!("\\u{{{:x}}}",c as u32)} else {c.to_string()}).collect()
}
