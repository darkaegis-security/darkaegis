//! Source-specific Linux authentication observations. These never grant response authority.
use darkaegis_events::{IdentityContextEvent, IdentitySubjectRole, ProcessGenerationDomain};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Maximum number of observations returned in one reply.
pub const PAGE: usize = 64;
#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Local opt-in and source health since agent startup.
pub struct Status {
    /// Policy permits local collection.
    pub enabled: bool,
    /// Journal reader is running.
    pub journal_active: bool,
    /// Most recent session directory scan succeeded.
    pub logind_available: bool,
    /// Policy or reader failures.
    pub source_failures: u64,
    /// Unavailable or oversized journal entries.
    pub oversized: u64,
    /// Items displaced by the memory limit.
    pub evicted: u64,
    /// Latest in-memory observation number.
    pub sequence: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Audit identity scoped to a single host and boot.
pub struct Session {
    /// Host boot identifier.
    pub boot: String,
    /// Linux audit session identifier.
    pub audit_id: u32,
    /// Original audit login UID.
    pub login_uid: u32,
}
impl Session {
    /// Check the wire invariants before using this data.
    pub fn valid(&self) -> bool {
        self.audit_id != u32::MAX
            && self.login_uid != u32::MAX
            && darkaegis_events::valid_boot_session_id(&self.boot)
    }
}
/// Reject ambiguous snapshots. The scope is the subject process, not its creator
/// or a process it accessed. An unset audit login is never a fallback identity.
pub fn scope(events: &[IdentityContextEvent]) -> Result<Option<Session>, &'static str> {
    let mut found = None;
    let mut subject = None;
    for e in events {
        if e.subject_role != IdentitySubjectRole::Subject
            || e.process.generation_domain != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        {
            continue;
        }
        if subject
            .replace((&e.host, &e.process))
            .is_some_and(|old| old != (&e.host, &e.process))
        {
            return Err("Conflicting process identities");
        }
        if e.snapshot_status != darkaegis_events::SnapshotStatus::LiveVerified {
            continue;
        }
        let Some(s) = &e.snapshot else { continue };
        if !s.session_id_readable || !s.login_uid_readable {
            continue;
        }
        let (Some(audit_id), Some(login_uid)) = (s.session_id, s.login_uid) else {
            continue;
        };
        let key = Session {
            boot: e.host.boot_session_id.clone(),
            audit_id,
            login_uid,
        };
        if !key.valid() || found.as_ref().is_some_and(|old| old != &key) {
            return Err("Conflicting audit identities");
        }
        found = Some(key);
    }
    Ok(found)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Fact reported by the source, independent of process execution.
pub enum Kind {
    /// SSH Accepted.
    SshAccepted,
    /// SSH Failed.
    SshFailed,
    /// SSH Session.
    SshSession,
    /// SSH Disconnected.
    SshDisconnected,
    /// Sudo Allowed.
    SudoAllowed,
    /// Sudo Denied.
    SudoDenied,
    /// Sudo Auth Failed.
    SudoAuthFailed,
    /// Sudo Session Opened.
    SudoSessionOpened,
    /// Sudo Session Closed.
    SudoSessionClosed,
}
impl Kind {
    /// Short description for human readers.
    pub fn label(self) -> &'static str {
        use Kind::*;
        match self {
            SshAccepted => "SSH authentication accepted",
            SshFailed => "SSH authentication failed",
            SshSession => "SSH login session",
            SshDisconnected => "SSH disconnect",
            SudoAllowed => "sudo policy allowed",
            SudoDenied => "sudo policy denied",
            SudoAuthFailed => "sudo authentication failed",
            SudoSessionOpened => "sudo session opened",
            SudoSessionClosed => "sudo session closed",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Selected source metadata only.
pub struct Outcome {
    /// Stable opaque source identifier.
    pub id: String,
    /// Host boot identifier.
    pub boot: String,
    /// Source time in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// Source-specific outcome.
    pub kind: Kind,
    /// Account reported by the source. For failed logins it is only a claim.
    pub account: Option<String>,
    /// Reported sudo target account, if known.
    pub target: Option<String>,
    /// Numeric remote address reported for SSH.
    pub address: Option<IpAddr>,
    /// Peer port reported by sshd.
    pub port: Option<u16>,
    /// Always either both values or neither.
    pub audit_id: Option<u32>,
    /// Original audit login UID.
    pub login_uid: Option<u32>,
    /// Journal sender or logind leader. Never used to correlate a command.
    pub source_pid: u32,
}
/// Allow only short, printable account identifiers.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !matches!(name, "?" | "-" | "unknown" | "invalid")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.@$+".contains(&c))
}
impl Outcome {
    /// Check the wire invariants before using this data.
    pub fn valid(&self) -> bool {
        use Kind::*;
        self.id.len() == 64
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && darkaegis_events::valid_boot_session_id(&self.boot)
            && self.time_ms > 0
            && self.time_ms <= i64::MAX as u64
            && (1..=i32::MAX as u32).contains(&self.source_pid)
            && self
                .account
                .iter()
                .chain(&self.target)
                .all(|s| safe_name(s))
            && self.port != Some(0)
            && self.audit_id.is_some() == self.login_uid.is_some()
            && self.audit_id != Some(u32::MAX)
            && self.login_uid != Some(u32::MAX)
            && match self.kind {
                SshSession => {
                    self.audit_id.is_some() && self.port.is_none() && self.target.is_none()
                }
                SshAccepted | SshFailed | SshDisconnected => {
                    self.address.is_some()
                        && self.port.is_some()
                        && self.target.is_none()
                        && (self.kind != SshFailed || self.audit_id.is_none())
                }
                _ => self.address.is_none() && self.port.is_none(),
            }
    }
    /// Require all fields of a local session to agree.
    pub fn matches(&self, s: &Session) -> bool {
        self.boot == s.boot
            && self.audit_id == Some(s.audit_id)
            && self.login_uid == Some(s.login_uid)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Recent results or an incremental page.
pub struct Page {
    /// Version of the local protocol.
    pub protocol_version: u32,
    /// Reader status when queried.
    pub status: Status,
    /// Observations in the requested scope.
    pub items: Vec<Outcome>,
    /// Additional results exist beyond the page limit.
    pub more: bool,
    /// The requested cursor precedes retained history.
    pub missed: bool,
    /// Last sequence examined by an incremental reader.
    pub through: u64,
    /// Conflicting evidence prevents a session link.
    pub conflict: bool,
}
impl Page {
    /// Check the wire invariants before using this data.
    pub fn valid(&self, session: Option<&Session>) -> bool {
        self.protocol_version == crate::PROTOCOL_VERSION
            && self.items.len() <= PAGE
            && self.through <= self.status.sequence
            && (!self.conflict || self.items.is_empty())
            && self
                .items
                .iter()
                .all(|r| r.valid() && session.is_none_or(|s| r.matches(s)))
    }
}
