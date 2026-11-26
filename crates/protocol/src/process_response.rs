//! Exact-target, operator-authorized process response contract.
use serde::{Deserialize, Serialize};

/// One explicitly selected signal; no automatic escalation or retry.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessTerminationAction {
    /// Request normal process termination with SIGTERM.
    #[default]
    Terminate,
    /// Request immediate termination with SIGKILL under separate consent.
    Kill,
}
impl ProcessTerminationAction {
    /// Signal displayed in confirmations and durable outcomes.
    pub const fn signal_name(self) -> &'static str {
        match self {
            Self::Terminate => "SIGTERM",
            Self::Kill => "SIGKILL",
        }
    }
}

/// Identifies a process across PID reuse and host reboots.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessResponseTarget {
    /// Generation contract, including for retained response history.
    #[serde(
        default,
        skip_serializing_if = "darkaegis_events::ProcessGenerationDomain::is_legacy"
    )]
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Kernel boot UUID, not an operator-supplied host label.
    pub boot_session_id: String,
    /// Host PID of the process leader.
    pub pid: u32,
    /// Birth under the selected source contract, encoded exactly for browsers.
    #[serde(with = "decimal")]
    pub start_time_monotonic_ns: u64,
}

/// Live facts verified again immediately before signaling.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessResponsePreview {
    /// Original exact kernel execution epoch, encoded without browser rounding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_epoch: Option<String>,
    /// Separate local consent and exact identity permit force termination.
    #[serde(default)]
    pub force_termination_available: bool,
    /// Exact requested target.
    pub target: ProcessResponseTarget,
    /// Whether policy and identity currently permit a response.
    pub ready: bool,
    /// Stable reason when not ready.
    pub refusal: Option<String>,
    /// Observation time.
    pub observed_unix_ms: u64,
    /// Preview expires after sixty seconds.
    pub expires_unix_ms: u64,
    /// Executable path, excluding command arguments.
    pub executable: Option<String>,
    /// Real user ID.
    pub user_id: Option<u32>,
    /// Device of the open executable, exact decimal encoding.
    #[serde(with = "decimal")]
    pub executable_device: u64,
    /// Inode of the open executable, exact decimal encoding.
    #[serde(with = "decimal")]
    pub executable_inode: u64,
}

/// One explicit operator request; no automatic escalation or tree expansion.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessTerminationRequest {
    /// Explicit signal selection. Legacy receipts default to SIGTERM.
    #[serde(default)]
    pub action: ProcessTerminationAction,
    /// Idempotency token retained through command expiry.
    pub id: String,
    /// Fresh live preview confirmed by the operator.
    pub preview: ProcessResponsePreview,
    /// Required operator reason, at most 500 UTF-8 bytes.
    pub reason: String,
    /// Local operator or automatic policy.
    pub origin: ProcessResponseOrigin,
    /// Deadline beyond which dispatch is refused.
    pub expires_unix_ms: u64,
}

/// Authorization source, distinct from the actual peer UID.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessResponseOrigin {
    /// Internal scoped policy; external IPC requests cannot claim this origin.
    BehaviorPolicy,
    /// Local root or agent-owner operator.
    Local,
}

/// Durable request, signal acknowledgement and observed outcome.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessResponseRecord {
    /// Original request, including target and explicit reason.
    pub request: ProcessTerminationRequest,
    /// Authenticated Unix peer UID.
    pub actor_uid: u32,
    /// requested, signal_sent, exited, already_exited, rejected,
    /// exit_unconfirmed, or interrupted_unknown.
    pub outcome: String,
    /// Stable refusal/failure reason.
    pub detail: Option<String>,
    /// Whether the kernel acknowledged the selected signal.
    pub signal_sent: bool,
    /// Whether the pidfd confirmed process exit.
    pub exit_confirmed: bool,
    /// Initial local acceptance time.
    pub requested_unix_ms: u64,
    /// Last recorded outcome time.
    pub updated_unix_ms: u64,
}

/// Bounded owner-only response snapshot.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ProcessResponse {
    /// Matched local protocol version.
    pub protocol_version: u32,
    /// Explicit local configuration permission.
    pub enabled: bool,
    /// Live preflight, when requested.
    pub preview: Option<ProcessResponsePreview>,
    /// Outcome of one explicit action, when requested.
    pub record: Option<ProcessResponseRecord>,
    /// Up to twelve recent durable records in the requested scope.
    pub history: Vec<ProcessResponseRecord>,
}

pub(crate) mod decimal {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&n.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(D::Error::custom("expected decimal u64 string"));
        }
        s.parse().map_err(D::Error::custom)
    }
}
