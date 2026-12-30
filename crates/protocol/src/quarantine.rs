//! Owner-only file response. No command can choose a new restore destination.
use serde::{Deserialize, Serialize};

/// Ordered recovery evidence fields used by the CLI and console.
pub const CHECKS: [&str; 6] = [
    "Affected services and running processes",
    "Persistence changes",
    "Outstanding exceptions",
    "Isolation and expiry",
    "File disposition",
    "Sensor health",
];

/// Only explicit mutations can change state. Verification never restores.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Descending catalog, starting after an optional item.
    List {
        /// Last item of preceding page.
        #[serde(default)]
        before: Option<String>,
    },
    /// Identify a single file.
    Inspect {
        /// Absolute path.
        path: String,
    },
    /// Verify retained bytes and the original destination.
    Check {
        /// Catalog identifier.
        id: String,
    },
    /// Preserve and remove one inspected file.
    Hold {
        /// Short lived preview.
        ticket: String,
        /// Human justification.
        reason: String,
    },
    /// Return a verified file to its original location.
    Restore {
        /// Fresh verification.
        ticket: String,
        /// Human justification.
        reason: String,
    },
    /// Record evidence against the verified disposition.
    SignOff {
        /// Fresh verification.
        ticket: String,
        /// Operator evidence or exception for each step.
        checks: Box<[String; 6]>,
    },
}

/// One request from the local owner socket.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Typed operation.
    pub operation: Action,
}

/// Metadata at review. Large kernel identifiers are strings for lossless display.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Exact path.
    pub path: String,
    /// Parent device and inode.
    pub parent: String,
    /// File device and inode.
    pub file: String,
    /// Change time including nanoseconds.
    pub version: String,
    /// File digest.
    pub sha256: String,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Unix permission bits.
    pub mode: u32,
    /// Byte count.
    pub size: u64,
    /// Modification time.
    pub mtime: i64,
    /// Nanosecond component.
    pub nanos: u32,
}

/// Stable catalog record.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// Random catalog ID.
    pub id: String,
    /// Metadata before containment.
    pub original: Identity,
    /// Durable state, including interrupted or refused actions.
    pub state: String,
    /// Identity after restoration.
    pub restored: Option<String>,
    /// True only after verified operator sign-off on this disposition.
    pub signed_off: bool,
}

/// Durable action evidence.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// UTC milliseconds.
    pub at_ms: u64,
    /// Kernel owner or named operator.
    pub actor: String,
    /// Action and outcome.
    pub outcome: String,
    /// Justification or refusal.
    pub detail: String,
    /// Recovery observations.
    pub checks: Option<Box<[String; 6]>>,
}

/// A page, preview or verified response.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Local wire revision.
    pub protocol_version: u32,
    /// Action outcome or precise refusal.
    pub outcome: String,
    /// Available local scope.
    pub directories: Vec<String>,
    /// Inspected file only.
    pub preview: Option<Identity>,
    /// Operator-bound, one-use authorization for the reviewed identity.
    pub ticket: Option<String>,
    /// Preview expiration.
    pub expires_ms: Option<u64>,
    /// Most recent page or single reviewed record.
    pub items: Vec<Item>,
    /// Cursor when more records exist.
    pub next: Option<String>,
    /// Latest action receipts on one record.
    pub history: Vec<Receipt>,
}
