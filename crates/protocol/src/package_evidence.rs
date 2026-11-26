//! Subsequent package checks bound to an original finding. No action authority.
use darkaegis_events::{AlertFileContext, SecurityAlert};
use serde::{Deserialize, Serialize};

/// Original immutable finding and notification context, including missingness.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFindingBinding {
    /// Exact original agent-generated finding identifier.
    pub alert_id: String,
    /// Original primary canonical event identifier.
    pub event_id: String,
    /// Original finding time, separate from the later file check.
    pub finding_unix_ms: u64,
    /// Retained original notification and observed ancestry; preserves missingness.
    pub context: AlertFileContext,
}
impl PackageFindingBinding {
    /// Capture only a validated finding with retained original file context.
    pub fn from_alert(alert: &SecurityAlert) -> Option<Self> {
        alert.validate().ok()?;
        Some(Self {
            alert_id: alert.alert_id.clone(),
            event_id: alert.event_id.clone(),
            finding_unix_ms: alert.timestamp_unix_ms,
            context: alert.file_context.clone()?,
        })
    }
    /// Require exact equality with the original validated finding context.
    pub fn matches(&self, alert: &SecurityAlert) -> bool {
        Self::from_alert(alert).as_ref() == Some(self)
    }
    /// Validate bounded field shape and evidence consistency.
    pub fn validate(&self) -> bool {
        identifier(&self.alert_id)
            && identifier(&self.event_id)
            && self.event_id == self.context.trigger_event_id
            && self.finding_unix_ms > 0
            && self.context.validate().is_ok()
    }
}

/// Administrator-prepared exact-target reference; no local helper paths.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageReferenceChoice {
    /// Local administrator-selected reference identifier.
    pub id: String,
    /// Authenticated package name.
    pub package: String,
    /// Exact package version including epoch and revision.
    pub version: String,
    /// Exact selected package architecture.
    pub architecture: String,
}
/// Descriptor metadata compared at review time. Identities remain decimal strings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFileObject {
    /// Current device as an exact decimal string.
    pub device: String,
    /// Current inode as an exact decimal string.
    pub inode: String,
    /// Regular-file length.
    pub bytes: u64,
    /// Permission and special mode bits.
    pub mode: u32,
    /// File owner UID.
    pub uid: u32,
    /// File owner GID.
    pub gid: u32,
    /// Descriptor modification time encoded as seconds:nanoseconds.
    pub mtime_ns: String,
    /// Descriptor change time encoded as seconds:nanoseconds.
    pub ctime_ns: String,
}
/// Metadata supplied by the authenticated regular archive member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMemberMetadata {
    /// Regular-file length.
    pub bytes: u64,
    /// Permission and special mode bits.
    pub mode: u32,
    /// File owner UID.
    pub uid: u32,
    /// File owner GID.
    pub gid: u32,
}
/// Authenticated artifact identity without the local input filename.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageArtifactDigest {
    /// Reference artifact role, excluding its private source path.
    pub role: String,
    /// Exact SHA-256 digest of the selected artifact.
    pub sha256: String,
}
/// Minimized host-verified reference, excluding selected keyring/archive paths.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageReferenceEvidence {
    /// Selected exact package reference identity.
    pub reference: PackageReferenceChoice,
    /// Explicitly approved fingerprints whose signatures verified.
    pub verified_signers: Vec<String>,
    /// Bounded authenticated reference artifact digests.
    pub artifacts: Vec<PackageArtifactDigest>,
    /// Signed expiry or explicit finite local freshness policy as JSON text.
    pub freshness: Option<String>,
    /// Authenticated package member digest.
    pub expected_sha256: String,
    /// Digest of the subsequently inspected current file.
    pub observed_sha256: String,
    /// Held current descriptor metadata at review time.
    pub object: PackageFileObject,
    /// Authenticated member length, permissions and ownership.
    pub expected: PackageMemberMetadata,
}
/// A match concerns only the current file, never the earlier process or intent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageReviewOutcome {
    /// Current content, length, mode and owner match the authenticated member.
    Matched,
    /// At least one compared content or metadata field differs.
    Differs,
    /// No authenticated reference comparison was established.
    Unavailable,
}
/// Immutable subsequent-file review bound to one original finding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageEvidenceReview {
    /// Evidence contract version, currently one.
    pub schema_version: u32,
    /// Idempotency identifier of the explicit review.
    pub request_id: String,
    /// Exact local reference identifier used by the verifier.
    pub reference_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Local host binding.
    pub machine_id_sha256: Option<String>,
    /// Exact original finding, generation and file-notification context.
    pub binding: PackageFindingBinding,
    /// Time the current regular file was checked.
    pub reviewed_unix_ms: u64,
    /// Current-file comparison outcome, never an incident disposition.
    pub outcome: PackageReviewOutcome,
    /// Bounded native refusal code when proof is unavailable.
    pub refusal: Option<String>,
    /// Authenticated reference comparison; absent for an unavailable check.
    pub proof: Option<PackageReferenceEvidence>,
}
/// Bounded host read excluding source-plan paths and full private reports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageEvidenceSnapshot {
    /// Optional source-qualified operations; absent on earlier retained snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation: Option<crate::InstallationEvidence>,
    /// Exact original finding, generation and file-notification context.
    pub binding: PackageFindingBinding,
    /// At most sixteen administrator-prepared references for this exact path.
    pub references: Vec<PackageReferenceChoice>,
    /// At most eight retained checks for this exact finding.
    pub reviews: Vec<PackageEvidenceReview>,
}
impl PackageEvidenceSnapshot {
    /// Every review belongs to this exact original finding.
    /// Validate bounded field shape and evidence consistency.
    pub fn validate(&self) -> bool {
        self.binding.validate()
            && self
                .installation
                .as_ref()
                .is_none_or(|e| e.validate(&self.binding))
            && self.references.len() <= 16
            && self.reviews.len() <= 8
            && self.references.iter().all(PackageReferenceChoice::validate)
            && self
                .reviews
                .iter()
                .all(|r| r.validate() && r.binding == self.binding)
    }
}
impl PackageEvidenceReview {
    /// Validate transport consistency, not cryptographic authenticity. Only the
    /// fixed native verifier produces receipts; no report-upload API exists.
    /// Validate bounded field shape and evidence consistency.
    pub fn validate(&self) -> bool {
        if self.schema_version != 1
            || !identifier(&self.request_id)
            || !reference_id(&self.reference_id)
            || self.machine_id_sha256.as_ref().is_some_and(|s| !hex(s, 64))
            || !self.binding.validate()
            || self.reviewed_unix_ms == 0
        {
            return false;
        }
        match (&self.proof, self.outcome) {
            (None, PackageReviewOutcome::Unavailable) => {
                self.refusal.as_deref().is_some_and(identifier)
            }
            (Some(p), PackageReviewOutcome::Matched | PackageReviewOutcome::Differs) => {
                let equal = p.expected_sha256 == p.observed_sha256
                    && p.object.bytes == p.expected.bytes
                    && p.object.mode == p.expected.mode
                    && p.object.uid == p.expected.uid
                    && p.object.gid == p.expected.gid;
                self.refusal.is_none()
                    && p.reference.id == self.reference_id
                    && p.reference.validate()
                    && hex(&p.expected_sha256, 64)
                    && hex(&p.observed_sha256, 64)
                    && !p.verified_signers.is_empty()
                    && p.verified_signers.len() <= 8
                    && p.verified_signers.iter().all(|s| hex(s, 40) || hex(s, 64))
                    && !p.artifacts.is_empty()
                    && p.artifacts.len() <= 8
                    && p.artifacts
                        .iter()
                        .all(|d| reference_id(&d.role) && hex(&d.sha256, 64))
                    && p.freshness
                        .as_ref()
                        .is_none_or(|s| s.len() <= 2048 && !s.chars().any(char::is_control))
                    && decimal(&p.object.device)
                    && decimal(&p.object.inode)
                    && p.object.mode <= 0o7777
                    && p.expected.mode <= 0o7777
                    && stamp(&p.object.mtime_ns)
                    && stamp(&p.object.ctime_ns)
                    && equal == (self.outcome == PackageReviewOutcome::Matched)
            }
            _ => false,
        }
    }
    /// Device/inode equality does not prove continuity, contents or actor at the operation.
    pub fn object_relation(&self) -> &'static str {
        match (
            self.binding.context.device_id.as_ref(),
            self.binding.context.inode.as_ref(),
            self.proof.as_ref(),
        ) {
            (Some(d), Some(i), Some(p)) if d == &p.object.device && i == &p.object.inode => {
                "identity_agrees_continuity_unverified"
            }
            (Some(_), Some(_), Some(_)) => "different_current_object",
            _ => "original_object_unavailable",
        }
    }
}
impl PackageReferenceChoice {
    /// Validate bounded field shape and evidence consistency.
    pub fn validate(&self) -> bool {
        reference_id(&self.id)
            && [&self.package, &self.version, &self.architecture]
                .into_iter()
                .all(|s| !s.is_empty() && s.len() <= 160 && !s.chars().any(char::is_control))
    }
}
/// A bounded local reference ID; never a path or command.
pub fn reference_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn decimal(s: &str) -> bool {
    s.parse::<u64>().is_ok_and(|n| n.to_string() == s)
}
fn stamp(s: &str) -> bool {
    s.split_once(':').is_some_and(|(sec, ns)| {
        sec.parse::<i64>().is_ok() && ns.parse::<u32>().is_ok_and(|n| n < 1_000_000_000)
    })
}

/// Shared concise evidence boundary shown by investigation consumers.
pub const PACKAGE_EVIDENCE_LIMIT: &str = "Current-file check only. Earlier contents, operation-time actor and transaction authorization remain unverified. A package match is not a benign verdict; ACLs, xattrs and capabilities are not checked. Offline keyrings may lack new revocations.";
