//! File content digests associated with observed events. Unknown fields and
//! unrelated hashes (policy IDs, expected values, receipt IDs) never qualify.

use super::*;

/// Per-image read limit, independent of any enforcement settings.
pub const EXECUTABLE_DIGEST_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Accept only an entire SHA-256 value. Storage and wire values use lowercase.
pub fn normalized_sha256(input: &str) -> Option<String> {
    (input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| input.to_ascii_lowercase())
}

/// Optional evidence from a successful exec and its checked, open main image.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableFingerprint {
    /// SHA-256 of all bytes of the pinned main image.
    pub sha256: String,
    /// Number of bytes read.
    pub size_bytes: u64,
    /// Same-hook successful process exec, used to link related findings.
    pub exec_event_id: String,
    /// UID from the exec event, independent of the executable's owner.
    pub uid: u32,
    /// Primary group from the exec event.
    pub gid: Option<u32>,
}

impl ExecutableFingerprint {
    pub(super) fn valid_for(&self, image: &ExecutableImageEvent) -> bool {
        let Some(clock) = image.timestamp.source_monotonic_ns else {
            return false;
        };
        let boot = &image.host.boot_session_id;
        let pid = image.process.pid;
        let prefix = format!("exec:{boot}:{clock}:{pid}:");
        matches!(
            image.schema_version,
            EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION | EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
        ) && matches!(image.platform, Some(ExecutableImagePlatformMetadata::Linux(m)) if m.inode != 0)
            && image.host.operating_system == OperatingSystem::Linux
            && matches!(image.process.start_time_monotonic_ns, Some(start) if start > 0 && clock >= start)
            && valid_boot_session_id(boot)
            && image.event_id == format!("image:{boot}:{clock}:{pid}")
            && self.exec_event_id.strip_prefix(&prefix).and_then(|tid| {
                tid.parse::<u32>()
                    .ok()
                    .map(|n| n > 0 && tid == n.to_string())
            }) == Some(true)
            && (1..=EXECUTABLE_DIGEST_MAX_BYTES).contains(&self.size_bytes)
            && normalized_sha256(&self.sha256).as_deref() == Some(&self.sha256)
    }
}

/// A reference into validated digest-bearing telemetry.
#[derive(Clone, Copy, Debug)]
pub struct DigestEvidence<'a> {
    /// Measured executable digest, never an operand or script digest.
    pub sha256: &'a str,
    /// Source of this measurement.
    pub event_id: &'a str,
    /// Successful runtime start.
    pub exec_event_id: &'a str,
    /// Event clock in Unix nanoseconds.
    pub observed_unix_ns: u64,
    /// Measured image name, absent for runtime-only interpreter evidence.
    pub path: Option<&'a FilePath>,
    /// Credentials captured at exec if available.
    pub actor: Option<(u32, Option<u32>)>,
}

impl Event {
    /// Project only observed content digests from canonical evidence.
    pub fn digest_evidence(&self) -> Option<DigestEvidence<'_>> {
        match self {
            Self::ExecutableImage(e) => {
                let f = e.fingerprint.as_ref()?;
                Some(DigestEvidence {
                    sha256: &f.sha256,
                    event_id: &e.event_id,
                    exec_event_id: &f.exec_event_id,
                    observed_unix_ns: e.timestamp.observed_unix_ns,
                    path: Some(&e.path),
                    actor: Some((f.uid, f.gid)),
                })
            }
            Self::InterpreterActivity(e) => {
                let InterpreterEvidence::InputRead {
                    interpreter_sha256, ..
                } = &e.evidence
                else {
                    return None;
                };
                Some(DigestEvidence {
                    sha256: interpreter_sha256,
                    event_id: &e.event_id,
                    exec_event_id: &e.exec_event_id,
                    observed_unix_ns: e.timestamp.observed_unix_ns,
                    path: None,
                    actor: None,
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_whole_ascii_digest() {
        assert_eq!(normalized_sha256(&"Ab".repeat(32)), Some("ab".repeat(32)));
        for invalid in [
            "a".repeat(63),
            "f".repeat(65),
            "á".repeat(32),
            "g".repeat(64),
            format!(" {}", "a".repeat(63)),
        ] {
            assert!(normalized_sha256(&invalid).is_none());
        }
    }
}
