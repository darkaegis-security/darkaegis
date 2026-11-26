//! Opt-in, local execution-permission proof for a declared Linux mount.
//!
//! This is not a malware classifier. The gate can deny only an exact
//! operator-supplied SHA-256 digest observed through fanotify permission
//! events. Unsupported or unavailable decisions allow execution and are
//! reported explicitly.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};

use darkaegis_linux_fanotify::ExecPermissionEvent;
use sha2::{Digest, Sha256};

pub mod behavior_policy;
pub mod inspection;
pub mod network_isolation;
pub mod process;

/// Largest executable inspected in this proof; larger files are allowed with
/// an unavailable verdict rather than holding execution for unbounded I/O.
pub const MAX_INSPECTION_BYTES: u64 = 16 * 1024 * 1024;

/// Operator-selected behavior for a matching blocked digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionMode {
    /// Record a would-block decision and allow execution.
    Audit,
    /// Deny execution of a matching digest.
    Enforce,
}

/// Distinguishes an actual denial from an audit result and a missing verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionDisposition {
    /// Digest did not match a blocked entry.
    Allowed,
    /// Digest matched in audit mode; kernel request was allowed.
    WouldBlock,
    /// Digest matched in enforce mode; kernel request was denied.
    Blocked,
    /// File could not be checked within the bounded proof; request was allowed.
    Unavailable,
}

/// Local decision with the file digest when it could be inspected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionDecision {
    /// Effective disposition. The kernel response follows this value.
    pub disposition: ExecutionDisposition,
    /// Lowercase SHA-256 of the event descriptor, when available.
    pub sha256: Option<String>,
    /// A stable, non-sensitive reason code.
    pub reason: &'static str,
    /// Metadata validated before and after reading the same descriptor.
    pub identity: Option<InspectedFileIdentity>,
}

/// Descriptor identity and change indicators associated with a digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectedFileIdentity {
    /// Device containing the file.
    pub device: u64,
    /// File inode on that device.
    pub inode: u64,
    /// File length that was hashed.
    pub size: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime_seconds: i64,
    /// Nanosecond part of the modification time.
    pub mtime_nanoseconds: i64,
    /// Metadata change time, seconds since the Unix epoch.
    pub ctime_seconds: i64,
    /// Nanosecond part of the metadata change time.
    pub ctime_nanoseconds: i64,
}

impl ExecutionDecision {
    /// Whether the kernel must be allowed to proceed.
    pub const fn allows_execution(&self) -> bool {
        !matches!(self.disposition, ExecutionDisposition::Blocked)
    }
}

/// Bounded, local digest policy.
#[derive(Clone, Debug)]
pub struct ExecutionPolicy {
    mode: ExecutionMode,
    blocked: HashSet<[u8; 32]>,
    max_inspection_bytes: u64,
}

impl ExecutionPolicy {
    /// Creates a policy from explicit SHA-256 hex values. An empty blocked set
    /// is refused because it cannot exercise enforcement.
    pub fn new(
        mode: ExecutionMode,
        blocked_sha256: &[String],
        max_inspection_bytes: u64,
    ) -> Result<Self, String> {
        Self::with_path_pins(mode, blocked_sha256, max_inspection_bytes, false)
    }

    /// Construct the byte inspector when a separately validated path policy can enforce by itself.
    pub fn with_path_pins(
        mode: ExecutionMode,
        blocked_sha256: &[String],
        max_inspection_bytes: u64,
        pins: bool,
    ) -> Result<Self, String> {
        if (blocked_sha256.is_empty() && !pins) || blocked_sha256.len() > 256 {
            return Err("expected 1-256 blocked SHA-256 digests".to_owned());
        }
        if !(1..=MAX_INSPECTION_BYTES).contains(&max_inspection_bytes) {
            return Err(format!(
                "max_inspection_bytes must be 1-{MAX_INSPECTION_BYTES}"
            ));
        }
        let blocked = blocked_sha256
            .iter()
            .map(|value| parse_sha256(value))
            .collect::<Result<HashSet<_>, _>>()?;
        if blocked.len() != blocked_sha256.len() {
            return Err("duplicate blocked SHA-256 digest".to_owned());
        }
        Ok(Self {
            mode,
            blocked,
            max_inspection_bytes,
        })
    }

    /// Inspects only the event descriptor, then returns a local verdict.
    pub fn evaluate(&self, event: &ExecPermissionEvent) -> ExecutionDecision {
        self.evaluate_file(event.file())
    }

    /// Evaluates an already-opened file; useful for policy tests.
    pub fn evaluate_file(&self, file: &File) -> ExecutionDecision {
        match hash_bounded_file(file, self.max_inspection_bytes) {
            Ok((digest, identity)) => {
                let matched = self.blocked.contains(&digest);
                let disposition = match (matched, self.mode) {
                    (false, _) => ExecutionDisposition::Allowed,
                    (true, ExecutionMode::Audit) => ExecutionDisposition::WouldBlock,
                    (true, ExecutionMode::Enforce) => ExecutionDisposition::Blocked,
                };
                ExecutionDecision {
                    disposition,
                    sha256: Some(hex_digest(&digest)),
                    reason: if matched {
                        "blocked_digest_match"
                    } else {
                        "digest_not_blocked"
                    },
                    identity: Some(identity),
                }
            }
            Err(error) => ExecutionDecision {
                disposition: ExecutionDisposition::Unavailable,
                sha256: None,
                reason: match error.kind() {
                    io::ErrorKind::InvalidInput => "file_exceeds_inspection_limit",
                    io::ErrorKind::InvalidData => "file_changed_during_inspection",
                    _ => "file_inspection_failed",
                },
                identity: None,
            },
        }
    }
}

fn parse_sha256(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("blocked digest must be exactly 64 hexadecimal characters".to_owned());
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| "invalid SHA-256 hex".to_owned())?;
        digest[index] =
            u8::from_str_radix(text, 16).map_err(|_| "invalid SHA-256 hex".to_owned())?;
    }
    Ok(digest)
}

fn hex_digest(digest: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn hash_bounded_file(file: &File, limit: u64) -> io::Result<([u8; 32], InspectedFileIdentity)> {
    let before = file.metadata()?;
    if !before.is_file() || before.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file is not a bounded regular file",
        ));
    }
    let mut hasher = Sha256::new();
    let mut offset = 0_u64;
    let mut chunk = [0_u8; 16 * 1024];
    while offset < before.len() {
        let remaining = (before.len() - offset).min(chunk.len() as u64) as usize;
        let read = file.read_at(&mut chunk[..remaining], offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file changed while hashing",
            ));
        }
        hasher.update(&chunk[..read]);
        offset += read as u64;
    }
    let after = file.metadata()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file identity or metadata changed during hashing",
        ));
    }
    Ok((
        hasher.finalize().into(),
        InspectedFileIdentity {
            device: after.dev(),
            inode: after.ino(),
            size: after.len(),
            mtime_seconds: after.mtime(),
            mtime_nanoseconds: after.mtime_nsec(),
            ctime_seconds: after.ctime(),
            ctime_nanoseconds: after.ctime_nsec(),
        },
    ))
}
