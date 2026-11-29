//! Explicit offline package-reference review. No collector, trust update or action.
mod archive;
mod io;

use self::io::{err, normalized};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Fixed refusal code; external tools' message bodies are never evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(pub &'static str);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
/// How an explicitly selected signed pacman archive is compressed.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Compression {
    /// Uncompressed tar.
    None,
    /// Zstandard with a fixed local decoder.
    Zstd,
    /// XZ with a fixed local decoder.
    Xz,
    /// Gzip with a fixed local decoder.
    Gzip,
}
/// Exact offline evidence; no network fetch, automatic key selection or key import.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    /// Repository signature -> fresh Release -> exact Packages -> exact archive.
    AptRelease {
        /// Signed InRelease, not an unsigned local Release.
        release: PathBuf,
        /// Raw/compressed cached Packages index.
        index: PathBuf,
        /// Signed Release member, e.g. main/binary-amd64/Packages.
        index_member: String,
        /// Expected signed distribution origin.
        origin: String,
        /// Expected signed release codename.
        codename: String,
        /// Exact .deb bytes authenticated by the index.
        archive: PathBuf,
        /// Explicit independently trusted verification keyring.
        keyring: PathBuf,
        /// Independently approved primary/signing fingerprints; never inferred from a signature.
        trusted_signers: Vec<String>,
    },
    /// Direct package signature plus signed .PKGINFO; signer trust is explicit.
    PacmanSignature {
        /// Exact pacman package archive.
        archive: PathBuf,
        /// Detached signature of that archive.
        signature: PathBuf,
        /// Explicit independently trusted verification keyring.
        keyring: PathBuf,
        /// Approved fingerprints, not every key in a local keyring.
        trusted_signers: Vec<String>,
        /// Fixed decoder; no user-selected command.
        compression: Compression,
    },
}
/// Owner-protected explicit review request. It grants no daemon response authority.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Version one; reject unknown contracts.
    pub schema_version: u32,
    /// Exact package name.
    pub package: String,
    /// Exact version including epoch/revision when present.
    pub version: String,
    /// Exact package architecture, including all/any when applicable.
    pub architecture: String,
    /// Current regular file to compare with a unique archive member.
    pub target: PathBuf,
    /// Explicit independently supplied authentication chain.
    pub source: Source,
}
/// Exact current descriptor metadata; wide identities stay decimal strings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileObject {
    /// Device number.
    pub device: String,
    /// Inode number.
    pub inode: String,
    /// Current length.
    pub bytes: u64,
    /// Permission/special mode bits.
    pub mode: u32,
    /// Actual current owner.
    pub uid: u32,
    /// Actual current group.
    pub gid: u32,
    /// Seconds:nanoseconds, preserved without floating point.
    pub mtime_ns: String,
    /// Seconds:nanoseconds, preserved without floating point.
    pub ctime_ns: String,
}
/// Exact subsequent-file result, distinct from a transaction or malware verdict.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// Version of this evidence result.
    pub schema_version: u32,
    /// Stable local evidence type.
    pub kind: String,
    /// Time the current file was reviewed, not the earlier write time.
    pub reviewed_unix_ms: u64,
    /// Explicit request and selected trust; contains private local paths.
    pub plan: Plan,
    /// Only approved signature fingerprints that actually verified.
    pub verified_signers: Vec<String>,
    /// Exact reference input digests, keyed by their role.
    pub reference_sha256: BTreeMap<String, String>,
    /// Signed expiry or the finite local policy when the issuer omits one.
    pub reference_freshness: Option<serde_json::Value>,
    /// Unique normalized regular archive member.
    pub archive_member: String,
    /// Authenticated member bytes, not an observed digest approving itself.
    pub expected_sha256: String,
    /// Subsequently observed current target bytes.
    pub observed_sha256: String,
    /// Held current file identity/metadata.
    pub object: FileObject,
    /// Authenticated archive length/mode/owner/group.
    pub expected_metadata: serde_json::Value,
    /// Content, length, mode and ownership all match at review time.
    pub current_file_matches: bool,
    /// Missing operation/transaction/xattr proof, never an implicit benign verdict.
    pub limitations: Vec<String>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.:_~-".contains(&b))
}
fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn fingerprint(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn relative(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4096
        && !s.starts_with('/')
        && s.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
        && !s.chars().any(char::is_control)
}
impl Plan {
    /// Validate selected scope before reading package/reference inputs.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || !label(&self.package)
            || !label(&self.version)
            || !label(&self.architecture)
            || !normalized(&self.target)
            || self
                .target
                .to_str()
                .is_none_or(|s| s.chars().any(char::is_control))
        {
            return Err(err("review_plan_invalid"));
        }
        let (paths, signers) = match &self.source {
            Source::AptRelease {
                release,
                index,
                index_member,
                origin,
                codename,
                archive,
                keyring,
                trusted_signers,
            } => {
                if !relative(index_member) || !label(origin) || !label(codename) {
                    return Err(err("review_plan_invalid"));
                }
                (vec![release, index, archive, keyring], trusted_signers)
            }
            Source::PacmanSignature {
                archive,
                signature,
                keyring,
                trusted_signers,
                ..
            } => (vec![archive, signature, keyring], trusted_signers),
        };
        if paths
            .iter()
            .any(|p| !normalized(p) || p.to_str().is_none_or(|s| s.chars().any(char::is_control)))
            || signers.is_empty()
            || signers.len() > 8
            || signers.iter().any(|s| !fingerprint(s))
        {
            return Err(err("review_plan_invalid"));
        }
        Ok(())
    }
}
/// Read a protected bounded plan. Tool names cannot be supplied by its contents.
pub fn load_plan(path: &Path) -> Result<Plan> {
    let plan: Plan =
        serde_json::from_slice(&io::read(path, 65536)?).map_err(|_| err("review_plan_invalid"))?;
    plan.validate()?;
    Ok(plan)
}
/// Owner-protected bounded local receipt input. This checks file protection;
/// callers still validate its type, host and exact original finding.
pub fn read_protected(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    io::read(path, maximum.min(65536))
}
/// Largest protected ordinary APT receipt the operator console accepts.
pub const APT_RECEIPT_BYTES: usize = 4 * 1024 * 1024;

/// Read a multi-package APT receipt using the same owner and stable-file checks as a single finding.
pub fn read_apt_receipt(path: &Path) -> Result<Vec<u8>> {
    io::read(path, APT_RECEIPT_BYTES as u64)
}
/// SHA-256 of a bounded protected host identity, never the identity bytes.
pub fn protected_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(io::hex(&Sha256::digest(io::read(path, 4096)?)))
}
/// Compare a subsequently observed protected regular file, independently of any
/// package preauthorization. The held descriptor and final path must stay stable.
pub fn current_file(path: &Path, maximum: u64) -> Result<(String, FileObject)> {
    io::current(path, maximum.min(32 * 1024 * 1024))
}
/// Validate an existing protected directory without following its final component.
pub fn protected_directory(path: &Path) -> Result<()> {
    io::check_directory(path)
}
/// Atomically create a bounded owner-only receipt; never overwrite evidence.
pub fn save_receipt(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if bytes.len() > 65536 {
        return Err(err("receipt_too_large"));
    }
    let parent = path.parent().ok_or(err("report_parent_missing"))?;
    let staging = io::Scratch::new(parent)?;
    let temporary = staging.path.join("receipt");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| err("receipt_creation_refused"))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| err("receipt_write_failed"))?;
    std::fs::hard_link(&temporary, path).map_err(|_| err("receipt_creation_refused"))?;
    File::open(parent)
        .and_then(|p| p.sync_all())
        .map_err(|_| err("receipt_write_failed"))
}

fn fields(text: &str) -> Result<BTreeMap<String, String>> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut previous = None;
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            let key = previous
                .as_ref()
                .ok_or(err("repository_metadata_invalid"))?;
            let value = out.get_mut(key).ok_or(err("repository_metadata_invalid"))?;
            value.push('\n');
            value.push_str(&line[1..]);
        } else if !line.is_empty() {
            let (key, value) = line
                .split_once(':')
                .ok_or(err("repository_metadata_invalid"))?;
            if key.is_empty()
                || !seen.insert(key.to_ascii_lowercase())
                || out.insert(key.into(), value.trim().into()).is_some()
            {
                return Err(err("repository_metadata_ambiguous"));
            }
            previous = Some(key.to_owned());
        }
    }
    Ok(out)
}
fn date(s: &str) -> Result<i64> {
    let s = s
        .strip_suffix(" UTC")
        .map(|s| format!("{s} +0000"))
        .unwrap_or_else(|| s.into());
    time::OffsetDateTime::parse(&s, &time::format_description::well_known::Rfc2822)
        .map(|d| d.unix_timestamp())
        .map_err(|_| err("repository_date_invalid"))
}
fn release(
    text: &str,
    origin: &str,
    codename: &str,
    member: &str,
    unix_seconds: i64,
) -> Result<(String, u64)> {
    let f = fields(text)?;
    if f.get("Origin").map(String::as_str) != Some(origin)
        || f.get("Codename").map(String::as_str) != Some(codename)
    {
        return Err(err("repository_scope_mismatch"));
    }
    let issued = date(f.get("Date").ok_or(err("repository_date_missing"))?)?;
    // A missing issuer expiry never implies infinite validity. Current Ubuntu
    // pockets omit this field; apply a stricter one-day local freshness limit.
    let expiry = match f.get("Valid-Until") {
        Some(value) => date(value)?,
        None => issued
            .checked_add(86400)
            .ok_or(err("repository_date_invalid"))?,
    };
    if issued > unix_seconds + 300
        || unix_seconds.saturating_sub(issued) > 7 * 86400
        || expiry <= unix_seconds
        || expiry <= issued
    {
        return Err(err("repository_metadata_stale"));
    }
    let mut selected = None;
    for line in f
        .get("SHA256")
        .ok_or(err("repository_sha256_missing"))?
        .lines()
        .filter(|s| !s.is_empty())
    {
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(err("repository_metadata_invalid"));
        }
        if parts[2] == member {
            if selected.is_some() {
                return Err(err("repository_index_ambiguous"));
            }
            let size = parts[1]
                .parse::<u64>()
                .map_err(|_| err("repository_metadata_invalid"))?;
            if !hash(parts[0]) || size == 0 || size > 256 * 1024 * 1024 {
                return Err(err("repository_index_size_refused"));
            }
            selected = Some((parts[0].into(), size));
        }
    }
    selected.ok_or(err("repository_index_missing"))
}
fn package_index(path: &Path, plan: &Plan) -> Result<(String, u64)> {
    let file = File::open(path).map_err(|_| err("repository_index_unavailable"))?;
    if file
        .metadata()
        .map_err(|_| err("repository_index_unavailable"))?
        .len()
        > 256 * 1024 * 1024
    {
        return Err(err("repository_index_size_refused"));
    }
    let mut input = BufReader::new(file);
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut selected = None;
    let (mut has_field, mut previous_tracked) = (false, false);
    loop {
        // Keep only the six identity/authentication fields. A signed repository
        // can legitimately contain very large Provides/Description lines;
        // discarding them incrementally avoids increasing the retained buffer.
        let mut line = Vec::new();
        let n = Read::by_ref(&mut input)
            .take(16385)
            .read_until(b'\n', &mut line)
            .map_err(|_| err("repository_index_read_failed"))?;
        let mut ended = line.ends_with(b"\n") || n == 0;
        if line == b"\n" || line == b"\r\n" || n == 0 {
            if fields.get("package") == Some(&plan.package)
                && fields.get("version") == Some(&plan.version)
                && fields.get("architecture") == Some(&plan.architecture)
            {
                if selected.is_some() {
                    return Err(err("repository_package_ambiguous"));
                }
                let digest = fields
                    .get("sha256")
                    .filter(|v| hash(v))
                    .ok_or(err("repository_package_hash_missing"))?;
                let size = fields
                    .get("size")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| *n > 0 && *n <= 128 * 1024 * 1024)
                    .ok_or(err("repository_package_size_refused"))?;
                let filename = fields
                    .get("filename")
                    .filter(|v| relative(v))
                    .ok_or(err("repository_package_path_invalid"))?;
                if !filename.ends_with(".deb") {
                    return Err(err("repository_package_format_unsupported"));
                }
                selected = Some((digest.clone(), size));
            }
            fields.clear();
            has_field = false;
            previous_tracked = false;
            if n == 0 {
                break;
            }
        } else if matches!(line.first(), Some(b' ' | b'\t')) {
            if !has_field || previous_tracked {
                return Err(err("repository_metadata_invalid"));
            }
        } else {
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .filter(|n| *n > 0 && *n <= 128)
                .ok_or(err(if n > 16384 {
                    "repository_index_line_exceeded"
                } else {
                    "repository_metadata_invalid"
                }))?;
            let key = std::str::from_utf8(&line[..colon])
                .map_err(|_| err("repository_metadata_invalid"))?;
            if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(err("repository_metadata_invalid"));
            }
            let key = key.to_ascii_lowercase();
            let tracked = matches!(
                key.as_str(),
                "package" | "version" | "architecture" | "sha256" | "size" | "filename"
            );
            if tracked {
                if n > 16384 {
                    return Err(err("repository_index_line_exceeded"));
                }
                let value = std::str::from_utf8(&line[colon + 1..])
                    .map_err(|_| err("repository_metadata_invalid"))?
                    .trim();
                if value.chars().any(char::is_control) || fields.insert(key, value.into()).is_some()
                {
                    return Err(err("repository_metadata_ambiguous"));
                }
            }
            has_field = true;
            previous_tracked = tracked;
        }
        while !ended {
            line.clear();
            let n = Read::by_ref(&mut input)
                .take(16384)
                .read_until(b'\n', &mut line)
                .map_err(|_| err("repository_index_read_failed"))?;
            ended = n == 0 || line.ends_with(b"\n");
        }
    }
    selected.ok_or(err("repository_package_missing"))
}

fn signatures(
    text: &str,
    approved: &[String],
    binary: bool,
    unix_seconds: u64,
) -> Result<Vec<String>> {
    let mut matched = Vec::new();
    for line in text.lines() {
        let Some(record) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let code = record.split_whitespace().next().unwrap_or("");
        if matches!(
            code,
            "BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" | "NO_PUBKEY" | "FAILURE"
        ) {
            return Err(err("package_signature_refused"));
        }
        let Some(value) = record.strip_prefix("VALIDSIG ") else {
            continue;
        };
        let f = value.split_whitespace().collect::<Vec<_>>();
        if !(9..=10).contains(&f.len())
            || !fingerprint(f[0])
            || !matches!(f[7], "8" | "9" | "10")
            || (binary && f[8] != "00")
            || (!binary && !matches!(f[8], "00" | "01"))
        {
            return Err(err("package_signature_unsupported"));
        }
        let signed = f[2]
            .parse::<u64>()
            .map_err(|_| err("package_signature_invalid"))?;
        let expires = f[3]
            .parse::<u64>()
            .map_err(|_| err("package_signature_invalid"))?;
        if signed > unix_seconds.saturating_add(300) || (expires != 0 && expires <= unix_seconds) {
            return Err(err("package_signature_stale"));
        }
        if approved.iter().any(|a| {
            a.eq_ignore_ascii_case(f[0])
                || f.get(9)
                    .is_some_and(|primary| a.eq_ignore_ascii_case(primary))
        }) {
            matched.push(f[0].to_ascii_uppercase());
        }
    }
    matched.sort();
    matched.dedup();
    if matched.is_empty() {
        return Err(err("approved_signer_not_established"));
    }
    Ok(matched)
}
fn pkginfo(text: &str, plan: &Plan) -> Result<()> {
    let mut identity = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (key, value) = line
            .split_once(" = ")
            .ok_or(err("package_metadata_invalid"))?;
        if matches!(key, "pkgname" | "pkgver" | "arch") && identity.insert(key, value).is_some() {
            return Err(err("package_metadata_ambiguous"));
        }
    }
    if identity.get("pkgname") != Some(&plan.package.as_str())
        || identity.get("pkgver") != Some(&plan.version.as_str())
        || identity.get("arch") != Some(&plan.architecture.as_str())
    {
        return Err(err("package_identity_mismatch"));
    }
    Ok(())
}

fn key_validity(
    work: &Path,
    keyring: &Path,
    signed: &Path,
    data: Option<&Path>,
    approved: &[String],
    unix_seconds: u64,
) -> Result<Vec<String>> {
    // gpgv alone assumes keyring trust and does not check key revocation/expiry.
    // GPG performs that check in an empty private home. External trust is the
    // explicit fingerprint allowlist, not a host trustdb or automatic retrieval.
    let mut args = vec![
        OsStr::new("--no-options"),
        OsStr::new("--homedir"),
        work.as_os_str(),
        OsStr::new("--batch"),
        OsStr::new("--no-autostart"),
        OsStr::new("--no-auto-key-retrieve"),
        OsStr::new("--no-auto-key-locate"),
        OsStr::new("--no-auto-check-trustdb"),
        OsStr::new("--no-default-keyring"),
        OsStr::new("--keyring"),
        keyring.as_os_str(),
        OsStr::new("--trust-model"),
        OsStr::new("always"),
        OsStr::new("--status-fd"),
        OsStr::new("1"),
        OsStr::new("--verify"),
        signed.as_os_str(),
    ];
    if let Some(data) = data {
        args.push(data.as_os_str());
    }
    let output = work.join("key-validity.status");
    io::tool("/usr/bin/gpg", &args, &output, 65536, 15)?;
    let text = String::from_utf8(io::read(&output, 65536)?)
        .map_err(|_| err("signature_status_invalid"))?;
    signatures(&text, approved, data.is_some(), unix_seconds)
}

/// Authenticated member metadata, independent of whether a target exists yet.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedMember {
    /// Exact normalized archive member, without a leading slash.
    pub archive_member: String,
    /// Independently authenticated content hash.
    pub expected_sha256: String,
    /// Member length and Unix mode/ownership.
    pub bytes: u64,
    /// Member permission/special bits.
    pub mode: u32,
    /// Member owner.
    pub uid: u32,
    /// Member group.
    pub gid: u32,
}

/// One explicit bounded archive snapshot and authentication/decode operation.
/// Dropping this value removes scratch copies, never caller reference inputs.
pub struct PreparedReference {
    scratch: io::Scratch,
    plan: Plan,
    payload: PathBuf,
    archive: PathBuf,
    signers: Vec<String>,
    references: BTreeMap<String, String>,
    freshness: Option<serde_json::Value>,
}
impl PreparedReference {
    /// Read a selected regular member using the same authenticated archive.
    pub fn member(&self, target: &Path) -> Result<AuthenticatedMember> {
        let mut selected = self.plan.clone();
        selected.target = target.into();
        selected.validate()?;
        let member = target
            .to_str()
            .and_then(|s| s.strip_prefix('/'))
            .ok_or(err("target_path_unsupported"))?;
        let (expected, metadata) = archive::inspect(
            &self.payload,
            member,
            matches!(self.plan.source, Source::PacmanSignature { .. }),
        )?;
        if matches!(self.plan.source, Source::PacmanSignature { .. }) {
            pkginfo(
                metadata.as_deref().ok_or(err("package_metadata_missing"))?,
                &selected,
            )?;
        }
        Ok(AuthenticatedMember {
            archive_member: member.into(),
            expected_sha256: expected.digest,
            bytes: expected.bytes,
            mode: expected.mode,
            uid: expected.uid,
            gid: expected.gid,
        })
    }
    /// Role digests of the independently authenticated inputs.
    pub fn artifact_digests(&self) -> &BTreeMap<String, String> {
        &self.references
    }
    /// Approved signature fingerprints that actually verified.
    pub fn verified_signers(&self) -> &[String] {
        &self.signers
    }
    /// Retain an owned archive snapshot for an explicit native updater. No overwrite.
    /// The caller must choose a private directory on this scratch filesystem.
    pub fn retain_archive(&self, target: &Path) -> Result<()> {
        let parent = target.parent().ok_or(err("archive_parent_missing"))?;
        io::check_directory(parent)?;
        if std::fs::metadata(parent)
            .map_err(|_| err("archive_parent_missing"))?
            .mode()
            & 0o077
            != 0
        {
            return Err(err("archive_parent_unprotected"));
        }
        std::fs::hard_link(&self.archive, target)
            .map_err(|_| err("archive_snapshot_retention_refused"))?;
        if matches!(self.plan.source, Source::PacmanSignature { .. }) {
            let signature = target.with_file_name(format!(
                "{}.sig",
                target
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or(err("archive_name_invalid"))?
            ));
            std::fs::hard_link(self.scratch.path.join("archive.sig"), signature)
                .map_err(|_| err("archive_snapshot_retention_refused"))?;
        }
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| err("archive_snapshot_retention_failed"))
    }
}

/// Authenticate one explicit offline package without reading its installed target.
/// Current-file matching and transaction authorization are separate operations.
pub fn prepare_reference(plan: &Plan, scratch_parent: &Path) -> Result<PreparedReference> {
    plan.validate()?;
    let capacity =
        rustix::fs::statvfs(scratch_parent).map_err(|_| err("scratch_capacity_unavailable"))?;
    if u128::from(capacity.f_bavail) * u128::from(capacity.f_frsize) < 2 * 1024 * 1024 * 1024 {
        return Err(err("scratch_capacity_insufficient"));
    }
    let scratch = io::Scratch::new(scratch_parent)?;
    let work = &scratch.path;
    let mut references = BTreeMap::new();
    let mut freshness = None;
    let (archive, archive_hash, archive_size, keyring, approved) = match &plan.source {
        Source::AptRelease {
            archive,
            keyring,
            trusted_signers,
            ..
        }
        | Source::PacmanSignature {
            archive,
            keyring,
            trusted_signers,
            ..
        } => {
            let (archive, digest, size) =
                scratch.snapshot(archive, "archive", 128 * 1024 * 1024)?;
            let (keyring, keyring_digest, _) =
                scratch.snapshot(keyring, "keyring.gpg", 4 * 1024 * 1024)?;
            references.insert("archive".into(), digest.clone());
            references.insert("keyring".into(), keyring_digest);
            (archive, digest, size, keyring, trusted_signers)
        }
    };
    let status = work.join("signature.status");
    let payload = work.join("payload.tar");
    let unix_seconds = now() / 1000;
    let signers = match &plan.source {
        Source::AptRelease {
            release: signed,
            index,
            index_member,
            origin,
            codename,
            ..
        } => {
            let (signed, digest, _) = scratch.snapshot(signed, "InRelease", 4 * 1024 * 1024)?;
            references.insert("in_release".into(), digest);
            let release_path = work.join("Release");
            io::tool(
                "/usr/bin/gpgv",
                &[
                    OsStr::new("--homedir"),
                    work.as_os_str(),
                    OsStr::new("--status-fd"),
                    OsStr::new("1"),
                    OsStr::new("--keyring"),
                    keyring.as_os_str(),
                    OsStr::new("--output"),
                    release_path.as_os_str(),
                    signed.as_os_str(),
                ],
                &status,
                65536,
                15,
            )?;
            let signers = signatures(
                &String::from_utf8(io::read(&status, 65536)?)
                    .map_err(|_| err("signature_status_invalid"))?,
                approved,
                false,
                unix_seconds,
            )?;
            if key_validity(work, &keyring, &signed, None, approved, unix_seconds)? != signers {
                return Err(err("signature_validity_disagreement"));
            }
            let signed_release = String::from_utf8(io::read(&release_path, 4 * 1024 * 1024)?)
                .map_err(|_| err("repository_metadata_invalid"))?;
            let (expected, length) = release(
                &signed_release,
                origin,
                codename,
                index_member,
                unix_seconds as i64,
            )?;
            let metadata = fields(&signed_release)?;
            freshness = Some(serde_json::json!({"signed_date":metadata.get("Date"),
                "issuer_valid_until":metadata.get("Valid-Until"),"maximum_age_seconds":604800,
                "missing_issuer_expiry_maximum_age_seconds":86400}));
            let suffix = index
                .extension()
                .and_then(|s| s.to_str())
                .filter(|s| matches!(*s, "xz" | "gz" | "lz4" | "zst" | "bz2"))
                .map(|s| format!("Packages.{s}"))
                .unwrap_or("Packages".into());
            let (compressed, digest, size) = scratch.snapshot(index, &suffix, 256 * 1024 * 1024)?;
            references.insert("cached_index".into(), digest.clone());
            let expanded = if digest == expected && size == length {
                // A raw index already matches the authenticated bytes. Reuse
                // its private snapshot rather than writing/reading a second copy.
                compressed
            } else {
                let expanded = work.join("Packages.expanded");
                io::tool(
                    "/usr/lib/apt/apt-helper",
                    &[OsStr::new("cat-file"), compressed.as_os_str()],
                    &expanded,
                    256 * 1024 * 1024,
                    30,
                )?;
                let (actual, object) = io::current(&expanded, 256 * 1024 * 1024)?;
                if actual != expected || object.bytes != length {
                    return Err(err("repository_index_hash_mismatch"));
                }
                expanded
            };
            references.insert("packages_index".into(), expected);
            let (expected, length) = package_index(&expanded, plan)?;
            if archive_hash != expected || archive_size != length {
                return Err(err("repository_archive_hash_mismatch"));
            }
            let control = work.join("package-control");
            io::tool(
                "/usr/bin/dpkg-deb",
                &[
                    OsStr::new("--field"),
                    archive.as_os_str(),
                    OsStr::new("Package"),
                    OsStr::new("Version"),
                    OsStr::new("Architecture"),
                ],
                &control,
                65536,
                15,
            )?;
            let metadata = fields(
                &String::from_utf8(io::read(&control, 65536)?)
                    .map_err(|_| err("package_metadata_invalid"))?,
            )?;
            if metadata.get("Package") != Some(&plan.package)
                || metadata.get("Version") != Some(&plan.version)
                || metadata.get("Architecture") != Some(&plan.architecture)
            {
                return Err(err("package_metadata_scope_mismatch"));
            }
            io::tool(
                "/usr/bin/dpkg-deb",
                &[OsStr::new("--fsys-tarfile"), archive.as_os_str()],
                &payload,
                512 * 1024 * 1024,
                30,
            )?;
            signers
        }
        Source::PacmanSignature {
            signature,
            compression,
            ..
        } => {
            let (signature, digest, _) = scratch.snapshot(signature, "archive.sig", 65536)?;
            references.insert("signature".into(), digest);
            io::tool(
                "/usr/bin/gpgv",
                &[
                    OsStr::new("--homedir"),
                    work.as_os_str(),
                    OsStr::new("--status-fd"),
                    OsStr::new("1"),
                    OsStr::new("--keyring"),
                    keyring.as_os_str(),
                    signature.as_os_str(),
                    archive.as_os_str(),
                ],
                &status,
                65536,
                15,
            )?;
            let signers = signatures(
                &String::from_utf8(io::read(&status, 65536)?)
                    .map_err(|_| err("signature_status_invalid"))?,
                approved,
                true,
                unix_seconds,
            )?;
            if key_validity(
                work,
                &keyring,
                &signature,
                Some(&archive),
                approved,
                unix_seconds,
            )? != signers
            {
                return Err(err("signature_validity_disagreement"));
            }
            match compression {
                Compression::None => {
                    std::fs::copy(&archive, &payload).map_err(|_| err("scratch_write_failed"))?;
                }
                mode => {
                    let decoder = match mode {
                        Compression::Zstd => "/usr/bin/zstd",
                        Compression::Xz => "/usr/bin/xz",
                        Compression::Gzip => "/usr/bin/gzip",
                        Compression::None => return Err(err("package_compression_invalid")),
                    };
                    io::tool(
                        decoder,
                        &[
                            OsStr::new("--decompress"),
                            OsStr::new("--stdout"),
                            OsStr::new("--"),
                            archive.as_os_str(),
                        ],
                        &payload,
                        512 * 1024 * 1024,
                        30,
                    )?;
                }
            }
            signers
        }
    };
    Ok(PreparedReference {
        scratch,
        plan: plan.clone(),
        payload,
        archive,
        signers,
        references,
        freshness,
    })
}

/// Verify offline references and compare a subsequent current regular file.
/// Expensive work is an explicit operator action, never a telemetry-side lookup.
pub fn verify(plan: &Plan, scratch_parent: &Path) -> Result<Review> {
    let prepared = prepare_reference(plan, scratch_parent)?;
    let expected = prepared.member(&plan.target)?;
    let (observed, object) = io::current(&plan.target, 32 * 1024 * 1024)?;
    let matches = expected.expected_sha256 == observed
        && expected.bytes == object.bytes
        && expected.mode == object.mode
        && expected.uid == object.uid
        && expected.gid == object.gid;
    Ok(Review{schema_version:1,kind:"darkaegis_package_reference_review".into(),reviewed_unix_ms:now(),plan:plan.clone(),verified_signers:prepared.signers.clone(),reference_sha256:prepared.references.clone(),reference_freshness:prepared.freshness.clone(),
        archive_member:expected.archive_member,expected_sha256:expected.expected_sha256,observed_sha256:observed,expected_metadata:serde_json::json!({"bytes":expected.bytes,"mode":expected.mode,"uid":expected.uid,"gid":expected.gid}),object,current_file_matches:matches,
        limitations:vec!["Current-file review; the earlier file operation and its actor are not authenticated.".into(),
            "Transaction authorization, latest installed version, malicious intent, ACLs, xattrs and capabilities are not established.".into(),
            "Offline key validity uses the selected keyring; new revocations absent from it are not discoverable.".into(),
            "No alert severity, review status, runtime approval or prevention permission changed. Report remains local.".into()]})
}
/// Create an owner-only Markdown report without replacing any existing evidence.
pub fn save_report(path: &Path, review: &Review) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    // Validate the same protected directory contract as input files.
    let parent = path.parent().ok_or(err("report_parent_missing"))?;
    let temporary = io::Scratch::new(parent)?;
    let staged = temporary.path.join("report.md");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged)
        .map_err(|_| err("report_creation_refused"))?;
    let title = if review.current_file_matches {
        "Current file matches authenticated package reference"
    } else {
        "Current file differs from authenticated package reference"
    };
    let json = serde_json::to_string_pretty(review).map_err(|_| err("report_encoding_failed"))?;
    write!(file,"# Package reference review\n\n{title}.\n\nThis is subsequent-file evidence, not a benign verdict or proof of the earlier transaction.\n\n```json\n{json}\n```\n").map_err(|_|err("report_write_failed"))?;
    file.sync_all().map_err(|_| err("report_write_failed"))?;
    std::fs::hard_link(&staged, path).map_err(|_| err("report_creation_refused"))?;
    File::open(parent)
        .and_then(|p| p.sync_all())
        .map_err(|_| err("report_write_failed"))
}
