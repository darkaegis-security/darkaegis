//! Portable, operator-selected metadata. No network, storage, policy or agent dependency.
//! DAEV1 is a fixed header, a fresh nonce and one authenticated encrypted document.
//! Each package has an independent random key. Keep the delivery key separate.
//! Compare the SHA-256 against a trusted export log for independent provenance.
use ring::{
    aead, digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;

mod projection;
pub use projection::{event, finding, inspection, response};

const HEADER: &[u8; 8] = b"DAEV1\r\n\x1a";
const NONCE: usize = 12;
const TAG: usize = 16;
const BAD: &str = "Invalid evidence package, wrong key or failed integrity check.";
const LIMIT: &str = "Too much evidence for one package. Select fewer sources.";
/// Maximum size of a sealed file, including its header and authentication tag.
pub const MAX_PACKAGE: usize = 2 * 1024 * 1024;
/// Maximum rows in a single preview.
pub const MAX_ROWS: usize = 512;
/// A reviewable error with no record or key material.
pub type Result<T> = std::result::Result<T, &'static str>;

/// Independent disclosure decisions, both off by default.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disclosure {
    /// Include selected names, paths and IP addresses.
    pub details: bool,
    /// Include selected operator-authored text.
    pub notes: bool,
}

/// A flat projection. Exact identifiers and nanosecond clocks stay strings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Origin of the observation, such as a local journal.
    pub source: String,
    /// Event type or record category.
    pub kind: String,
    /// Original source identifier, or an explicit derived reference for a summary.
    pub id: String,
    /// Local scope of the evidence.
    pub host: String,
    /// Original wall clock in milliseconds where known.
    pub observed_unix_ms: Option<u64>,
    /// Source-specific scalar fields permitted by the projection.
    pub fields: BTreeMap<String, String>,
}

impl Record {
    /// Start with provenance only.
    pub fn new(source: &str, kind: &str, id: &str, host: &str, at: Option<u64>) -> Self {
        Self {
            source: source.into(),
            kind: kind.into(),
            id: id.into(),
            host: host.into(),
            observed_unix_ms: at,
            fields: BTreeMap::new(),
        }
    }
    /// Attach one allowlisted field.
    pub fn put(&mut self, key: &str, value: impl ToString) {
        self.fields.insert(key.to_string(), value.to_string());
    }
    /// Copy a scalar only. A future nested object can never expand the projection.
    pub fn scalar(&mut self, key: &str, v: &serde_json::Value) {
        use serde_json::Value;
        match v {
            Value::String(s) => self.put(key, s),
            Value::Number(n) => self.put(key, n),
            Value::Bool(b) => self.put(key, b),
            _ => {}
        }
    }
}

/// Exact content approved by an operator, without generated encryption metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Selection type.
    pub scope: String,
    /// Identity of the original finding.
    pub reference: String,
    /// Authenticated account that requested this export.
    pub exporter: String,
    /// Independent lifetime of a managed copy. Zero means export only.
    pub retention_days: u16,
    /// Options included in the approved digest.
    pub disclosure: Disclosure,
    /// Fields intentionally excluded from this export.
    pub redactions: Vec<String>,
    /// Original references and selected observations.
    pub records: Vec<Record>,
    /// Known omissions and uncertainties. Absence cannot establish complete collection.
    pub gaps: Vec<String>,
}
impl Snapshot {
    /// Start an explicit selection with a versioned exclusion policy.
    pub fn new(
        scope: &str,
        reference: &str,
        exporter: &str,
        retention_days: u16,
        disclosure: Disclosure,
    ) -> Self {
        let mut redactions = vec![
            "Command arguments, environment, file contents and packet payloads".into(),
            "Raw configuration, private policies, management allowlists and unselected fields"
                .into(),
        ];
        if !disclosure.details {
            redactions.push(
                "Host labels, account names on endpoints, commands, paths and IP addresses".into(),
            );
        }
        if !disclosure.notes {
            redactions.push("Operator notes and response reasons".into());
        }
        Self {
            scope: scope.into(),
            reference: reference.into(),
            exporter: exporter.into(),
            retention_days,
            disclosure,
            redactions,
            records: vec![],
            gaps: vec![],
        }
    }
    /// Add a source row without silently dropping it on overflow.
    pub fn add(&mut self, row: Record) -> Result<()> {
        if self.records.len() >= MAX_ROWS {
            return Err(LIMIT);
        }
        self.records.push(row);
        Ok(())
    }
    /// Attach a human-readable explanation of missing evidence.
    pub fn gap(&mut self, message: impl Into<String>) {
        let s = message.into();
        if !self.gaps.contains(&s) {
            self.gaps.push(s)
        }
    }
    /// Stable content digest for preview confirmation and offline verification.
    pub fn fingerprint(&self) -> Result<String> {
        if self.records.is_empty()
            || self.scope.is_empty()
            || self.reference.is_empty()
            || self.exporter.is_empty()
            || self.retention_days > 90
            || self
                .records
                .iter()
                .any(|r| r.id.is_empty() || r.kind.is_empty() || r.source.is_empty())
        {
            return Err(BAD);
        }
        if self.records.len() > MAX_ROWS || self.gaps.len() > 1024 {
            return Err(LIMIT);
        }
        let data = serde_json::to_vec(self).map_err(|_| BAD)?;
        if data.len() > MAX_PACKAGE - 1024 {
            return Err(LIMIT);
        }
        Ok(sha256(&data))
    }
}

/// Document opened only after checking the entire authenticated file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Evidence schema version.
    pub version: u8,
    /// Random identity for audit and custody records.
    pub id: String,
    /// Export time.
    pub created_unix_ms: u64,
    /// Time at which the managed copy is no longer available.
    pub expires_unix_ms: Option<u64>,
    /// Digest of the exact approved snapshot.
    pub preview_sha256: String,
    /// Verified projected records.
    pub evidence: Snapshot,
}

/// Ciphertext and a separate recovery key. Never log or combine these.
pub struct Sealed {
    /// Random package identity.
    pub id: String,
    /// Authenticated ciphertext, including header and nonce.
    pub file: Vec<u8>,
    /// One-time delivery of the key file. Contains the expected ciphertext digest.
    pub key_file: String,
    /// SHA-256 of the complete encrypted artifact.
    pub sha256: String,
    /// Independent expiry for the managed copy.
    pub expires_unix_ms: Option<u64>,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
/// Lowercase SHA-256 for comparison with an independently delivered receipt.
pub fn sha256(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}
fn valid_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn expiry(created: u64, days: u16) -> Result<Option<u64>> {
    if days == 0 {
        return Ok(None);
    }
    created
        .checked_add(u64::from(days) * 86_400_000)
        .map(Some)
        .ok_or(BAD)
}
fn key(bytes: &[u8]) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, bytes).map_err(|_| BAD)?,
    ))
}
/// Seal exactly the reviewed bytes using a fresh OS-generated 256-bit key.
pub fn seal(evidence: Snapshot, expected: &str, created: u64) -> Result<Sealed> {
    if created == 0 {
        return Err(BAD);
    }
    let preview = evidence.fingerprint()?;
    if preview != expected {
        return Err("Evidence changed. Review a new preview before saving.");
    }
    let mut secret = [0u8; 32];
    let mut nonce = [0u8; NONCE];
    let mut random_id = [0u8; 16];
    let rng = SystemRandom::new();
    rng.fill(&mut secret)
        .and_then(|()| rng.fill(&mut nonce))
        .and_then(|()| rng.fill(&mut random_id))
        .map_err(|_| "Unable to obtain randomness for the evidence package.")?;
    let id = hex(&random_id);
    let expires_unix_ms = expiry(created, evidence.retention_days)?;
    let package = Package {
        version: 1,
        id: id.clone(),
        created_unix_ms: created,
        expires_unix_ms,
        preview_sha256: preview,
        evidence,
    };
    let mut body = serde_json::to_vec(&package).map_err(|_| BAD)?;
    if body.len() + HEADER.len() + NONCE + TAG > MAX_PACKAGE {
        return Err(LIMIT);
    }
    key(&secret)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(HEADER),
            &mut body,
        )
        .map_err(|_| BAD)?;
    let file = [HEADER.as_slice(), &nonce, &body].concat();
    let sha256 = sha256(&file);
    let key_file = format!("DAEK1\n{sha256}\n{}\n", hex(&secret));
    Ok(Sealed {
        id,
        file,
        key_file,
        sha256,
        expires_unix_ms,
    })
}
/// Verify the file, optional trusted receipt, key, AEAD tag, schema and preview.
pub fn open(bytes: &[u8], ticket: &[u8], trusted_sha256: Option<&str>) -> Result<Package> {
    if bytes.len() < HEADER.len() + NONCE + TAG
        || bytes.len() > MAX_PACKAGE
        || !bytes.starts_with(HEADER)
        || ticket.len() > 160
    {
        return Err(BAD);
    }
    let ticket = std::str::from_utf8(ticket).map_err(|_| BAD)?;
    let mut lines = ticket.lines();
    if lines.next() != Some("DAEK1") {
        return Err(BAD);
    }
    let hash = lines.next().ok_or(BAD)?;
    let encoded = lines.next().ok_or(BAD)?;
    if lines.next().is_some()
        || !valid_hex(encoded, 64)
        || sha256(bytes) != hash
        || trusted_sha256.is_some_and(|s| s != hash)
    {
        return Err(BAD);
    }
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = u8::from_str_radix(&encoded[i * 2..i * 2 + 2], 16).map_err(|_| BAD)?;
    }
    let (nonce, body) = bytes[HEADER.len()..].split_at(NONCE);
    let mut body = body.to_vec();
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| BAD)?;
    let plaintext = key(&secret)?
        .open_in_place(nonce, aead::Aad::from(HEADER), &mut body)
        .map_err(|_| BAD)?;
    let package: Package = serde_json::from_slice(plaintext).map_err(|_| BAD)?;
    if package.version != 1
        || !valid_hex(&package.id, 32)
        || package.created_unix_ms == 0
        || package.expires_unix_ms
            != expiry(package.created_unix_ms, package.evidence.retention_days)?
        || package.preview_sha256 != package.evidence.fingerprint()?
    {
        return Err(BAD);
    }
    Ok(package)
}

#[cfg(test)]
mod tests;
