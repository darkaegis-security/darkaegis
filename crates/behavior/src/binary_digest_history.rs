//! Explicit, capacity-limited SHA-256 first-seen state; not connected to collection.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Version of the standalone local digest-history state.
pub const BINARY_DIGEST_HISTORY_STATE_SCHEMA_VERSION: u32 = 1;
/// Hard limit on distinct retained executable digests.
pub const MAX_BINARY_DIGEST_HISTORY_ENTRIES: usize = 4_096;
const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// Whether eligible observations can still enter digest history.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryDigestHistoryPhase {
    /// Eligible observations can establish or update first-seen time.
    Learning,
    /// The retained history is frozen; assessment never changes it.
    Monitoring,
}

/// Caller-provided learning policy. This type does not infer risk or trust.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryDigestAdmission {
    /// A verified, policy-eligible observation may be learned.
    Eligible,
    /// A high-risk observation must not normalize itself.
    HighRisk,
    /// Administrator policy excludes this observation.
    AdministrativelyExcluded,
}

/// Disposition of one explicit learning attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryDigestLearningStatus {
    /// A new digest and its first-seen time were retained.
    Learned,
    /// An already retained digest was observed again.
    Updated,
    /// Policy refused a high-risk observation.
    HighRiskRejected,
    /// Policy refused an administratively excluded observation.
    AdministrativelyExcluded,
    /// Learning a new digest would exceed the entry limit.
    CapacityRejected,
    /// Monitoring state cannot learn.
    Sealed,
}

/// Interpretation of one digest relative to sealed local history.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryDigestClass {
    /// The history is still learning, so seen-before is not yet meaningful.
    Learning,
    /// The digest was not admitted before monitoring began.
    PreviouslyUnseen,
    /// The digest was retained, and the observation follows first-seen time.
    Seen,
    /// The digest was retained, but this timestamp is not later than first-seen.
    ClockOrderUnavailable,
}

/// Read-only result of assessing one digest; no query-time learning occurs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryDigestAssessment {
    /// Availability and interpretation of the historical comparison.
    pub class: BinaryDigestClass,
    /// Whether the digest was retained before this time in admitted history;
    /// absent during learning or inconsistent wall-clock order.
    pub seen_before: Option<bool>,
    /// Earliest eligible observation, only for a retained digest.
    pub first_seen_unix_ns: Option<u64>,
    /// Whole seconds since first-seen; absent on unknown or non-later time.
    pub first_seen_age_seconds: Option<u64>,
}

/// Portable state suitable for a separately protected, opt-in local file.
///
/// It retains only digests and first-seen times, not paths, process IDs,
/// executable bytes, command lines, or individual observation records.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryDigestHistoryState {
    /// State compatibility version.
    pub schema_version: u32,
    /// Whether learning has been permanently frozen for this state.
    pub phase: BinaryDigestHistoryPhase,
    /// Configured distinct-digest limit.
    pub max_entries: usize,
    /// Eligible observations successfully admitted to learning.
    pub accepted_observations: u64,
    /// New digests rejected for lack of capacity.
    pub capacity_rejections: u64,
    /// Earliest eligible wall-clock observation for each lowercase SHA-256.
    #[serde(deserialize_with = "deserialize_unique_digest_map")]
    pub first_seen_by_sha256: BTreeMap<String, u64>,
}

/// In-memory state machine for explicitly verified digest observations.
///
/// The caller must independently prove an exact canonical exec-to-file match
/// before calling [`Self::learn`]. This type cannot establish that provenance.
#[derive(Clone, Debug)]
pub struct BinaryDigestHistory {
    state: BinaryDigestHistoryState,
}

impl BinaryDigestHistory {
    /// Creates empty, learning-only state with an explicit capacity.
    pub fn new(max_entries: usize) -> Result<Self, String> {
        validate_capacity(max_entries)?;
        Ok(Self {
            state: BinaryDigestHistoryState {
                schema_version: BINARY_DIGEST_HISTORY_STATE_SCHEMA_VERSION,
                phase: BinaryDigestHistoryPhase::Learning,
                max_entries,
                accepted_observations: 0,
                capacity_rejections: 0,
                first_seen_by_sha256: BTreeMap::new(),
            },
        })
    }

    /// Validates and restores one explicit local state document.
    pub fn from_state(
        state: BinaryDigestHistoryState,
        configured_max_entries: usize,
    ) -> Result<Self, String> {
        if state.schema_version != BINARY_DIGEST_HISTORY_STATE_SCHEMA_VERSION {
            return Err("unsupported binary digest history state schema".to_owned());
        }
        validate_capacity(state.max_entries)?;
        if state.max_entries != configured_max_entries {
            return Err("binary digest history capacity differs from configured policy".to_owned());
        }
        if state.first_seen_by_sha256.len() > state.max_entries
            || state.accepted_observations < state.first_seen_by_sha256.len() as u64
            || (state.first_seen_by_sha256.is_empty()
                && (state.accepted_observations != 0 || state.capacity_rejections != 0))
            || (state.phase == BinaryDigestHistoryPhase::Monitoring
                && state.first_seen_by_sha256.is_empty())
        {
            return Err("inconsistent binary digest history state".to_owned());
        }
        for (digest, first_seen) in &state.first_seen_by_sha256 {
            validate_digest(digest)?;
            validate_timestamp(*first_seen)?;
        }
        Ok(Self { state })
    }

    /// Returns a deterministic snapshot for separately protected persistence.
    pub fn state(&self) -> BinaryDigestHistoryState {
        self.state.clone()
    }

    /// Learns one explicitly admitted digest; never called by assessment.
    pub fn learn(
        &mut self,
        sha256_hex: &str,
        observed_unix_ns: u64,
        admission: BinaryDigestAdmission,
    ) -> Result<BinaryDigestLearningStatus, String> {
        validate_digest(sha256_hex)?;
        validate_timestamp(observed_unix_ns)?;
        if self.state.phase == BinaryDigestHistoryPhase::Monitoring {
            return Ok(BinaryDigestLearningStatus::Sealed);
        }
        match admission {
            BinaryDigestAdmission::HighRisk => {
                return Ok(BinaryDigestLearningStatus::HighRiskRejected);
            }
            BinaryDigestAdmission::AdministrativelyExcluded => {
                return Ok(BinaryDigestLearningStatus::AdministrativelyExcluded);
            }
            BinaryDigestAdmission::Eligible => {}
        }
        if let Some(first_seen) = self.state.first_seen_by_sha256.get_mut(sha256_hex) {
            *first_seen = (*first_seen).min(observed_unix_ns);
            self.state.accepted_observations = self.state.accepted_observations.saturating_add(1);
            return Ok(BinaryDigestLearningStatus::Updated);
        }
        if self.state.first_seen_by_sha256.len() >= self.state.max_entries {
            self.state.capacity_rejections = self.state.capacity_rejections.saturating_add(1);
            return Ok(BinaryDigestLearningStatus::CapacityRejected);
        }
        self.state
            .first_seen_by_sha256
            .insert(sha256_hex.to_owned(), observed_unix_ns);
        self.state.accepted_observations = self.state.accepted_observations.saturating_add(1);
        Ok(BinaryDigestLearningStatus::Learned)
    }

    /// Freezes a nonempty history; no later observation can enter it.
    pub fn seal(&mut self) -> bool {
        if self.state.phase == BinaryDigestHistoryPhase::Monitoring
            || self.state.first_seen_by_sha256.is_empty()
        {
            return false;
        }
        self.state.phase = BinaryDigestHistoryPhase::Monitoring;
        true
    }

    /// Assesses without mutation, including for previously unseen digests.
    pub fn assess(
        &self,
        sha256_hex: &str,
        observed_unix_ns: u64,
    ) -> Result<BinaryDigestAssessment, String> {
        validate_digest(sha256_hex)?;
        validate_timestamp(observed_unix_ns)?;
        if self.state.phase == BinaryDigestHistoryPhase::Learning {
            return Ok(BinaryDigestAssessment {
                class: BinaryDigestClass::Learning,
                seen_before: None,
                first_seen_unix_ns: None,
                first_seen_age_seconds: None,
            });
        }
        let Some(first_seen) = self.state.first_seen_by_sha256.get(sha256_hex).copied() else {
            return Ok(BinaryDigestAssessment {
                class: BinaryDigestClass::PreviouslyUnseen,
                seen_before: Some(false),
                first_seen_unix_ns: None,
                first_seen_age_seconds: None,
            });
        };
        let age_ns = observed_unix_ns
            .checked_sub(first_seen)
            .filter(|age| *age != 0);
        Ok(BinaryDigestAssessment {
            class: if age_ns.is_some() {
                BinaryDigestClass::Seen
            } else {
                BinaryDigestClass::ClockOrderUnavailable
            },
            seen_before: age_ns.map(|_| true),
            first_seen_unix_ns: Some(first_seen),
            first_seen_age_seconds: age_ns.map(|age| age / NANOSECONDS_PER_SECOND),
        })
    }
}

fn validate_capacity(max_entries: usize) -> Result<(), String> {
    if (1..=MAX_BINARY_DIGEST_HISTORY_ENTRIES).contains(&max_entries) {
        Ok(())
    } else {
        Err("binary digest history capacity is outside the supported range".to_owned())
    }
}

fn validate_digest(digest: &str) -> Result<(), String> {
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err("binary digest must be a 64-character lowercase SHA-256 hex value".to_owned())
    }
}

fn validate_timestamp(observed_unix_ns: u64) -> Result<(), String> {
    if observed_unix_ns == 0 {
        Err("binary digest observation needs a nonzero Unix timestamp".to_owned())
    } else {
        Ok(())
    }
}

fn deserialize_unique_digest_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniqueDigestMap;

    impl<'de> Visitor<'de> for UniqueDigestMap {
        type Value = BTreeMap<String, u64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a capacity-limited map of distinct SHA-256 digests")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut entries = BTreeMap::new();
            while let Some((digest, first_seen)) = map.next_entry::<String, u64>()? {
                if entries.len() >= MAX_BINARY_DIGEST_HISTORY_ENTRIES {
                    return Err(serde::de::Error::custom(
                        "binary digest map exceeds hard limit",
                    ));
                }
                if entries.insert(digest, first_seen).is_some() {
                    return Err(serde::de::Error::custom("duplicate binary digest entry"));
                }
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(UniqueDigestMap)
}
