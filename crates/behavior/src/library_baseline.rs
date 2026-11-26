//! Bounded host-local expected-library learning and assessment.

use std::collections::HashMap;

use darkaegis_events::{
    FilePath, LibraryPathContext, LinuxLoadedLibraryMetadata, MemoryActivityEvent,
    MemoryActivityPlatformMetadata,
};
use serde::{Deserialize, Serialize};

/// Current schema version for one library-baseline assessment.
pub const LIBRARY_BASELINE_ASSESSMENT_SCHEMA_VERSION: u32 = 1;

/// Default maximum distinct library paths retained by one host-local baseline.
pub const DEFAULT_MAX_LIBRARY_BASELINE_PATHS: usize = 4_096;

/// Default maximum file identities retained for one library path.
pub const DEFAULT_MAX_LIBRARY_IDENTITIES_PER_PATH: usize = 8;

/// Default total byte budget for retained library paths.
pub const DEFAULT_MAX_LIBRARY_BASELINE_PATH_BYTES: usize = 4 * 1_024 * 1_024;

/// Default observations required before a baseline can be sealed.
pub const DEFAULT_MIN_LIBRARY_LEARNING_OBSERVATIONS: u64 = 100;

/// Default distinct paths required before a baseline can be sealed.
pub const DEFAULT_MIN_LIBRARY_LEARNING_PATHS: usize = 10;

/// Lifecycle phase of one host-local library baseline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryBaselinePhase {
    /// Eligible observations may update retained expected state.
    Learning,
    /// Retained expected state is immutable and observations are assessed only.
    Monitoring,
}

/// Whether retained learning state satisfies the configured minimums.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryBaselineMaturity {
    /// Too little accepted evidence exists to classify expectedness.
    Building,
    /// Configured observation and path minimums have been met.
    Ready,
}

/// Expectedness of one observed loaded-library identity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryExpectation {
    /// The event was used only to construct learning state.
    Learning,
    /// The exact path and available file identity were retained before sealing.
    Expected,
    /// The path or available file identity was absent from mature sealed state.
    Unexpected,
    /// Monitoring began without enough accepted learning evidence.
    InsufficientBaseline,
    /// A known path could not be bound to an exact file identity.
    Indeterminate,
}

/// Deterministic feature accompanying a library-baseline assessment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryBaselineFeature {
    /// The path was not retained during learning.
    PreviouslyUnseenPath,
    /// The path was known but its current file identity was not.
    FileIdentityChanged,
    /// The source did not supply an exact file identity.
    FileIdentityUnavailable,
    /// The mapped path is under `/tmp` or `/var/tmp`.
    TemporaryPath,
    /// The mapped path is under `/dev/shm`.
    SharedMemoryPath,
    /// The mapped path is under a conventional user home root.
    UserHomePath,
    /// The mapped path is outside explicitly classified library roots.
    OtherPath,
    /// Linux metadata identifies a non-root owner.
    NonRootOwner,
    /// Linux mode permits group writes.
    GroupWritable,
    /// Linux mode permits writes by other users.
    WorldWritable,
}

/// Result of attempting to retain a library observation during learning.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryBaselineLearningStatus {
    /// A new path or exact file identity was retained.
    Learned,
    /// The exact retained observation was seen again.
    AlreadyKnown,
    /// A configured path, identity, or byte limit rejected the observation.
    CapacityRejected,
}

/// Bounded lifecycle and capacity summary safe for local inspection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryBaselineSnapshot {
    /// Lifecycle phase of this baseline instance.
    pub phase: LibraryBaselinePhase,
    /// Whether configured learning minimums have been satisfied.
    pub maturity: LibraryBaselineMaturity,
    /// Maximum distinct paths this instance may retain.
    pub max_paths: usize,
    /// Maximum exact file identities retained for one path.
    pub max_identities_per_path: usize,
    /// Maximum encoded bytes consumed by all retained path keys.
    pub max_path_bytes: usize,
    /// Accepted observations required before sealing.
    pub minimum_learning_observations: u64,
    /// Distinct retained paths required before sealing.
    pub minimum_learning_paths: usize,
    /// Eligible observations presented during learning.
    pub learning_observations: u64,
    /// Learning observations incorporated into retained state.
    pub accepted_learning_observations: u64,
    /// Distinct retained paths.
    pub retained_paths: usize,
    /// Exact file identities retained across all paths.
    pub retained_identities: usize,
    /// Encoded bytes consumed by retained path keys.
    pub retained_path_bytes: usize,
    /// Learning observations rejected by a configured capacity bound.
    pub capacity_rejections: u64,
}

/// Host-local expectedness and anomaly features for one loaded-library event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryBaselineAssessment {
    /// Version controlling this assessment shape and semantics.
    pub schema_version: u32,
    /// Canonical memory-event identifier being assessed.
    pub event_id: String,
    /// Expectedness relative to this exact baseline instance.
    pub expectation: LibraryExpectation,
    /// Whether the path existed in retained state before this assessment.
    pub path_previously_observed: bool,
    /// Whether exact file identity comparison was available and matched.
    pub identity_previously_observed: Option<bool>,
    /// Independent deterministic features; expectedness does not erase them.
    pub features: Vec<LibraryBaselineFeature>,
    /// Learning action for this event; absent while monitoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_status: Option<LibraryBaselineLearningStatus>,
    /// Baseline state after processing this event.
    pub baseline: LibraryBaselineSnapshot,
}

/// Bounded in-memory expected-library state for one local host instance.
///
/// Learning never resumes after [`Self::seal`] without an explicit
/// [`Self::reset`]. Monitoring observations never mutate expected state. This
/// narrow component deliberately does not persist itself; persistent baseline
/// lifecycle remains a later storage milestone.
#[derive(Clone, Debug)]
pub struct LibraryBaseline {
    entries: HashMap<LibraryPathKey, LibraryPathState>,
    phase: LibraryBaselinePhase,
    max_paths: usize,
    max_identities_per_path: usize,
    max_path_bytes: usize,
    minimum_learning_observations: u64,
    minimum_learning_paths: usize,
    learning_observations: u64,
    accepted_learning_observations: u64,
    retained_identities: usize,
    retained_path_bytes: usize,
    capacity_rejections: u64,
}

impl Default for LibraryBaseline {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_LIBRARY_BASELINE_PATHS,
            DEFAULT_MAX_LIBRARY_IDENTITIES_PER_PATH,
            DEFAULT_MAX_LIBRARY_BASELINE_PATH_BYTES,
            DEFAULT_MIN_LIBRARY_LEARNING_OBSERVATIONS,
            DEFAULT_MIN_LIBRARY_LEARNING_PATHS,
        )
    }
}

impl LibraryBaseline {
    /// Creates an empty learning baseline with explicit non-zero bounds.
    pub fn with_limits(
        max_paths: usize,
        max_identities_per_path: usize,
        max_path_bytes: usize,
        minimum_learning_observations: u64,
        minimum_learning_paths: usize,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            phase: LibraryBaselinePhase::Learning,
            max_paths: max_paths.max(1),
            max_identities_per_path: max_identities_per_path.max(1),
            max_path_bytes: max_path_bytes.max(1),
            minimum_learning_observations: minimum_learning_observations.max(1),
            minimum_learning_paths: minimum_learning_paths.max(1),
            learning_observations: 0,
            accepted_learning_observations: 0,
            retained_identities: 0,
            retained_path_bytes: 0,
            capacity_rejections: 0,
        }
    }

    /// Observes one canonical loaded-library event.
    ///
    /// Non-library memory events return `None`. The caller remains responsible
    /// for selecting which host's events belong to this baseline instance.
    pub fn observe(&mut self, event: &MemoryActivityEvent) -> Option<LibraryBaselineAssessment> {
        let library = event.loaded_library.as_ref()?;
        let path = LibraryPathKey::from(&library.path);
        let metadata = linux_library_metadata(event);
        let identity = metadata.map(|file| LibraryFileIdentity {
            device_id: file.device_id,
            inode: file.inode,
        });
        let path_previously_observed = self.entries.contains_key(&path);
        let identity_previously_observed = identity.map(|identity| {
            self.entries
                .get(&path)
                .is_some_and(|state| state.identities.contains(&identity))
        });
        let features = assessment_features(
            library.path_context,
            path_previously_observed,
            identity_previously_observed,
            metadata,
        );

        let (expectation, learning_status) = match self.phase {
            LibraryBaselinePhase::Learning => {
                self.learning_observations = self.learning_observations.saturating_add(1);
                let status = self.learn(path, identity);
                (LibraryExpectation::Learning, Some(status))
            }
            LibraryBaselinePhase::Monitoring => (
                self.expectation(path_previously_observed, identity_previously_observed),
                None,
            ),
        };

        Some(LibraryBaselineAssessment {
            schema_version: LIBRARY_BASELINE_ASSESSMENT_SCHEMA_VERSION,
            event_id: event.event_id.clone(),
            expectation,
            path_previously_observed,
            identity_previously_observed,
            features,
            learning_status,
            baseline: self.snapshot(),
        })
    }

    /// Permanently seals this instance for monitoring when minimums are met.
    ///
    /// Returns `false` and leaves the instance learning when state is immature.
    pub fn seal(&mut self) -> bool {
        if self.maturity() != LibraryBaselineMaturity::Ready {
            return false;
        }
        self.phase = LibraryBaselinePhase::Monitoring;
        true
    }

    /// Explicitly discards all learned state and starts a new learning phase.
    pub fn reset(&mut self) {
        self.entries.clear();
        self.phase = LibraryBaselinePhase::Learning;
        self.learning_observations = 0;
        self.accepted_learning_observations = 0;
        self.retained_identities = 0;
        self.retained_path_bytes = 0;
        self.capacity_rejections = 0;
    }

    /// Returns bounded lifecycle and capacity state for local inspection.
    pub fn snapshot(&self) -> LibraryBaselineSnapshot {
        LibraryBaselineSnapshot {
            phase: self.phase,
            maturity: self.maturity(),
            max_paths: self.max_paths,
            max_identities_per_path: self.max_identities_per_path,
            max_path_bytes: self.max_path_bytes,
            minimum_learning_observations: self.minimum_learning_observations,
            minimum_learning_paths: self.minimum_learning_paths,
            learning_observations: self.learning_observations,
            accepted_learning_observations: self.accepted_learning_observations,
            retained_paths: self.entries.len(),
            retained_identities: self.retained_identities,
            retained_path_bytes: self.retained_path_bytes,
            capacity_rejections: self.capacity_rejections,
        }
    }

    fn maturity(&self) -> LibraryBaselineMaturity {
        if self.accepted_learning_observations >= self.minimum_learning_observations
            && self.entries.len() >= self.minimum_learning_paths
        {
            LibraryBaselineMaturity::Ready
        } else {
            LibraryBaselineMaturity::Building
        }
    }

    fn expectation(
        &self,
        path_previously_observed: bool,
        identity_previously_observed: Option<bool>,
    ) -> LibraryExpectation {
        if self.maturity() != LibraryBaselineMaturity::Ready {
            LibraryExpectation::InsufficientBaseline
        } else if !path_previously_observed {
            LibraryExpectation::Unexpected
        } else {
            match identity_previously_observed {
                Some(true) => LibraryExpectation::Expected,
                Some(false) => LibraryExpectation::Unexpected,
                None => LibraryExpectation::Indeterminate,
            }
        }
    }

    fn learn(
        &mut self,
        path: LibraryPathKey,
        identity: Option<LibraryFileIdentity>,
    ) -> LibraryBaselineLearningStatus {
        if let Some(state) = self.entries.get_mut(&path) {
            state.observations = state.observations.saturating_add(1);
            let status = match identity {
                Some(identity) if state.identities.contains(&identity) => {
                    LibraryBaselineLearningStatus::AlreadyKnown
                }
                Some(identity) if state.identities.len() < self.max_identities_per_path => {
                    state.identities.push(identity);
                    self.retained_identities = self.retained_identities.saturating_add(1);
                    LibraryBaselineLearningStatus::Learned
                }
                Some(_) => LibraryBaselineLearningStatus::CapacityRejected,
                None => LibraryBaselineLearningStatus::AlreadyKnown,
            };
            if status == LibraryBaselineLearningStatus::CapacityRejected {
                self.capacity_rejections = self.capacity_rejections.saturating_add(1);
            } else {
                self.accepted_learning_observations =
                    self.accepted_learning_observations.saturating_add(1);
            }
            return status;
        }

        let path_bytes = path.encoded_bytes();
        if self.entries.len() >= self.max_paths
            || self.retained_path_bytes.saturating_add(path_bytes) > self.max_path_bytes
        {
            self.capacity_rejections = self.capacity_rejections.saturating_add(1);
            return LibraryBaselineLearningStatus::CapacityRejected;
        }

        let identities = identity.into_iter().collect::<Vec<_>>();
        self.retained_identities = self.retained_identities.saturating_add(identities.len());
        self.retained_path_bytes = self.retained_path_bytes.saturating_add(path_bytes);
        self.entries.insert(
            path,
            LibraryPathState {
                identities,
                observations: 1,
            },
        );
        self.accepted_learning_observations = self.accepted_learning_observations.saturating_add(1);
        LibraryBaselineLearningStatus::Learned
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum LibraryPathKey {
    Unix(Vec<u8>),
    Windows(Vec<u16>),
}

impl LibraryPathKey {
    fn encoded_bytes(&self) -> usize {
        match self {
            Self::Unix(value) => value.len(),
            Self::Windows(value) => value.len().saturating_mul(2),
        }
    }
}

impl From<&FilePath> for LibraryPathKey {
    fn from(path: &FilePath) -> Self {
        match path {
            FilePath::UnixBytes { value, .. } => Self::Unix(value.clone()),
            FilePath::WindowsUtf16 { value, .. } => Self::Windows(value.clone()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LibraryFileIdentity {
    device_id: u64,
    inode: u64,
}

#[derive(Clone, Debug)]
struct LibraryPathState {
    identities: Vec<LibraryFileIdentity>,
    observations: u64,
}

fn linux_library_metadata(event: &MemoryActivityEvent) -> Option<LinuxLoadedLibraryMetadata> {
    match event.platform.as_ref() {
        Some(MemoryActivityPlatformMetadata::Linux(metadata)) => metadata.loaded_library,
        None | Some(_) => None,
    }
}

fn assessment_features(
    path_context: LibraryPathContext,
    path_previously_observed: bool,
    identity_previously_observed: Option<bool>,
    metadata: Option<LinuxLoadedLibraryMetadata>,
) -> Vec<LibraryBaselineFeature> {
    let mut features = Vec::new();
    if !path_previously_observed {
        features.push(LibraryBaselineFeature::PreviouslyUnseenPath);
    } else if identity_previously_observed == Some(false) {
        features.push(LibraryBaselineFeature::FileIdentityChanged);
    }
    if metadata.is_none() {
        features.push(LibraryBaselineFeature::FileIdentityUnavailable);
    }
    match path_context {
        LibraryPathContext::SystemLibrary => {}
        LibraryPathContext::Temporary => features.push(LibraryBaselineFeature::TemporaryPath),
        LibraryPathContext::SharedMemory => {
            features.push(LibraryBaselineFeature::SharedMemoryPath);
        }
        LibraryPathContext::UserHome => features.push(LibraryBaselineFeature::UserHomePath),
        LibraryPathContext::Other => features.push(LibraryBaselineFeature::OtherPath),
    }
    if let Some(metadata) = metadata {
        if metadata.owner_uid != 0 {
            features.push(LibraryBaselineFeature::NonRootOwner);
        }
        if metadata.mode & 0o020 != 0 {
            features.push(LibraryBaselineFeature::GroupWritable);
        }
        if metadata.mode & 0o002 != 0 {
            features.push(LibraryBaselineFeature::WorldWritable);
        }
    }
    features
}
