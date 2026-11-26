//! Bounded host-local execution-frequency learning and assessment.

use std::collections::HashMap;
use std::error::Error;
use std::fmt::{self, Display};

use darkaegis_events::{
    FileActivityEvent, FilePath, FilePathKind, NetworkConnectEvent, NetworkConnectionOutcome,
    NetworkDirection, NetworkEndpoint, NetworkTransportProtocol, ProcessExecEvent,
};
use serde::{Deserialize, Serialize};

/// Current schema version for one host-baseline execution assessment.
pub const HOST_BASELINE_ASSESSMENT_SCHEMA_VERSION: u32 = 3;

/// Current schema version for one persisted host-baseline state document.
pub const HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 6;

const LEGACY_HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 1;
const DECAY_HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 2;
const MAINTENANCE_HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 3;
const NETWORK_HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 4;
const FILE_HOST_BASELINE_STATE_SCHEMA_VERSION: u32 = 5;

const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// Default maximum distinct keys retained in each frequency dimension.
pub const DEFAULT_MAX_HOST_BASELINE_ENTRIES_PER_DIMENSION: usize = 4_096;

/// Default combined byte budget for all retained frequency keys.
pub const DEFAULT_MAX_HOST_BASELINE_KEY_BYTES: usize = 16 * 1_024 * 1_024;

/// Default accepted observations required before sealing is allowed.
pub const DEFAULT_MIN_HOST_BASELINE_LEARNING_OBSERVATIONS: u64 = 1_000;

/// Default distinct process commands required before sealing is allowed.
pub const DEFAULT_MIN_HOST_BASELINE_PROCESS_COMMANDS: usize = 10;

/// Default observations required for a retained key to be called common.
pub const DEFAULT_HOST_BASELINE_COMMON_OBSERVATIONS: u64 = 5;

/// Default entries returned by one local baseline inspection request.
pub const DEFAULT_HOST_BASELINE_INSPECTION_ENTRIES: usize = 16;

/// Hard entry limit for one local baseline inspection response.
pub const MAX_HOST_BASELINE_INSPECTION_ENTRIES: usize = 64;

/// Raw key-byte limit for one local baseline inspection response.
pub const MAX_HOST_BASELINE_INSPECTION_KEY_BYTES: usize = 24 * 1_024;

/// One execution-frequency dimension available for local inspection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineDimension {
    /// Process command frequency.
    Process,
    /// Executable path frequency.
    ExecutablePath,
    /// Exact parent-command to child-command frequency.
    ParentChild,
    /// Exact user-ID to process-command frequency.
    UserProcess,
    /// Exact process command to outbound transport/destination frequency.
    ProcessDestination,
    /// Numeric outbound destination-address frequency.
    DestinationIp,
    /// Outbound transport-protocol and destination-port frequency.
    DestinationPort,
    /// Exact process command to lossless canonical file path frequency.
    ProcessFilePath,
}

/// One retained frequency key returned through bounded local inspection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineInspectionEntry {
    /// Ordered key components for the selected dimension.
    pub components: Vec<String>,
    /// Accepted learning observations retained for this exact key.
    pub observations: u64,
}

/// Deterministic, bounded page of retained baseline frequencies.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineInspection {
    /// Frequency dimension represented by this page.
    pub dimension: HostBaselineDimension,
    /// Requested sorted-entry offset.
    pub offset: usize,
    /// Total retained entries in this dimension.
    pub total_entries: usize,
    /// Next sorted-entry offset, absent on the final page.
    pub next_offset: Option<usize>,
    /// Raw UTF-8 bytes occupied by key components in this page.
    pub returned_key_bytes: usize,
    /// Retained entries sorted lexicographically by exact components.
    pub entries: Vec<HostBaselineInspectionEntry>,
    /// Baseline lifecycle state at inspection time.
    pub baseline: HostBaselineSnapshot,
}

/// Lifecycle phase of one host-local execution baseline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselinePhase {
    /// Eligible observations may update retained state.
    Learning,
    /// Retained state is immutable and observations are assessed only.
    Monitoring,
}

/// Whether retained state satisfies the configured learning minimums.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineMaturity {
    /// The baseline does not yet have enough accepted evidence.
    Building,
    /// The configured observation and distinct-process minimums are met.
    Ready,
}

/// Caller-supplied decision controlling whether an observation may be learned.
///
/// The baseline deliberately does not infer risk itself. The detection pipeline
/// must make this decision before committing an observation so behavior already
/// assessed as high risk cannot silently normalize itself.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineInputDisposition {
    /// The observation is eligible to update learning state.
    Eligible,
    /// A deterministic high-risk decision prevents automatic learning.
    HighRisk,
    /// Administrator policy excludes this observation from learning.
    AdministrativelyExcluded,
    /// An explicit exact-path maintenance window authorizes this observation.
    MaintenanceApproved,
    /// An exact-path maintenance candidate was rejected as high risk.
    MaintenanceHighRisk,
    /// Administrator policy rejected an exact-path maintenance candidate.
    MaintenanceAdministrativelyExcluded,
}

/// Result of attempting to learn one execution observation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineLearningStatus {
    /// At least one new bounded frequency key was retained.
    Learned,
    /// Existing retained frequency keys were incremented.
    Updated,
    /// The observation was rejected because it was already assessed as high risk.
    HighRiskRejected,
    /// Administrator policy excluded the observation.
    AdministrativelyExcluded,
    /// A built-in eligibility policy excluded the observation.
    PolicyExcluded,
    /// Learning the complete observation would exceed a configured bound.
    CapacityRejected,
    /// Exact process-generation command context was unavailable.
    ContextUnavailable,
    /// A maintenance window admitted at least one new bounded frequency key.
    MaintenanceLearned,
    /// A maintenance window incremented only already-retained frequency keys.
    MaintenanceUpdated,
    /// Maintenance admission would exceed a configured bound.
    MaintenanceCapacityRejected,
}

/// Frequency classification relative to the sealed host baseline.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineFrequencyClass {
    /// This dimension was unavailable in the canonical/contextual input.
    Unavailable,
    /// The exact key was not retained during learning.
    PreviouslyUnseen,
    /// The key was retained but did not meet the common-frequency threshold.
    Rare,
    /// The key met the configured common-frequency threshold.
    Common,
}

/// Overall interpretation of one execution relative to baseline lifecycle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBaselineExpectation {
    /// The observation was assessed while the baseline was learning.
    Learning,
    /// Monitoring was requested before learning minimums were met.
    InsufficientBaseline,
    /// At least one available key was absent from the sealed baseline.
    PreviouslyUnseen,
    /// All available keys were known, but at least one was below the common threshold.
    Rare,
    /// Every available key met the configured common threshold.
    Common,
}

/// Frequency evidence for one baseline dimension.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineFrequencyAssessment {
    /// Classification relative to state retained before this observation.
    pub class: HostBaselineFrequencyClass,
    /// Prior accepted observations for the exact key.
    pub observations: u64,
    /// Accepted baseline observations in this dimension.
    pub dimension_observations: u64,
    /// Rarity from 0 to 10,000 basis points, or absent when unavailable.
    ///
    /// A seen key uses `(dimension_total - key_count) / dimension_total`;
    /// an unseen key is 10,000. Integer division rounds down deterministically.
    pub rarity_basis_points: Option<u16>,
}

/// Bounded lifecycle and capacity state safe for local inspection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineSnapshot {
    /// Current lifecycle phase.
    pub phase: HostBaselinePhase,
    /// Whether configured learning minimums are satisfied.
    pub maturity: HostBaselineMaturity,
    /// Maximum retained keys in each frequency dimension.
    pub max_entries_per_dimension: usize,
    /// Combined byte budget for all retained keys.
    pub max_key_bytes: usize,
    /// Minimum accepted executions required before sealing.
    pub minimum_learning_observations: u64,
    /// Minimum distinct process commands required before sealing.
    pub minimum_process_commands: usize,
    /// Count at which a retained key is classified as common.
    pub common_observation_threshold: u64,
    /// Configured count half-life, absent when decay is disabled.
    pub decay_half_life_seconds: Option<u64>,
    /// Canonical wall-clock anchor used for lazy deterministic decay.
    pub decay_anchor_unix_ns: Option<u64>,
    /// Complete half-life intervals applied since the current baseline began.
    pub decay_cycles_applied: u64,
    /// Frequency keys removed after their decayed count reached zero.
    pub decayed_entries_removed: u64,
    /// Monitoring observations that refreshed at least one already-known key.
    pub monitoring_refreshes: u64,
    /// All observations presented while learning, including rejected ones.
    pub learning_observations: u64,
    /// Eligible observations atomically incorporated into all available dimensions.
    pub accepted_learning_observations: u64,
    /// Accepted observations containing an executable path.
    pub executable_path_observations: u64,
    /// Accepted observations with an exact parent command supplied by context.
    pub parent_child_observations: u64,
    /// Whether outbound numeric-destination learning is active.
    pub network_activity_enabled: bool,
    /// Outbound network observations presented while learning, including policy exclusions.
    pub network_learning_observations: u64,
    /// Network observations atomically incorporated into all available dimensions.
    pub accepted_network_learning_observations: u64,
    /// Whether process-to-file-path learning is active.
    pub file_activity_enabled: bool,
    /// Filesystem observations presented while learning, including rejected ones.
    pub file_learning_observations: u64,
    /// Filesystem observations incorporated into the process-to-path dimension.
    pub accepted_file_learning_observations: u64,
    /// Decayed observations currently retained in the process dimension.
    pub retained_process_observations: u64,
    /// Decayed observations currently retained in the executable-path dimension.
    pub retained_executable_path_observations: u64,
    /// Decayed observations currently retained in the parent-child dimension.
    pub retained_parent_child_observations: u64,
    /// Decayed observations currently retained in the user-process dimension.
    pub retained_user_process_observations: u64,
    /// Decayed observations retained in the process-to-destination dimension.
    pub retained_process_destination_observations: u64,
    /// Decayed observations retained in the destination-address dimension.
    pub retained_destination_ip_observations: u64,
    /// Decayed observations retained in the destination-port dimension.
    pub retained_destination_port_observations: u64,
    /// Decayed observations retained in the process-to-file-path dimension.
    pub retained_process_file_path_observations: u64,
    /// Distinct retained process-command keys.
    pub retained_processes: usize,
    /// Distinct retained executable-path keys.
    pub retained_executable_paths: usize,
    /// Distinct retained parent-to-child relationship keys.
    pub retained_parent_child_relationships: usize,
    /// Distinct retained user-to-process relationship keys.
    pub retained_user_process_relationships: usize,
    /// Distinct retained process-to-destination relationships.
    pub retained_process_destination_relationships: usize,
    /// Distinct retained numeric destination addresses.
    pub retained_destination_ips: usize,
    /// Distinct retained transport/destination-port relationships.
    pub retained_destination_ports: usize,
    /// Distinct retained process-to-file-path relationships.
    pub retained_process_file_path_relationships: usize,
    /// Combined encoded bytes consumed by retained keys.
    pub retained_key_bytes: usize,
    /// High-risk observations intentionally withheld from learning.
    pub high_risk_rejections: u64,
    /// Administratively excluded observations withheld from learning.
    pub administrative_exclusions: u64,
    /// Eligible observations rejected atomically by a capacity bound.
    pub capacity_rejections: u64,
    /// Outbound failed results withheld from network learning by policy.
    pub network_policy_exclusions: u64,
    /// Network observations rejected atomically by a capacity bound.
    pub network_capacity_rejections: u64,
    /// High-risk filesystem observations withheld from learning.
    pub file_high_risk_rejections: u64,
    /// Administratively excluded filesystem observations withheld from learning.
    pub file_administrative_exclusions: u64,
    /// Filesystem observations lacking exact process-command context.
    pub file_context_unavailable: u64,
    /// Filesystem observations rejected by a capacity bound.
    pub file_capacity_rejections: u64,
    /// Monitoring observations admitted by explicit exact-path maintenance policy.
    pub maintenance_admissions: u64,
    /// Maintenance observations rejected atomically by a capacity bound.
    pub maintenance_capacity_rejections: u64,
}

/// Host-local frequency assessment for one canonical process execution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineAssessment {
    /// Version controlling this assessment's shape and semantics.
    pub schema_version: u32,
    /// Canonical execution-event identifier being assessed.
    pub event_id: String,
    /// Overall interpretation relative to baseline lifecycle and all available keys.
    pub expectation: HostBaselineExpectation,
    /// Process-command frequency. This is not a full executable identity.
    pub process_frequency: HostBaselineFrequencyAssessment,
    /// Executable-path frequency when the canonical event contains a path.
    pub executable_path_frequency: HostBaselineFrequencyAssessment,
    /// Exact parent-command to child-command frequency when context supplies the parent command.
    pub parent_child_frequency: HostBaselineFrequencyAssessment,
    /// Exact user-ID to process-command frequency.
    pub user_process_frequency: HostBaselineFrequencyAssessment,
    /// Baseline mutation action for this event; absent when state was unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_status: Option<HostBaselineLearningStatus>,
    /// Complete half-life intervals applied before this assessment.
    pub decay_cycles_applied: u64,
    /// Whether this eligible monitoring observation refreshed a known key.
    pub monitoring_refreshed: bool,
    /// Baseline state after processing this event.
    pub baseline: HostBaselineSnapshot,
}

/// Host-local frequency assessment for one canonical outbound network event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostNetworkBaselineAssessment {
    /// Version controlling this assessment's shape and semantics.
    pub schema_version: u32,
    /// Canonical network-event identifier being assessed.
    pub event_id: String,
    /// Overall interpretation relative to baseline lifecycle and available keys.
    pub expectation: HostBaselineExpectation,
    /// Exact process-command to protocol/destination frequency when command context is exact.
    pub process_destination_frequency: HostBaselineFrequencyAssessment,
    /// Numeric destination-address frequency.
    pub destination_ip_frequency: HostBaselineFrequencyAssessment,
    /// Transport-protocol and destination-port frequency.
    pub destination_port_frequency: HostBaselineFrequencyAssessment,
    /// Baseline mutation action for this event; absent when monitoring state was unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_status: Option<HostBaselineLearningStatus>,
    /// Complete half-life intervals applied before this assessment.
    pub decay_cycles_applied: u64,
    /// Whether this eligible monitoring observation refreshed a known key.
    pub monitoring_refreshed: bool,
    /// Baseline state after processing this event.
    pub baseline: HostBaselineSnapshot,
}

/// Host-local frequency assessment for one canonical filesystem event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostFileBaselineAssessment {
    /// Version controlling this assessment's shape and semantics.
    pub schema_version: u32,
    /// Canonical filesystem-event identifier being assessed.
    pub event_id: String,
    /// Overall interpretation relative to baseline lifecycle and available keys.
    pub expectation: HostBaselineExpectation,
    /// Exact process-command to lossless canonical path frequency.
    pub process_file_path_frequency: HostBaselineFrequencyAssessment,
    /// Baseline mutation action for this event; absent when monitoring state was unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_status: Option<HostBaselineLearningStatus>,
    /// Complete half-life intervals applied before this assessment.
    pub decay_cycles_applied: u64,
    /// Whether this eligible monitoring observation refreshed a known key.
    pub monitoring_refreshed: bool,
    /// Baseline state after processing this event.
    pub baseline: HostBaselineSnapshot,
}

/// Versioned, bounded host-baseline state suitable for protected local storage.
///
/// Fields remain private so callers cannot construct state without passing the
/// validation performed by [`HostBaseline::from_state`]. Serialization retains
/// exact frequency keys and counters, but no command arguments, file contents,
/// network payloads, or other data outside the baseline's existing boundary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineState {
    schema_version: u32,
    phase: HostBaselinePhase,
    max_entries_per_dimension: usize,
    max_key_bytes: usize,
    minimum_learning_observations: u64,
    minimum_process_commands: usize,
    common_observation_threshold: u64,
    #[serde(default)]
    executable_path_history_enabled: bool,
    #[serde(default)]
    decay_half_life_seconds: Option<u64>,
    #[serde(default)]
    decay_anchor_unix_ns: Option<u64>,
    #[serde(default)]
    decay_cycles_applied: u64,
    #[serde(default)]
    decayed_entries_removed: u64,
    #[serde(default)]
    monitoring_refreshes: u64,
    #[serde(default)]
    sealed_process_commands: Option<usize>,
    learning_observations: u64,
    accepted_learning_observations: u64,
    executable_path_observations: u64,
    parent_child_observations: u64,
    #[serde(default)]
    network_activity_enabled: bool,
    #[serde(default)]
    network_learning_observations: u64,
    #[serde(default)]
    accepted_network_learning_observations: u64,
    #[serde(default)]
    file_activity_enabled: bool,
    #[serde(default)]
    file_learning_observations: u64,
    #[serde(default)]
    accepted_file_learning_observations: u64,
    #[serde(default)]
    retained_process_observations: u64,
    #[serde(default)]
    retained_executable_path_observations: u64,
    #[serde(default)]
    retained_parent_child_observations: u64,
    #[serde(default)]
    retained_user_process_observations: u64,
    #[serde(default)]
    retained_process_destination_observations: u64,
    #[serde(default)]
    retained_destination_ip_observations: u64,
    #[serde(default)]
    retained_destination_port_observations: u64,
    #[serde(default)]
    retained_process_file_path_observations: u64,
    high_risk_rejections: u64,
    administrative_exclusions: u64,
    capacity_rejections: u64,
    #[serde(default)]
    network_policy_exclusions: u64,
    #[serde(default)]
    network_capacity_rejections: u64,
    #[serde(default)]
    file_high_risk_rejections: u64,
    #[serde(default)]
    file_administrative_exclusions: u64,
    #[serde(default)]
    file_context_unavailable: u64,
    #[serde(default)]
    file_capacity_rejections: u64,
    #[serde(default)]
    maintenance_admissions: u64,
    #[serde(default)]
    maintenance_capacity_rejections: u64,
    process_frequency: Vec<OneKeyFrequencyState>,
    executable_path_frequency: Vec<OneKeyFrequencyState>,
    parent_child_frequency: Vec<TwoKeyFrequencyState>,
    user_process_frequency: Vec<TwoKeyFrequencyState>,
    #[serde(default)]
    process_destination_frequency: Vec<TwoKeyFrequencyState>,
    #[serde(default)]
    destination_ip_frequency: Vec<OneKeyFrequencyState>,
    #[serde(default)]
    destination_port_frequency: Vec<TwoKeyFrequencyState>,
    #[serde(default)]
    process_file_path_frequency: Vec<TwoKeyFrequencyState>,
}

impl HostBaselineState {
    /// Schema version encoded by this state document.
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Whether broad executable-path learning was explicitly enabled.
    pub const fn executable_path_history_enabled(&self) -> bool {
        self.executable_path_history_enabled
    }

    /// Whether the persisted state was created with network dimensions active.
    pub const fn network_activity_enabled(&self) -> bool {
        self.network_activity_enabled
    }

    /// Whether the persisted state was created with file-activity dimensions active.
    pub const fn file_activity_enabled(&self) -> bool {
        self.file_activity_enabled
    }

    fn is_empty_learning_state(&self) -> bool {
        self.phase == HostBaselinePhase::Learning
            && self.sealed_process_commands.is_none()
            && self.learning_observations == 0
            && self.accepted_learning_observations == 0
            && self.executable_path_observations == 0
            && self.parent_child_observations == 0
            && self.decay_anchor_unix_ns.is_none()
            && self.decay_cycles_applied == 0
            && self.decayed_entries_removed == 0
            && self.monitoring_refreshes == 0
            && self.network_learning_observations == 0
            && self.accepted_network_learning_observations == 0
            && self.file_learning_observations == 0
            && self.accepted_file_learning_observations == 0
            && self.retained_process_observations == 0
            && self.retained_executable_path_observations == 0
            && self.retained_parent_child_observations == 0
            && self.retained_user_process_observations == 0
            && self.retained_process_destination_observations == 0
            && self.retained_destination_ip_observations == 0
            && self.retained_destination_port_observations == 0
            && self.retained_process_file_path_observations == 0
            && self.high_risk_rejections == 0
            && self.administrative_exclusions == 0
            && self.capacity_rejections == 0
            && self.network_policy_exclusions == 0
            && self.network_capacity_rejections == 0
            && self.file_high_risk_rejections == 0
            && self.file_administrative_exclusions == 0
            && self.file_context_unavailable == 0
            && self.file_capacity_rejections == 0
            && self.maintenance_admissions == 0
            && self.maintenance_capacity_rejections == 0
            && self.process_frequency.is_empty()
            && self.executable_path_frequency.is_empty()
            && self.parent_child_frequency.is_empty()
            && self.user_process_frequency.is_empty()
            && self.process_destination_frequency.is_empty()
            && self.destination_ip_frequency.is_empty()
            && self.destination_port_frequency.is_empty()
            && self.process_file_path_frequency.is_empty()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct OneKeyFrequencyState {
    key: String,
    observations: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TwoKeyFrequencyState {
    first: String,
    second: String,
    observations: u64,
}

/// Validation failure for a persisted host-baseline state document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostBaselineStateError {
    message: String,
}

impl HostBaselineStateError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Display for HostBaselineStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for HostBaselineStateError {}

/// Bounded in-memory execution and outbound-network frequency state for one local host.
///
/// Frequency assessment always uses state from before the current observation.
/// Learning then updates all available dimensions atomically or none of them.
/// Monitoring is immutable unless the separately configured decay policy is
/// active. Decay may halve retained counts and refresh already-known keys, but
/// never admits a previously unseen key. Network frequency collection remains
/// separately opt-in; file frequencies remain outside this component.
/// Persistence callers must use the versioned state methods and a protected
/// local storage implementation.
#[derive(Clone, Debug)]
pub struct HostBaseline {
    process_frequency: HashMap<String, u64>,
    executable_path_frequency: HashMap<String, u64>,
    parent_child_frequency: HashMap<(String, String), u64>,
    user_process_frequency: HashMap<(String, String), u64>,
    process_destination_frequency: HashMap<(String, String), u64>,
    destination_ip_frequency: HashMap<String, u64>,
    destination_port_frequency: HashMap<(String, String), u64>,
    process_file_path_frequency: HashMap<(String, String), u64>,
    phase: HostBaselinePhase,
    max_entries_per_dimension: usize,
    max_key_bytes: usize,
    minimum_learning_observations: u64,
    minimum_process_commands: usize,
    common_observation_threshold: u64,
    executable_path_history_enabled: bool,
    network_activity_enabled: bool,
    file_activity_enabled: bool,
    decay_half_life_seconds: Option<u64>,
    decay_anchor_unix_ns: Option<u64>,
    decay_cycles_applied: u64,
    decayed_entries_removed: u64,
    monitoring_refreshes: u64,
    sealed_process_commands: Option<usize>,
    learning_observations: u64,
    accepted_learning_observations: u64,
    executable_path_observations: u64,
    parent_child_observations: u64,
    network_learning_observations: u64,
    accepted_network_learning_observations: u64,
    file_learning_observations: u64,
    accepted_file_learning_observations: u64,
    retained_process_observations: u64,
    retained_executable_path_observations: u64,
    retained_parent_child_observations: u64,
    retained_user_process_observations: u64,
    retained_process_destination_observations: u64,
    retained_destination_ip_observations: u64,
    retained_destination_port_observations: u64,
    retained_process_file_path_observations: u64,
    retained_key_bytes: usize,
    high_risk_rejections: u64,
    administrative_exclusions: u64,
    capacity_rejections: u64,
    network_policy_exclusions: u64,
    network_capacity_rejections: u64,
    file_high_risk_rejections: u64,
    file_administrative_exclusions: u64,
    file_context_unavailable: u64,
    file_capacity_rejections: u64,
    maintenance_admissions: u64,
    maintenance_capacity_rejections: u64,
}

impl Default for HostBaseline {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_HOST_BASELINE_ENTRIES_PER_DIMENSION,
            DEFAULT_MAX_HOST_BASELINE_KEY_BYTES,
            DEFAULT_MIN_HOST_BASELINE_LEARNING_OBSERVATIONS,
            DEFAULT_MIN_HOST_BASELINE_PROCESS_COMMANDS,
            DEFAULT_HOST_BASELINE_COMMON_OBSERVATIONS,
        )
    }
}

impl HostBaseline {
    /// Creates an empty learning baseline with explicit non-zero bounds.
    pub fn with_limits(
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
    ) -> Self {
        Self::with_decay_half_life(
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            None,
        )
    }

    /// Creates an empty learning baseline with optional count half-life decay.
    pub fn with_decay_half_life(
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
    ) -> Self {
        Self::with_network_and_decay(
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            decay_half_life_seconds,
            false,
        )
    }

    /// Creates an empty learning baseline with optional outbound-network dimensions.
    pub fn with_network_and_decay(
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
        network_activity_enabled: bool,
    ) -> Self {
        Self::with_activity_and_decay(
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            decay_half_life_seconds,
            network_activity_enabled,
            false,
        )
    }

    /// Creates an empty learning baseline with optional network and file dimensions.
    #[allow(clippy::too_many_arguments)]
    pub fn with_activity_and_decay(
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
        network_activity_enabled: bool,
        file_activity_enabled: bool,
    ) -> Self {
        let max_entries_per_dimension = max_entries_per_dimension.max(1);
        Self {
            process_frequency: HashMap::new(),
            executable_path_frequency: HashMap::new(),
            parent_child_frequency: HashMap::new(),
            user_process_frequency: HashMap::new(),
            process_destination_frequency: HashMap::new(),
            destination_ip_frequency: HashMap::new(),
            destination_port_frequency: HashMap::new(),
            process_file_path_frequency: HashMap::new(),
            phase: HostBaselinePhase::Learning,
            max_entries_per_dimension,
            max_key_bytes: max_key_bytes.max(1),
            minimum_learning_observations: minimum_learning_observations.max(1),
            minimum_process_commands: minimum_process_commands
                .max(1)
                .min(max_entries_per_dimension),
            common_observation_threshold: common_observation_threshold.max(1),
            executable_path_history_enabled: false,
            network_activity_enabled,
            file_activity_enabled,
            decay_half_life_seconds: decay_half_life_seconds.map(|seconds| seconds.max(1)),
            decay_anchor_unix_ns: None,
            decay_cycles_applied: 0,
            decayed_entries_removed: 0,
            monitoring_refreshes: 0,
            sealed_process_commands: None,
            learning_observations: 0,
            accepted_learning_observations: 0,
            executable_path_observations: 0,
            parent_child_observations: 0,
            network_learning_observations: 0,
            accepted_network_learning_observations: 0,
            file_learning_observations: 0,
            accepted_file_learning_observations: 0,
            retained_process_observations: 0,
            retained_executable_path_observations: 0,
            retained_parent_child_observations: 0,
            retained_user_process_observations: 0,
            retained_process_destination_observations: 0,
            retained_destination_ip_observations: 0,
            retained_destination_port_observations: 0,
            retained_process_file_path_observations: 0,
            retained_key_bytes: 0,
            high_risk_rejections: 0,
            administrative_exclusions: 0,
            capacity_rejections: 0,
            network_policy_exclusions: 0,
            network_capacity_rejections: 0,
            file_high_risk_rejections: 0,
            file_administrative_exclusions: 0,
            file_context_unavailable: 0,
            file_capacity_rejections: 0,
            maintenance_admissions: 0,
            maintenance_capacity_rejections: 0,
        }
    }

    /// Returns a deterministic versioned copy of the complete retained state.
    pub fn state(&self) -> HostBaselineState {
        let mut process_frequency = self
            .process_frequency
            .iter()
            .map(|(key, observations)| OneKeyFrequencyState {
                key: key.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        process_frequency.sort_unstable_by(|left, right| left.key.cmp(&right.key));

        let mut executable_path_frequency = self
            .executable_path_frequency
            .iter()
            .map(|(key, observations)| OneKeyFrequencyState {
                key: key.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        executable_path_frequency.sort_unstable_by(|left, right| left.key.cmp(&right.key));

        let mut parent_child_frequency = self
            .parent_child_frequency
            .iter()
            .map(|((first, second), observations)| TwoKeyFrequencyState {
                first: first.clone(),
                second: second.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        parent_child_frequency.sort_unstable_by(|left, right| {
            (&left.first, &left.second).cmp(&(&right.first, &right.second))
        });

        let mut user_process_frequency = self
            .user_process_frequency
            .iter()
            .map(|((first, second), observations)| TwoKeyFrequencyState {
                first: first.clone(),
                second: second.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        user_process_frequency.sort_unstable_by(|left, right| {
            (&left.first, &left.second).cmp(&(&right.first, &right.second))
        });

        let mut process_destination_frequency = self
            .process_destination_frequency
            .iter()
            .map(|((first, second), observations)| TwoKeyFrequencyState {
                first: first.clone(),
                second: second.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        process_destination_frequency.sort_unstable_by(|left, right| {
            (&left.first, &left.second).cmp(&(&right.first, &right.second))
        });

        let mut destination_ip_frequency = self
            .destination_ip_frequency
            .iter()
            .map(|(key, observations)| OneKeyFrequencyState {
                key: key.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        destination_ip_frequency.sort_unstable_by(|left, right| left.key.cmp(&right.key));

        let mut destination_port_frequency = self
            .destination_port_frequency
            .iter()
            .map(|((first, second), observations)| TwoKeyFrequencyState {
                first: first.clone(),
                second: second.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        destination_port_frequency.sort_unstable_by(|left, right| {
            (&left.first, &left.second).cmp(&(&right.first, &right.second))
        });

        let mut process_file_path_frequency = self
            .process_file_path_frequency
            .iter()
            .map(|((first, second), observations)| TwoKeyFrequencyState {
                first: first.clone(),
                second: second.clone(),
                observations: *observations,
            })
            .collect::<Vec<_>>();
        process_file_path_frequency.sort_unstable_by(|left, right| {
            (&left.first, &left.second).cmp(&(&right.first, &right.second))
        });

        HostBaselineState {
            schema_version: HOST_BASELINE_STATE_SCHEMA_VERSION,
            phase: self.phase,
            max_entries_per_dimension: self.max_entries_per_dimension,
            max_key_bytes: self.max_key_bytes,
            minimum_learning_observations: self.minimum_learning_observations,
            minimum_process_commands: self.minimum_process_commands,
            common_observation_threshold: self.common_observation_threshold,
            executable_path_history_enabled: self.executable_path_history_enabled,
            network_activity_enabled: self.network_activity_enabled,
            file_activity_enabled: self.file_activity_enabled,
            decay_half_life_seconds: self.decay_half_life_seconds,
            decay_anchor_unix_ns: self.decay_anchor_unix_ns,
            decay_cycles_applied: self.decay_cycles_applied,
            decayed_entries_removed: self.decayed_entries_removed,
            monitoring_refreshes: self.monitoring_refreshes,
            sealed_process_commands: self.sealed_process_commands,
            learning_observations: self.learning_observations,
            accepted_learning_observations: self.accepted_learning_observations,
            executable_path_observations: self.executable_path_observations,
            parent_child_observations: self.parent_child_observations,
            network_learning_observations: self.network_learning_observations,
            accepted_network_learning_observations: self.accepted_network_learning_observations,
            file_learning_observations: self.file_learning_observations,
            accepted_file_learning_observations: self.accepted_file_learning_observations,
            retained_process_observations: self.retained_process_observations,
            retained_executable_path_observations: self.retained_executable_path_observations,
            retained_parent_child_observations: self.retained_parent_child_observations,
            retained_user_process_observations: self.retained_user_process_observations,
            retained_process_destination_observations: self
                .retained_process_destination_observations,
            retained_destination_ip_observations: self.retained_destination_ip_observations,
            retained_destination_port_observations: self.retained_destination_port_observations,
            retained_process_file_path_observations: self.retained_process_file_path_observations,
            high_risk_rejections: self.high_risk_rejections,
            administrative_exclusions: self.administrative_exclusions,
            capacity_rejections: self.capacity_rejections,
            network_policy_exclusions: self.network_policy_exclusions,
            network_capacity_rejections: self.network_capacity_rejections,
            file_high_risk_rejections: self.file_high_risk_rejections,
            file_administrative_exclusions: self.file_administrative_exclusions,
            file_context_unavailable: self.file_context_unavailable,
            file_capacity_rejections: self.file_capacity_rejections,
            maintenance_admissions: self.maintenance_admissions,
            maintenance_capacity_rejections: self.maintenance_capacity_rejections,
            process_frequency,
            executable_path_frequency,
            parent_child_frequency,
            user_process_frequency,
            process_destination_frequency,
            destination_ip_frequency,
            destination_port_frequency,
            process_file_path_frequency,
        }
    }

    /// Restores state only when its schema, configured policy, and all internal
    /// accounting invariants are exact and complete.
    pub fn from_state(
        state: HostBaselineState,
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
    ) -> Result<Self, HostBaselineStateError> {
        Self::from_state_with_network(
            state,
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            decay_half_life_seconds,
            false,
        )
    }

    /// Restores state with an exact match to the configured network-baseline policy.
    #[allow(clippy::too_many_arguments)]
    pub fn from_state_with_network(
        state: HostBaselineState,
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
        network_activity_enabled: bool,
    ) -> Result<Self, HostBaselineStateError> {
        Self::from_state_with_activity(
            state,
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            decay_half_life_seconds,
            network_activity_enabled,
            false,
        )
    }

    /// Restores state with exact network and file-activity policy matching.
    #[allow(clippy::too_many_arguments)]
    pub fn from_state_with_activity(
        state: HostBaselineState,
        max_entries_per_dimension: usize,
        max_key_bytes: usize,
        minimum_learning_observations: u64,
        minimum_process_commands: usize,
        common_observation_threshold: u64,
        decay_half_life_seconds: Option<u64>,
        network_activity_enabled: bool,
        file_activity_enabled: bool,
    ) -> Result<Self, HostBaselineStateError> {
        if ![
            LEGACY_HOST_BASELINE_STATE_SCHEMA_VERSION,
            DECAY_HOST_BASELINE_STATE_SCHEMA_VERSION,
            MAINTENANCE_HOST_BASELINE_STATE_SCHEMA_VERSION,
            NETWORK_HOST_BASELINE_STATE_SCHEMA_VERSION,
            FILE_HOST_BASELINE_STATE_SCHEMA_VERSION,
            HOST_BASELINE_STATE_SCHEMA_VERSION,
        ]
        .contains(&state.schema_version)
        {
            return Err(HostBaselineStateError::new(format!(
                "unsupported host-baseline state schema {}; expected {}, {}, {}, {}, {}, or {}",
                state.schema_version,
                LEGACY_HOST_BASELINE_STATE_SCHEMA_VERSION,
                DECAY_HOST_BASELINE_STATE_SCHEMA_VERSION,
                MAINTENANCE_HOST_BASELINE_STATE_SCHEMA_VERSION,
                NETWORK_HOST_BASELINE_STATE_SCHEMA_VERSION,
                FILE_HOST_BASELINE_STATE_SCHEMA_VERSION,
                HOST_BASELINE_STATE_SCHEMA_VERSION
            )));
        }
        let is_legacy = state.schema_version == LEGACY_HOST_BASELINE_STATE_SCHEMA_VERSION;
        if state.schema_version < HOST_BASELINE_STATE_SCHEMA_VERSION
            && state.executable_path_history_enabled
        {
            return Err(HostBaselineStateError::new(
                "pre-path-policy host-baseline state cannot claim executable-path history opt-in",
            ));
        }
        let permits_network_policy_transition = state.is_empty_learning_state();
        if state.schema_version < NETWORK_HOST_BASELINE_STATE_SCHEMA_VERSION
            && network_activity_enabled
            && !permits_network_policy_transition
        {
            return Err(HostBaselineStateError::new(
                "pre-network host-baseline state cannot enable network activity without an explicit reset",
            ));
        }
        if state.schema_version < FILE_HOST_BASELINE_STATE_SCHEMA_VERSION
            && file_activity_enabled
            && !permits_network_policy_transition
        {
            return Err(HostBaselineStateError::new(
                "pre-file host-baseline state cannot enable file activity without an explicit reset",
            ));
        }
        let decay_half_life_seconds = decay_half_life_seconds.map(|seconds| seconds.max(1));
        if is_legacy && decay_half_life_seconds.is_some() {
            return Err(HostBaselineStateError::new(
                "legacy host-baseline state cannot enable decay without an explicit reset",
            ));
        }
        let expected_policy = (
            max_entries_per_dimension.max(1),
            max_key_bytes.max(1),
            minimum_learning_observations.max(1),
            minimum_process_commands
                .max(1)
                .min(max_entries_per_dimension.max(1)),
            common_observation_threshold.max(1),
            decay_half_life_seconds,
            network_activity_enabled,
            file_activity_enabled,
        );
        let state_policy = (
            state.max_entries_per_dimension,
            state.max_key_bytes,
            state.minimum_learning_observations,
            state.minimum_process_commands,
            state.common_observation_threshold,
            state.decay_half_life_seconds,
            state.network_activity_enabled,
            state.file_activity_enabled,
        );
        let policy_matches_except_activity = state_policy.0 == expected_policy.0
            && state_policy.1 == expected_policy.1
            && state_policy.2 == expected_policy.2
            && state_policy.3 == expected_policy.3
            && state_policy.4 == expected_policy.4
            && state_policy.5 == expected_policy.5;
        if state_policy != expected_policy
            && !(permits_network_policy_transition && policy_matches_except_activity)
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline policy does not match the active configuration",
            ));
        }

        let (process_frequency, process_observations, process_key_bytes) =
            restore_one_key_frequency(
                state.process_frequency,
                max_entries_per_dimension,
                "process",
            )?;
        let (executable_path_frequency, executable_path_observations, path_key_bytes) =
            restore_one_key_frequency(
                state.executable_path_frequency,
                max_entries_per_dimension,
                "executable path",
            )?;
        let (parent_child_frequency, parent_child_observations, parent_child_key_bytes) =
            restore_two_key_frequency(
                state.parent_child_frequency,
                max_entries_per_dimension,
                "parent-child",
            )?;
        let (user_process_frequency, user_process_observations, user_process_key_bytes) =
            restore_two_key_frequency(
                state.user_process_frequency,
                max_entries_per_dimension,
                "user-process",
            )?;
        let (
            process_destination_frequency,
            process_destination_observations,
            process_destination_key_bytes,
        ) = restore_two_key_frequency(
            state.process_destination_frequency,
            max_entries_per_dimension,
            "process-destination",
        )?;
        let (destination_ip_frequency, destination_ip_observations, destination_ip_key_bytes) =
            restore_one_key_frequency(
                state.destination_ip_frequency,
                max_entries_per_dimension,
                "destination IP",
            )?;
        let (destination_port_frequency, destination_port_observations, destination_port_key_bytes) =
            restore_two_key_frequency(
                state.destination_port_frequency,
                max_entries_per_dimension,
                "destination port",
            )?;
        let (
            process_file_path_frequency,
            process_file_path_observations,
            process_file_path_key_bytes,
        ) = restore_two_key_frequency(
            state.process_file_path_frequency,
            max_entries_per_dimension,
            "process-file-path",
        )?;
        let retained_key_bytes = process_key_bytes
            .checked_add(path_key_bytes)
            .and_then(|value| value.checked_add(parent_child_key_bytes))
            .and_then(|value| value.checked_add(user_process_key_bytes))
            .and_then(|value| value.checked_add(process_destination_key_bytes))
            .and_then(|value| value.checked_add(destination_ip_key_bytes))
            .and_then(|value| value.checked_add(destination_port_key_bytes))
            .and_then(|value| value.checked_add(process_file_path_key_bytes))
            .ok_or_else(|| HostBaselineStateError::new("persisted key-byte accounting overflow"))?;
        if retained_key_bytes > max_key_bytes {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline keys exceed the configured byte budget",
            ));
        }
        if state.executable_path_observations > state.accepted_learning_observations
            || state.parent_child_observations > state.accepted_learning_observations
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline frequency totals are inconsistent",
            ));
        }
        if state.accepted_network_learning_observations > state.network_learning_observations {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline network learning counters are inconsistent",
            ));
        }
        if !network_activity_enabled
            && (state.network_learning_observations != 0
                || state.accepted_network_learning_observations != 0
                || state.network_policy_exclusions != 0
                || state.network_capacity_rejections != 0
                || !process_destination_frequency.is_empty()
                || !destination_ip_frequency.is_empty()
                || !destination_port_frequency.is_empty())
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline contains network state while network activity is disabled",
            ));
        }
        if state.accepted_file_learning_observations > state.file_learning_observations {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline file learning counters are inconsistent",
            ));
        }
        if !file_activity_enabled
            && (state.file_learning_observations != 0
                || state.accepted_file_learning_observations != 0
                || state.file_high_risk_rejections != 0
                || state.file_administrative_exclusions != 0
                || state.file_context_unavailable != 0
                || state.file_capacity_rejections != 0
                || !process_file_path_frequency.is_empty())
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline contains file state while file activity is disabled",
            ));
        }
        if is_legacy {
            if process_observations != state.accepted_learning_observations
                || user_process_observations != state.accepted_learning_observations
                || executable_path_observations != state.executable_path_observations
                || parent_child_observations != state.parent_child_observations
            {
                return Err(HostBaselineStateError::new(
                    "persisted legacy host-baseline frequency totals are inconsistent",
                ));
            }
        } else if process_observations != state.retained_process_observations
            || executable_path_observations != state.retained_executable_path_observations
            || parent_child_observations != state.retained_parent_child_observations
            || user_process_observations != state.retained_user_process_observations
            || process_destination_observations != state.retained_process_destination_observations
            || destination_ip_observations != state.retained_destination_ip_observations
            || destination_port_observations != state.retained_destination_port_observations
            || process_file_path_observations != state.retained_process_file_path_observations
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline retained totals are inconsistent",
            ));
        }
        if state.decay_half_life_seconds.is_none()
            && (state.decay_anchor_unix_ns.is_some()
                || state.decay_cycles_applied != 0
                || state.decayed_entries_removed != 0
                || state.monitoring_refreshes != 0)
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline contains decay state while decay is disabled",
            ));
        }
        let accounted_learning_observations = state
            .accepted_learning_observations
            .checked_add(state.high_risk_rejections)
            .and_then(|value| value.checked_add(state.administrative_exclusions))
            .and_then(|value| value.checked_add(state.capacity_rejections))
            .ok_or_else(|| {
                HostBaselineStateError::new("persisted learning-observation accounting overflow")
            })?;
        if accounted_learning_observations != state.learning_observations {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline learning counters are inconsistent",
            ));
        }
        let accounted_network_learning_observations = state
            .accepted_network_learning_observations
            .checked_add(state.network_policy_exclusions)
            .and_then(|value| value.checked_add(state.network_capacity_rejections))
            .ok_or_else(|| {
                HostBaselineStateError::new(
                    "persisted network learning-observation accounting overflow",
                )
            })?;
        if accounted_network_learning_observations != state.network_learning_observations {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline network learning counters are inconsistent",
            ));
        }
        let accounted_file_learning_observations = state
            .accepted_file_learning_observations
            .checked_add(state.file_high_risk_rejections)
            .and_then(|value| value.checked_add(state.file_administrative_exclusions))
            .and_then(|value| value.checked_add(state.file_context_unavailable))
            .and_then(|value| value.checked_add(state.file_capacity_rejections))
            .ok_or_else(|| {
                HostBaselineStateError::new(
                    "persisted file learning-observation accounting overflow",
                )
            })?;
        if accounted_file_learning_observations != state.file_learning_observations {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline file learning counters are inconsistent",
            ));
        }
        if state.decay_half_life_seconds.is_none()
            && process_file_path_observations != state.accepted_file_learning_observations
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline file frequency totals are inconsistent",
            ));
        }
        if state.decay_half_life_seconds.is_none()
            && (destination_ip_observations != state.accepted_network_learning_observations
                || destination_port_observations != state.accepted_network_learning_observations
                || process_destination_observations > state.accepted_network_learning_observations)
        {
            return Err(HostBaselineStateError::new(
                "persisted host-baseline network frequency totals are inconsistent",
            ));
        }

        let sealed_process_commands = if is_legacy && state.phase == HostBaselinePhase::Monitoring {
            Some(process_frequency.len())
        } else {
            state.sealed_process_commands
        };
        match state.phase {
            HostBaselinePhase::Learning if sealed_process_commands.is_some() => {
                return Err(HostBaselineStateError::new(
                    "persisted learning baseline contains sealed maturity evidence",
                ));
            }
            HostBaselinePhase::Monitoring
                if !sealed_process_commands.is_some_and(|commands| {
                    commands >= minimum_process_commands
                        && commands <= max_entries_per_dimension
                        && state.accepted_learning_observations >= minimum_learning_observations
                }) =>
            {
                return Err(HostBaselineStateError::new(
                    "persisted monitoring baseline does not retain valid maturity evidence",
                ));
            }
            _ => {}
        }

        Ok(Self {
            process_frequency,
            executable_path_frequency,
            parent_child_frequency,
            user_process_frequency,
            process_destination_frequency,
            destination_ip_frequency,
            destination_port_frequency,
            process_file_path_frequency,
            phase: state.phase,
            max_entries_per_dimension,
            max_key_bytes,
            minimum_learning_observations,
            minimum_process_commands,
            common_observation_threshold,
            executable_path_history_enabled: state.executable_path_history_enabled,
            network_activity_enabled,
            file_activity_enabled,
            decay_half_life_seconds,
            decay_anchor_unix_ns: state.decay_anchor_unix_ns,
            decay_cycles_applied: state.decay_cycles_applied,
            decayed_entries_removed: state.decayed_entries_removed,
            monitoring_refreshes: state.monitoring_refreshes,
            sealed_process_commands,
            learning_observations: state.learning_observations,
            accepted_learning_observations: state.accepted_learning_observations,
            executable_path_observations: state.executable_path_observations,
            parent_child_observations: state.parent_child_observations,
            network_learning_observations: state.network_learning_observations,
            accepted_network_learning_observations: state.accepted_network_learning_observations,
            file_learning_observations: state.file_learning_observations,
            accepted_file_learning_observations: state.accepted_file_learning_observations,
            retained_process_observations: process_observations,
            retained_executable_path_observations: executable_path_observations,
            retained_parent_child_observations: parent_child_observations,
            retained_user_process_observations: user_process_observations,
            retained_process_destination_observations: process_destination_observations,
            retained_destination_ip_observations: destination_ip_observations,
            retained_destination_port_observations: destination_port_observations,
            retained_process_file_path_observations: process_file_path_observations,
            retained_key_bytes,
            high_risk_rejections: state.high_risk_rejections,
            administrative_exclusions: state.administrative_exclusions,
            capacity_rejections: state.capacity_rejections,
            network_policy_exclusions: state.network_policy_exclusions,
            network_capacity_rejections: state.network_capacity_rejections,
            file_high_risk_rejections: state.file_high_risk_rejections,
            file_administrative_exclusions: state.file_administrative_exclusions,
            file_context_unavailable: state.file_context_unavailable,
            file_capacity_rejections: state.file_capacity_rejections,
            maintenance_admissions: state.maintenance_admissions,
            maintenance_capacity_rejections: state.maintenance_capacity_rejections,
        })
    }

    /// Assesses one canonical execution and, while learning, may retain it.
    ///
    /// `parent_command` must come from an exact-generation process-graph match;
    /// a PID-only or guessed parent label should be passed as `None`. The event
    /// is expected to have passed canonical event validation before this call.
    pub fn observe_execution(
        &mut self,
        event: &ProcessExecEvent,
        parent_command: Option<&str>,
        disposition: HostBaselineInputDisposition,
    ) -> HostBaselineAssessment {
        self.observe_execution_with_resolved_path(event, parent_command, disposition, None)
    }

    /// Assesses one execution with an optional privately resolved executable path.
    ///
    /// The override supports exact local policy when the version-1 canonical
    /// execution event has no path. It is retained only when the baseline is
    /// permitted to learn or admit this observation.
    pub fn observe_execution_with_resolved_path(
        &mut self,
        event: &ProcessExecEvent,
        parent_command: Option<&str>,
        disposition: HostBaselineInputDisposition,
        resolved_executable_path: Option<&str>,
    ) -> HostBaselineAssessment {
        let decay_cycles_applied = self.advance_decay(event.timestamp.observed_unix_ns);
        let keys = ExecutionKeys::new(event, parent_command, resolved_executable_path);
        let process_frequency = frequency_assessment(
            self.process_frequency.get(&keys.command).copied(),
            self.retained_process_observations,
            self.common_observation_threshold,
            true,
        );
        let executable_path_frequency = frequency_assessment(
            keys.path
                .as_ref()
                .and_then(|path| self.executable_path_frequency.get(path).copied()),
            self.retained_executable_path_observations,
            self.common_observation_threshold,
            keys.path.is_some(),
        );
        let parent_child_frequency = frequency_assessment(
            keys.parent_child
                .as_ref()
                .and_then(|relation| self.parent_child_frequency.get(relation).copied()),
            self.retained_parent_child_observations,
            self.common_observation_threshold,
            keys.parent_child.is_some(),
        );
        let user_process_frequency = frequency_assessment(
            self.user_process_frequency.get(&keys.user_process).copied(),
            self.retained_user_process_observations,
            self.common_observation_threshold,
            true,
        );

        let expectation = self.expectation([
            process_frequency,
            executable_path_frequency,
            parent_child_frequency,
            user_process_frequency,
        ]);
        let (learning_status, monitoring_refreshed) = if self.phase == HostBaselinePhase::Learning {
            self.learning_observations = self.learning_observations.saturating_add(1);
            let disposition = match disposition {
                HostBaselineInputDisposition::MaintenanceApproved => {
                    HostBaselineInputDisposition::Eligible
                }
                HostBaselineInputDisposition::MaintenanceHighRisk => {
                    HostBaselineInputDisposition::HighRisk
                }
                HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded => {
                    HostBaselineInputDisposition::AdministrativelyExcluded
                }
                disposition => disposition,
            };
            (Some(self.learn(keys, disposition)), false)
        } else if matches!(
            disposition,
            HostBaselineInputDisposition::MaintenanceApproved
                | HostBaselineInputDisposition::MaintenanceHighRisk
                | HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded
        ) {
            (Some(self.learn(keys, disposition)), false)
        } else {
            (
                None,
                disposition == HostBaselineInputDisposition::Eligible
                    && self.refresh_known_monitoring_keys(&keys),
            )
        };

        HostBaselineAssessment {
            schema_version: HOST_BASELINE_ASSESSMENT_SCHEMA_VERSION,
            event_id: event.event_id.clone(),
            expectation,
            process_frequency,
            executable_path_frequency,
            parent_child_frequency,
            user_process_frequency,
            learning_status,
            decay_cycles_applied,
            monitoring_refreshed,
            baseline: self.snapshot(),
        }
    }

    /// Assesses one canonical outbound network event and may learn numeric destination metadata.
    ///
    /// Inbound events and disabled network policy return `None`. `process_command`
    /// must come from an exact process-generation match; when unavailable, the
    /// process-to-destination dimension remains unavailable while host-level
    /// destination address and port dimensions are still assessed.
    pub fn observe_network(
        &mut self,
        event: &NetworkConnectEvent,
        process_command: Option<&str>,
    ) -> Option<HostNetworkBaselineAssessment> {
        if !self.network_activity_enabled || event.direction != NetworkDirection::Outbound {
            return None;
        }
        let decay_cycles_applied = self.advance_decay(event.timestamp.observed_unix_ns);
        let keys = NetworkKeys::new(event, process_command);
        let process_destination_frequency = frequency_assessment(
            keys.process_destination
                .as_ref()
                .and_then(|key| self.process_destination_frequency.get(key).copied()),
            self.retained_process_destination_observations,
            self.common_observation_threshold,
            keys.process_destination.is_some(),
        );
        let destination_ip_frequency = frequency_assessment(
            self.destination_ip_frequency
                .get(&keys.destination_ip)
                .copied(),
            self.retained_destination_ip_observations,
            self.common_observation_threshold,
            true,
        );
        let destination_port_frequency = frequency_assessment(
            self.destination_port_frequency
                .get(&keys.destination_port)
                .copied(),
            self.retained_destination_port_observations,
            self.common_observation_threshold,
            true,
        );
        let expectation = self.expectation([
            process_destination_frequency,
            destination_ip_frequency,
            destination_port_frequency,
        ]);

        let failed = event.outcome == NetworkConnectionOutcome::Failed;
        let (learning_status, monitoring_refreshed) = if self.phase == HostBaselinePhase::Learning {
            self.network_learning_observations =
                self.network_learning_observations.saturating_add(1);
            if failed {
                self.network_policy_exclusions = self.network_policy_exclusions.saturating_add(1);
                (Some(HostBaselineLearningStatus::PolicyExcluded), false)
            } else {
                (Some(self.learn_network(keys)), false)
            }
        } else if failed {
            (None, false)
        } else {
            (None, self.refresh_known_network_keys(&keys))
        };

        Some(HostNetworkBaselineAssessment {
            schema_version: HOST_BASELINE_ASSESSMENT_SCHEMA_VERSION,
            event_id: event.event_id.clone(),
            expectation,
            process_destination_frequency,
            destination_ip_frequency,
            destination_port_frequency,
            learning_status,
            decay_cycles_applied,
            monitoring_refreshed,
            baseline: self.snapshot(),
        })
    }

    /// Assesses one canonical filesystem event using an exact-generation command.
    ///
    /// The path key preserves the canonical path encoding and exact underlying
    /// bytes/code units. Events without exact command context remain explicit
    /// and are never learned under a guessed or PID-only identity.
    pub fn observe_file_activity(
        &mut self,
        event: &FileActivityEvent,
        process_command: Option<&str>,
        disposition: HostBaselineInputDisposition,
    ) -> Option<HostFileBaselineAssessment> {
        if !self.file_activity_enabled {
            return None;
        }
        let decay_cycles_applied = self.advance_decay(event.timestamp.observed_unix_ns);
        let key = process_command.map(|command| {
            (
                command.to_owned(),
                canonical_file_path_baseline_key(&event.path),
            )
        });
        let process_file_path_frequency = frequency_assessment(
            key.as_ref()
                .and_then(|key| self.process_file_path_frequency.get(key).copied()),
            self.retained_process_file_path_observations,
            self.common_observation_threshold,
            key.is_some(),
        );
        let expectation = self.expectation([process_file_path_frequency]);
        let disposition = match disposition {
            HostBaselineInputDisposition::MaintenanceApproved => {
                HostBaselineInputDisposition::Eligible
            }
            HostBaselineInputDisposition::MaintenanceHighRisk => {
                HostBaselineInputDisposition::HighRisk
            }
            HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded => {
                HostBaselineInputDisposition::AdministrativelyExcluded
            }
            disposition => disposition,
        };
        let (learning_status, monitoring_refreshed) = if self.phase == HostBaselinePhase::Learning {
            self.file_learning_observations = self.file_learning_observations.saturating_add(1);
            let status = match disposition {
                HostBaselineInputDisposition::HighRisk => {
                    self.file_high_risk_rejections =
                        self.file_high_risk_rejections.saturating_add(1);
                    HostBaselineLearningStatus::HighRiskRejected
                }
                HostBaselineInputDisposition::AdministrativelyExcluded => {
                    self.file_administrative_exclusions =
                        self.file_administrative_exclusions.saturating_add(1);
                    HostBaselineLearningStatus::AdministrativelyExcluded
                }
                HostBaselineInputDisposition::Eligible => match key.as_ref() {
                    Some(key) => self.learn_file_activity(key.clone()),
                    None => {
                        self.file_context_unavailable =
                            self.file_context_unavailable.saturating_add(1);
                        HostBaselineLearningStatus::ContextUnavailable
                    }
                },
                HostBaselineInputDisposition::MaintenanceApproved
                | HostBaselineInputDisposition::MaintenanceHighRisk
                | HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded => {
                    unreachable!("maintenance dispositions were normalized")
                }
            };
            (Some(status), false)
        } else {
            let refreshed = disposition == HostBaselineInputDisposition::Eligible
                && key
                    .as_ref()
                    .is_some_and(|key| self.refresh_known_file_key(key));
            (None, refreshed)
        };

        Some(HostFileBaselineAssessment {
            schema_version: HOST_BASELINE_ASSESSMENT_SCHEMA_VERSION,
            event_id: event.event_id.clone(),
            expectation,
            process_file_path_frequency,
            learning_status,
            decay_cycles_applied,
            monitoring_refreshed,
            baseline: self.snapshot(),
        })
    }

    /// Seals mature learning state for monitoring.
    ///
    /// Returns `false` without changing phase when minimums are not met.
    pub fn seal(&mut self) -> bool {
        if self.maturity() != HostBaselineMaturity::Ready {
            return false;
        }
        self.sealed_process_commands = Some(self.process_frequency.len());
        self.phase = HostBaselinePhase::Monitoring;
        true
    }

    /// Explicitly discards learned frequencies and starts a new learning phase.
    pub fn reset(&mut self) {
        self.process_frequency.clear();
        self.executable_path_frequency.clear();
        self.parent_child_frequency.clear();
        self.user_process_frequency.clear();
        self.process_destination_frequency.clear();
        self.destination_ip_frequency.clear();
        self.destination_port_frequency.clear();
        self.process_file_path_frequency.clear();
        self.phase = HostBaselinePhase::Learning;
        self.decay_anchor_unix_ns = None;
        self.decay_cycles_applied = 0;
        self.decayed_entries_removed = 0;
        self.monitoring_refreshes = 0;
        self.sealed_process_commands = None;
        self.learning_observations = 0;
        self.accepted_learning_observations = 0;
        self.executable_path_observations = 0;
        self.parent_child_observations = 0;
        self.network_learning_observations = 0;
        self.accepted_network_learning_observations = 0;
        self.file_learning_observations = 0;
        self.accepted_file_learning_observations = 0;
        self.retained_process_observations = 0;
        self.retained_executable_path_observations = 0;
        self.retained_parent_child_observations = 0;
        self.retained_user_process_observations = 0;
        self.retained_process_destination_observations = 0;
        self.retained_destination_ip_observations = 0;
        self.retained_destination_port_observations = 0;
        self.retained_process_file_path_observations = 0;
        self.retained_key_bytes = 0;
        self.high_risk_rejections = 0;
        self.administrative_exclusions = 0;
        self.capacity_rejections = 0;
        self.network_policy_exclusions = 0;
        self.network_capacity_rejections = 0;
        self.file_high_risk_rejections = 0;
        self.file_administrative_exclusions = 0;
        self.file_context_unavailable = 0;
        self.file_capacity_rejections = 0;
        self.maintenance_admissions = 0;
        self.maintenance_capacity_rejections = 0;
    }

    /// Changes the broad path-learning policy only while no observations are retained.
    /// Existing path history must be removed with an explicit reset first.
    pub fn configure_executable_path_history(
        &mut self,
        enabled: bool,
    ) -> Result<(), HostBaselineStateError> {
        if self.executable_path_history_enabled != enabled
            && !self.state().is_empty_learning_state()
        {
            return Err(HostBaselineStateError::new(
                "executable-path history policy changed; reset the baseline before restarting",
            ));
        }
        self.executable_path_history_enabled = enabled;
        Ok(())
    }

    /// Whether broad executable-path learning was explicitly selected.
    pub const fn executable_path_history_enabled(&self) -> bool {
        self.executable_path_history_enabled
    }

    /// Returns current bounded lifecycle and capacity state.
    pub fn snapshot(&self) -> HostBaselineSnapshot {
        HostBaselineSnapshot {
            phase: self.phase,
            maturity: self.maturity(),
            max_entries_per_dimension: self.max_entries_per_dimension,
            max_key_bytes: self.max_key_bytes,
            minimum_learning_observations: self.minimum_learning_observations,
            minimum_process_commands: self.minimum_process_commands,
            common_observation_threshold: self.common_observation_threshold,
            decay_half_life_seconds: self.decay_half_life_seconds,
            decay_anchor_unix_ns: self.decay_anchor_unix_ns,
            decay_cycles_applied: self.decay_cycles_applied,
            decayed_entries_removed: self.decayed_entries_removed,
            monitoring_refreshes: self.monitoring_refreshes,
            learning_observations: self.learning_observations,
            accepted_learning_observations: self.accepted_learning_observations,
            executable_path_observations: self.executable_path_observations,
            parent_child_observations: self.parent_child_observations,
            network_activity_enabled: self.network_activity_enabled,
            network_learning_observations: self.network_learning_observations,
            accepted_network_learning_observations: self.accepted_network_learning_observations,
            file_activity_enabled: self.file_activity_enabled,
            file_learning_observations: self.file_learning_observations,
            accepted_file_learning_observations: self.accepted_file_learning_observations,
            retained_process_observations: self.retained_process_observations,
            retained_executable_path_observations: self.retained_executable_path_observations,
            retained_parent_child_observations: self.retained_parent_child_observations,
            retained_user_process_observations: self.retained_user_process_observations,
            retained_process_destination_observations: self
                .retained_process_destination_observations,
            retained_destination_ip_observations: self.retained_destination_ip_observations,
            retained_destination_port_observations: self.retained_destination_port_observations,
            retained_process_file_path_observations: self.retained_process_file_path_observations,
            retained_processes: self.process_frequency.len(),
            retained_executable_paths: self.executable_path_frequency.len(),
            retained_parent_child_relationships: self.parent_child_frequency.len(),
            retained_user_process_relationships: self.user_process_frequency.len(),
            retained_process_destination_relationships: self.process_destination_frequency.len(),
            retained_destination_ips: self.destination_ip_frequency.len(),
            retained_destination_ports: self.destination_port_frequency.len(),
            retained_process_file_path_relationships: self.process_file_path_frequency.len(),
            retained_key_bytes: self.retained_key_bytes,
            high_risk_rejections: self.high_risk_rejections,
            administrative_exclusions: self.administrative_exclusions,
            capacity_rejections: self.capacity_rejections,
            network_policy_exclusions: self.network_policy_exclusions,
            network_capacity_rejections: self.network_capacity_rejections,
            file_high_risk_rejections: self.file_high_risk_rejections,
            file_administrative_exclusions: self.file_administrative_exclusions,
            file_context_unavailable: self.file_context_unavailable,
            file_capacity_rejections: self.file_capacity_rejections,
            maintenance_admissions: self.maintenance_admissions,
            maintenance_capacity_rejections: self.maintenance_capacity_rejections,
        }
    }

    /// Looks up an exact parent-command/child-command frequency without learning.
    ///
    /// `None` means the baseline is still learning or this dimension has no
    /// retained observations. Callers must supply an exact-generation parent
    /// command; a PID-only or guessed relationship must not be queried here.
    /// A known result distinguishes a previously unseen pair from a retained
    /// rare or common pair without exposing the keys outside the local agent.
    pub fn parent_child_frequency_for_features(
        &self,
        parent_command: &str,
        child_command: &str,
    ) -> Option<HostBaselineFrequencyAssessment> {
        if self.phase != HostBaselinePhase::Monitoring
            || self.retained_parent_child_observations == 0
        {
            return None;
        }
        let key = (parent_command.to_owned(), child_command.to_owned());
        Some(frequency_assessment(
            self.parent_child_frequency.get(&key).copied(),
            self.retained_parent_child_observations,
            self.common_observation_threshold,
            true,
        ))
    }

    /// Reads the execution-user marginal of existing user/command history.
    ///
    /// Commands for the same user are summed, without a new cache, dimension,
    /// allocation, learning, decay or refresh. Work is bounded by the existing
    /// maximum entries per dimension. This is execution history, not an account
    /// inventory or the process's current credentials.
    pub fn execution_user_frequency_for_features(
        &self,
        user_id: &str,
    ) -> Option<HostBaselineFrequencyAssessment> {
        if user_id.is_empty()
            || self.phase != HostBaselinePhase::Monitoring
            || self.retained_user_process_observations == 0
        {
            return None;
        }
        let observations = self
            .user_process_frequency
            .iter()
            .filter(|((user, _), _)| user == user_id)
            .fold(0u64, |total, (_, count)| total.saturating_add(*count));
        Some(frequency_assessment(
            Some(observations),
            self.retained_user_process_observations,
            self.common_observation_threshold,
            true,
        ))
    }

    /// Reads exact executable-path history without learning, decay, or refresh.
    ///
    /// The caller supplies a validated pinned UTF-8 Unix path. This existing
    /// dimension uses path strings, not content hashes, inode identity, aliases,
    /// or process labels. Missing/empty/unsealed history remains unavailable.
    pub fn executable_path_frequency_for_features(
        &self,
        path: &str,
    ) -> Option<HostBaselineFrequencyAssessment> {
        if self.phase != HostBaselinePhase::Monitoring
            || self.retained_executable_path_observations == 0
        {
            return None;
        }
        Some(frequency_assessment(
            self.executable_path_frequency.get(path).copied(),
            self.retained_executable_path_observations,
            self.common_observation_threshold,
            true,
        ))
    }

    /// Reads numeric destination-address history without learning or refreshing it.
    ///
    /// Requires explicitly enabled network learning, a sealed baseline, and
    /// nonempty retained address history. Ports and process labels are not keys
    /// in this dimension; IPv6 scope IDs remain part of the exact address key.
    pub fn destination_ip_frequency_for_features(
        &self,
        destination: NetworkEndpoint,
    ) -> Option<HostBaselineFrequencyAssessment> {
        if !self.network_activity_enabled
            || self.phase != HostBaselinePhase::Monitoring
            || self.retained_destination_ip_observations == 0
        {
            return None;
        }
        Some(frequency_assessment(
            self.destination_ip_frequency
                .get(&destination_ip_key(destination))
                .copied(),
            self.retained_destination_ip_observations,
            self.common_observation_threshold,
            true,
        ))
    }

    /// Reads exact protocol/port history without learning, decay, or refresh.
    ///
    /// Requires opt-in sealed nonempty port history. Address and command labels
    /// are not keys. The denominator covers all retained TCP/UDP port keys.
    pub fn destination_port_frequency_for_features(
        &self,
        protocol: NetworkTransportProtocol,
        port: u16,
    ) -> Option<HostBaselineFrequencyAssessment> {
        if !self.network_activity_enabled
            || self.phase != HostBaselinePhase::Monitoring
            || self.retained_destination_port_observations == 0
        {
            return None;
        }
        Some(frequency_assessment(
            self.destination_port_frequency
                .get(&(protocol.to_string(), port.to_string()))
                .copied(),
            self.retained_destination_port_observations,
            self.common_observation_threshold,
            true,
        ))
    }

    /// Returns one deterministic, bounded page of retained frequencies.
    ///
    /// Inspection never mutates learning state. Keys are exact local metadata
    /// already admitted by the canonical event boundary; arguments and file
    /// contents are not retained by this baseline.
    pub fn inspect(
        &self,
        dimension: HostBaselineDimension,
        offset: usize,
        limit: usize,
    ) -> HostBaselineInspection {
        let mut retained = match dimension {
            HostBaselineDimension::Process => self
                .process_frequency
                .iter()
                .map(|(key, observations)| (BorrowedInspectionKey::One(key), *observations))
                .collect::<Vec<_>>(),
            HostBaselineDimension::ExecutablePath => self
                .executable_path_frequency
                .iter()
                .map(|(key, observations)| (BorrowedInspectionKey::One(key), *observations))
                .collect::<Vec<_>>(),
            HostBaselineDimension::ParentChild => self
                .parent_child_frequency
                .iter()
                .map(|((parent, child), observations)| {
                    (BorrowedInspectionKey::Two(parent, child), *observations)
                })
                .collect::<Vec<_>>(),
            HostBaselineDimension::UserProcess => self
                .user_process_frequency
                .iter()
                .map(|((user, process), observations)| {
                    (BorrowedInspectionKey::Two(user, process), *observations)
                })
                .collect::<Vec<_>>(),
            HostBaselineDimension::ProcessDestination => self
                .process_destination_frequency
                .iter()
                .map(|((process, destination), observations)| {
                    (
                        BorrowedInspectionKey::Two(process, destination),
                        *observations,
                    )
                })
                .collect::<Vec<_>>(),
            HostBaselineDimension::DestinationIp => self
                .destination_ip_frequency
                .iter()
                .map(|(key, observations)| (BorrowedInspectionKey::One(key), *observations))
                .collect::<Vec<_>>(),
            HostBaselineDimension::DestinationPort => self
                .destination_port_frequency
                .iter()
                .map(|((protocol, port), observations)| {
                    (BorrowedInspectionKey::Two(protocol, port), *observations)
                })
                .collect::<Vec<_>>(),
            HostBaselineDimension::ProcessFilePath => self
                .process_file_path_frequency
                .iter()
                .map(|((process, path), observations)| {
                    (BorrowedInspectionKey::Two(process, path), *observations)
                })
                .collect::<Vec<_>>(),
        };
        retained.sort_unstable_by(|left, right| left.0.cmp(&right.0));

        let total_entries = retained.len();
        let offset = offset.min(total_entries);
        let limit = limit.clamp(1, MAX_HOST_BASELINE_INSPECTION_ENTRIES);
        let mut entries = Vec::with_capacity(limit.min(total_entries.saturating_sub(offset)));
        let mut returned_key_bytes = 0usize;
        for (key, observations) in retained.into_iter().skip(offset).take(limit) {
            let key_bytes = key.byte_len();
            if !entries.is_empty()
                && returned_key_bytes.saturating_add(key_bytes)
                    > MAX_HOST_BASELINE_INSPECTION_KEY_BYTES
            {
                break;
            }
            returned_key_bytes = returned_key_bytes.saturating_add(key_bytes);
            entries.push(HostBaselineInspectionEntry {
                components: key.into_components(),
                observations,
            });
        }
        let consumed = offset.saturating_add(entries.len());

        HostBaselineInspection {
            dimension,
            offset,
            total_entries,
            next_offset: (consumed < total_entries).then_some(consumed),
            returned_key_bytes,
            entries,
            baseline: self.snapshot(),
        }
    }

    fn maturity(&self) -> HostBaselineMaturity {
        if self.phase == HostBaselinePhase::Monitoring
            || (self.accepted_learning_observations >= self.minimum_learning_observations
                && self.process_frequency.len() >= self.minimum_process_commands)
        {
            HostBaselineMaturity::Ready
        } else {
            HostBaselineMaturity::Building
        }
    }

    fn expectation<const N: usize>(
        &self,
        frequencies: [HostBaselineFrequencyAssessment; N],
    ) -> HostBaselineExpectation {
        if self.phase == HostBaselinePhase::Learning {
            return HostBaselineExpectation::Learning;
        }
        if self.maturity() != HostBaselineMaturity::Ready {
            return HostBaselineExpectation::InsufficientBaseline;
        }
        if frequencies
            .iter()
            .any(|frequency| frequency.class == HostBaselineFrequencyClass::PreviouslyUnseen)
        {
            HostBaselineExpectation::PreviouslyUnseen
        } else if frequencies
            .iter()
            .any(|frequency| frequency.class == HostBaselineFrequencyClass::Rare)
        {
            HostBaselineExpectation::Rare
        } else {
            HostBaselineExpectation::Common
        }
    }

    fn learn(
        &mut self,
        keys: ExecutionKeys,
        disposition: HostBaselineInputDisposition,
    ) -> HostBaselineLearningStatus {
        let maintenance = disposition == HostBaselineInputDisposition::MaintenanceApproved;
        match disposition {
            HostBaselineInputDisposition::HighRisk => {
                self.high_risk_rejections = self.high_risk_rejections.saturating_add(1);
                return HostBaselineLearningStatus::HighRiskRejected;
            }
            HostBaselineInputDisposition::MaintenanceHighRisk => {
                return HostBaselineLearningStatus::HighRiskRejected;
            }
            HostBaselineInputDisposition::AdministrativelyExcluded => {
                self.administrative_exclusions = self.administrative_exclusions.saturating_add(1);
                return HostBaselineLearningStatus::AdministrativelyExcluded;
            }
            HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded => {
                return HostBaselineLearningStatus::AdministrativelyExcluded;
            }
            HostBaselineInputDisposition::Eligible
            | HostBaselineInputDisposition::MaintenanceApproved => {}
        }

        let new_process = !self.process_frequency.contains_key(&keys.command);
        let new_path = keys
            .path
            .as_ref()
            .is_some_and(|path| !self.executable_path_frequency.contains_key(path));
        let new_parent_child = keys
            .parent_child
            .as_ref()
            .is_some_and(|relation| !self.parent_child_frequency.contains_key(relation));
        let new_user_process = !self.user_process_frequency.contains_key(&keys.user_process);
        let added_bytes = usize::from(new_process)
            .saturating_mul(keys.command.len())
            .saturating_add(
                keys.path
                    .as_ref()
                    .filter(|_| new_path)
                    .map_or(0, String::len),
            )
            .saturating_add(
                keys.parent_child
                    .as_ref()
                    .filter(|_| new_parent_child)
                    .map_or(0, |(parent, child)| {
                        parent.len().saturating_add(child.len())
                    }),
            )
            .saturating_add(if new_user_process {
                keys.user_process
                    .0
                    .len()
                    .saturating_add(keys.user_process.1.len())
            } else {
                0
            });

        let exceeds_entries = (new_process
            && self.process_frequency.len() >= self.max_entries_per_dimension)
            || (new_path && self.executable_path_frequency.len() >= self.max_entries_per_dimension)
            || (new_parent_child
                && self.parent_child_frequency.len() >= self.max_entries_per_dimension)
            || (new_user_process
                && self.user_process_frequency.len() >= self.max_entries_per_dimension);
        if exceeds_entries
            || self.retained_key_bytes.saturating_add(added_bytes) > self.max_key_bytes
        {
            if maintenance {
                self.maintenance_capacity_rejections =
                    self.maintenance_capacity_rejections.saturating_add(1);
                return HostBaselineLearningStatus::MaintenanceCapacityRejected;
            }
            self.capacity_rejections = self.capacity_rejections.saturating_add(1);
            return HostBaselineLearningStatus::CapacityRejected;
        }

        increment(&mut self.process_frequency, keys.command);
        self.retained_process_observations = self.retained_process_observations.saturating_add(1);
        if let Some(path) = keys.path {
            increment(&mut self.executable_path_frequency, path);
            if !maintenance {
                self.executable_path_observations =
                    self.executable_path_observations.saturating_add(1);
            }
            self.retained_executable_path_observations =
                self.retained_executable_path_observations.saturating_add(1);
        }
        if let Some(parent_child) = keys.parent_child {
            increment(&mut self.parent_child_frequency, parent_child);
            if !maintenance {
                self.parent_child_observations = self.parent_child_observations.saturating_add(1);
            }
            self.retained_parent_child_observations =
                self.retained_parent_child_observations.saturating_add(1);
        }
        increment(&mut self.user_process_frequency, keys.user_process);
        self.retained_user_process_observations =
            self.retained_user_process_observations.saturating_add(1);
        if maintenance {
            self.maintenance_admissions = self.maintenance_admissions.saturating_add(1);
        } else {
            self.accepted_learning_observations =
                self.accepted_learning_observations.saturating_add(1);
        }
        self.retained_key_bytes = self.retained_key_bytes.saturating_add(added_bytes);

        if maintenance && (new_process || new_path || new_parent_child || new_user_process) {
            HostBaselineLearningStatus::MaintenanceLearned
        } else if maintenance {
            HostBaselineLearningStatus::MaintenanceUpdated
        } else if new_process || new_path || new_parent_child || new_user_process {
            HostBaselineLearningStatus::Learned
        } else {
            HostBaselineLearningStatus::Updated
        }
    }

    fn learn_network(&mut self, keys: NetworkKeys) -> HostBaselineLearningStatus {
        let new_process_destination = keys
            .process_destination
            .as_ref()
            .is_some_and(|key| !self.process_destination_frequency.contains_key(key));
        let new_destination_ip = !self
            .destination_ip_frequency
            .contains_key(&keys.destination_ip);
        let new_destination_port = !self
            .destination_port_frequency
            .contains_key(&keys.destination_port);
        let added_bytes = keys
            .process_destination
            .as_ref()
            .filter(|_| new_process_destination)
            .map_or(0, |(process, destination)| {
                process.len().saturating_add(destination.len())
            })
            .saturating_add(if new_destination_ip {
                keys.destination_ip.len()
            } else {
                0
            })
            .saturating_add(if new_destination_port {
                keys.destination_port
                    .0
                    .len()
                    .saturating_add(keys.destination_port.1.len())
            } else {
                0
            });
        let exceeds_entries = (new_process_destination
            && self.process_destination_frequency.len() >= self.max_entries_per_dimension)
            || (new_destination_ip
                && self.destination_ip_frequency.len() >= self.max_entries_per_dimension)
            || (new_destination_port
                && self.destination_port_frequency.len() >= self.max_entries_per_dimension);
        if exceeds_entries
            || self.retained_key_bytes.saturating_add(added_bytes) > self.max_key_bytes
        {
            self.network_capacity_rejections = self.network_capacity_rejections.saturating_add(1);
            return HostBaselineLearningStatus::CapacityRejected;
        }

        if let Some(process_destination) = keys.process_destination {
            increment(&mut self.process_destination_frequency, process_destination);
            self.retained_process_destination_observations = self
                .retained_process_destination_observations
                .saturating_add(1);
        }
        increment(&mut self.destination_ip_frequency, keys.destination_ip);
        increment(&mut self.destination_port_frequency, keys.destination_port);
        self.retained_destination_ip_observations =
            self.retained_destination_ip_observations.saturating_add(1);
        self.retained_destination_port_observations = self
            .retained_destination_port_observations
            .saturating_add(1);
        self.accepted_network_learning_observations = self
            .accepted_network_learning_observations
            .saturating_add(1);
        self.retained_key_bytes = self.retained_key_bytes.saturating_add(added_bytes);

        if new_process_destination || new_destination_ip || new_destination_port {
            HostBaselineLearningStatus::Learned
        } else {
            HostBaselineLearningStatus::Updated
        }
    }

    fn learn_file_activity(&mut self, key: (String, String)) -> HostBaselineLearningStatus {
        let is_new = !self.process_file_path_frequency.contains_key(&key);
        let added_bytes = if is_new {
            key.0.len().saturating_add(key.1.len())
        } else {
            0
        };
        if (is_new
            && (added_bytes > MAX_HOST_BASELINE_INSPECTION_KEY_BYTES
                || self.process_file_path_frequency.len() >= self.max_entries_per_dimension))
            || self.retained_key_bytes.saturating_add(added_bytes) > self.max_key_bytes
        {
            self.file_capacity_rejections = self.file_capacity_rejections.saturating_add(1);
            return HostBaselineLearningStatus::CapacityRejected;
        }

        increment(&mut self.process_file_path_frequency, key);
        self.accepted_file_learning_observations =
            self.accepted_file_learning_observations.saturating_add(1);
        self.retained_process_file_path_observations = self
            .retained_process_file_path_observations
            .saturating_add(1);
        self.retained_key_bytes = self.retained_key_bytes.saturating_add(added_bytes);
        if is_new {
            HostBaselineLearningStatus::Learned
        } else {
            HostBaselineLearningStatus::Updated
        }
    }

    fn advance_decay(&mut self, observed_unix_ns: u64) -> u64 {
        let Some(half_life_seconds) = self.decay_half_life_seconds else {
            return 0;
        };
        let interval_ns = half_life_seconds.saturating_mul(NANOSECONDS_PER_SECOND);
        let Some(anchor) = self.decay_anchor_unix_ns else {
            self.decay_anchor_unix_ns = Some(observed_unix_ns);
            return 0;
        };
        if interval_ns == 0 || observed_unix_ns <= anchor {
            return 0;
        }
        let cycles = observed_unix_ns.saturating_sub(anchor) / interval_ns;
        if cycles == 0 {
            return 0;
        }

        let retained_entries_before = self
            .process_frequency
            .len()
            .saturating_add(self.executable_path_frequency.len())
            .saturating_add(self.parent_child_frequency.len())
            .saturating_add(self.user_process_frequency.len())
            .saturating_add(self.process_destination_frequency.len())
            .saturating_add(self.destination_ip_frequency.len())
            .saturating_add(self.destination_port_frequency.len());
        let retained_entries_before =
            retained_entries_before.saturating_add(self.process_file_path_frequency.len());
        halve_frequency_counts(&mut self.process_frequency, cycles);
        halve_frequency_counts(&mut self.executable_path_frequency, cycles);
        halve_frequency_counts(&mut self.parent_child_frequency, cycles);
        halve_frequency_counts(&mut self.user_process_frequency, cycles);
        halve_frequency_counts(&mut self.process_destination_frequency, cycles);
        halve_frequency_counts(&mut self.destination_ip_frequency, cycles);
        halve_frequency_counts(&mut self.destination_port_frequency, cycles);
        halve_frequency_counts(&mut self.process_file_path_frequency, cycles);
        self.recalculate_retained_accounting();
        let retained_entries_after = self
            .process_frequency
            .len()
            .saturating_add(self.executable_path_frequency.len())
            .saturating_add(self.parent_child_frequency.len())
            .saturating_add(self.user_process_frequency.len())
            .saturating_add(self.process_destination_frequency.len())
            .saturating_add(self.destination_ip_frequency.len())
            .saturating_add(self.destination_port_frequency.len());
        let retained_entries_after =
            retained_entries_after.saturating_add(self.process_file_path_frequency.len());
        self.decayed_entries_removed = self.decayed_entries_removed.saturating_add(
            u64::try_from(retained_entries_before.saturating_sub(retained_entries_after))
                .unwrap_or(u64::MAX),
        );
        self.decay_cycles_applied = self.decay_cycles_applied.saturating_add(cycles);
        self.decay_anchor_unix_ns = Some(
            anchor
                .saturating_add(interval_ns.saturating_mul(cycles))
                .min(observed_unix_ns),
        );
        cycles
    }

    fn refresh_known_monitoring_keys(&mut self, keys: &ExecutionKeys) -> bool {
        if self.decay_half_life_seconds.is_none() {
            return false;
        }
        let mut refreshed = false;
        if let Some(count) = self.process_frequency.get_mut(&keys.command) {
            *count = count.saturating_add(1);
            self.retained_process_observations =
                self.retained_process_observations.saturating_add(1);
            refreshed = true;
        }
        if let Some(path) = &keys.path {
            if let Some(count) = self.executable_path_frequency.get_mut(path) {
                *count = count.saturating_add(1);
                self.retained_executable_path_observations =
                    self.retained_executable_path_observations.saturating_add(1);
                refreshed = true;
            }
        }
        if let Some(parent_child) = &keys.parent_child {
            if let Some(count) = self.parent_child_frequency.get_mut(parent_child) {
                *count = count.saturating_add(1);
                self.retained_parent_child_observations =
                    self.retained_parent_child_observations.saturating_add(1);
                refreshed = true;
            }
        }
        if let Some(count) = self.user_process_frequency.get_mut(&keys.user_process) {
            *count = count.saturating_add(1);
            self.retained_user_process_observations =
                self.retained_user_process_observations.saturating_add(1);
            refreshed = true;
        }
        if refreshed {
            self.monitoring_refreshes = self.monitoring_refreshes.saturating_add(1);
        }
        refreshed
    }

    fn refresh_known_network_keys(&mut self, keys: &NetworkKeys) -> bool {
        if self.decay_half_life_seconds.is_none() {
            return false;
        }
        let mut refreshed = false;
        if let Some(process_destination) = &keys.process_destination {
            if let Some(count) = self
                .process_destination_frequency
                .get_mut(process_destination)
            {
                *count = count.saturating_add(1);
                self.retained_process_destination_observations = self
                    .retained_process_destination_observations
                    .saturating_add(1);
                refreshed = true;
            }
        }
        if let Some(count) = self.destination_ip_frequency.get_mut(&keys.destination_ip) {
            *count = count.saturating_add(1);
            self.retained_destination_ip_observations =
                self.retained_destination_ip_observations.saturating_add(1);
            refreshed = true;
        }
        if let Some(count) = self
            .destination_port_frequency
            .get_mut(&keys.destination_port)
        {
            *count = count.saturating_add(1);
            self.retained_destination_port_observations = self
                .retained_destination_port_observations
                .saturating_add(1);
            refreshed = true;
        }
        if refreshed {
            self.monitoring_refreshes = self.monitoring_refreshes.saturating_add(1);
        }
        refreshed
    }

    fn refresh_known_file_key(&mut self, key: &(String, String)) -> bool {
        if self.decay_half_life_seconds.is_none() {
            return false;
        }
        let Some(count) = self.process_file_path_frequency.get_mut(key) else {
            return false;
        };
        *count = count.saturating_add(1);
        self.retained_process_file_path_observations = self
            .retained_process_file_path_observations
            .saturating_add(1);
        self.monitoring_refreshes = self.monitoring_refreshes.saturating_add(1);
        true
    }

    fn recalculate_retained_accounting(&mut self) {
        self.retained_process_observations = sum_frequency_counts(&self.process_frequency);
        self.retained_executable_path_observations =
            sum_frequency_counts(&self.executable_path_frequency);
        self.retained_parent_child_observations =
            sum_frequency_counts(&self.parent_child_frequency);
        self.retained_user_process_observations =
            sum_frequency_counts(&self.user_process_frequency);
        self.retained_process_destination_observations =
            sum_frequency_counts(&self.process_destination_frequency);
        self.retained_destination_ip_observations =
            sum_frequency_counts(&self.destination_ip_frequency);
        self.retained_destination_port_observations =
            sum_frequency_counts(&self.destination_port_frequency);
        self.retained_process_file_path_observations =
            sum_frequency_counts(&self.process_file_path_frequency);
        self.retained_key_bytes = self
            .process_frequency
            .keys()
            .fold(0usize, |total, key| total.saturating_add(key.len()))
            .saturating_add(
                self.executable_path_frequency
                    .keys()
                    .fold(0usize, |total, key| total.saturating_add(key.len())),
            )
            .saturating_add(self.parent_child_frequency.keys().fold(
                0usize,
                |total, (parent, child)| {
                    total
                        .saturating_add(parent.len())
                        .saturating_add(child.len())
                },
            ))
            .saturating_add(self.user_process_frequency.keys().fold(
                0usize,
                |total, (user, process)| {
                    total
                        .saturating_add(user.len())
                        .saturating_add(process.len())
                },
            ))
            .saturating_add(self.process_destination_frequency.keys().fold(
                0usize,
                |total, (process, destination)| {
                    total
                        .saturating_add(process.len())
                        .saturating_add(destination.len())
                },
            ))
            .saturating_add(
                self.destination_ip_frequency
                    .keys()
                    .fold(0usize, |total, address| total.saturating_add(address.len())),
            )
            .saturating_add(self.destination_port_frequency.keys().fold(
                0usize,
                |total, (protocol, port)| {
                    total
                        .saturating_add(protocol.len())
                        .saturating_add(port.len())
                },
            ))
            .saturating_add(self.process_file_path_frequency.keys().fold(
                0usize,
                |total, (process, path)| {
                    total
                        .saturating_add(process.len())
                        .saturating_add(path.len())
                },
            ));
    }
}

fn halve_frequency_counts<K>(frequencies: &mut HashMap<K, u64>, cycles: u64)
where
    K: Eq + std::hash::Hash,
{
    if cycles >= u64::from(u64::BITS) {
        frequencies.clear();
        return;
    }
    let shift = u32::try_from(cycles).unwrap_or(u64::BITS);
    frequencies.retain(|_, observations| {
        *observations >>= shift;
        *observations != 0
    });
}

fn sum_frequency_counts<K>(frequencies: &HashMap<K, u64>) -> u64 {
    frequencies.values().fold(0u64, |total, observations| {
        total.saturating_add(*observations)
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BorrowedInspectionKey<'a> {
    One(&'a str),
    Two(&'a str, &'a str),
}

impl BorrowedInspectionKey<'_> {
    fn byte_len(self) -> usize {
        match self {
            Self::One(value) => value.len(),
            Self::Two(first, second) => first.len().saturating_add(second.len()),
        }
    }

    fn into_components(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value.to_owned()],
            Self::Two(first, second) => vec![first.to_owned(), second.to_owned()],
        }
    }
}

#[derive(Clone, Debug)]
struct ExecutionKeys {
    command: String,
    path: Option<String>,
    parent_child: Option<(String, String)>,
    user_process: (String, String),
}

impl ExecutionKeys {
    fn new(
        event: &ProcessExecEvent,
        parent_command: Option<&str>,
        resolved_executable_path: Option<&str>,
    ) -> Self {
        let command = event.executable.command.clone();
        Self {
            path: resolved_executable_path
                .map(str::to_owned)
                .or_else(|| event.executable.path.clone()),
            parent_child: parent_command.map(|parent| (parent.to_owned(), command.clone())),
            user_process: (event.user.user_id.clone(), command.clone()),
            command,
        }
    }
}

#[derive(Clone, Debug)]
struct NetworkKeys {
    process_destination: Option<(String, String)>,
    destination_ip: String,
    destination_port: (String, String),
}

impl NetworkKeys {
    fn new(event: &NetworkConnectEvent, process_command: Option<&str>) -> Self {
        let protocol = event.protocol.to_string();
        let destination = format!("{protocol}|{}", event.destination);
        let destination_ip = destination_ip_key(event.destination);
        Self {
            process_destination: process_command.map(|command| (command.to_owned(), destination)),
            destination_ip,
            destination_port: (protocol, event.destination.port.to_string()),
        }
    }
}

fn destination_ip_key(destination: NetworkEndpoint) -> String {
    destination.ipv6_scope_id.map_or_else(
        || destination.address.to_string(),
        |scope| format!("{}%{scope}", destination.address),
    )
}

fn canonical_file_path_baseline_key(path: &FilePath) -> String {
    let kind = match path.kind() {
        FilePathKind::Absolute => "absolute",
        FilePathKind::Relative => "relative",
        FilePathKind::ContextRelative => "context_relative",
    };
    match path {
        FilePath::UnixBytes { value, .. } => {
            let mut key = String::with_capacity(11 + kind.len() + value.len().saturating_mul(2));
            key.push_str("unix_bytes|");
            key.push_str(kind);
            key.push('|');
            for byte in value {
                use std::fmt::Write as _;
                let _write_result = write!(key, "{byte:02x}");
            }
            key
        }
        FilePath::WindowsUtf16 { value, .. } => {
            let mut key = String::with_capacity(14 + kind.len() + value.len().saturating_mul(4));
            key.push_str("windows_utf16|");
            key.push_str(kind);
            key.push('|');
            for unit in value {
                use std::fmt::Write as _;
                let _write_result = write!(key, "{unit:04x}");
            }
            key
        }
    }
}

fn restore_one_key_frequency(
    entries: Vec<OneKeyFrequencyState>,
    max_entries: usize,
    dimension: &str,
) -> Result<(HashMap<String, u64>, u64, usize), HostBaselineStateError> {
    if entries.len() > max_entries {
        return Err(HostBaselineStateError::new(format!(
            "persisted {dimension} frequencies exceed the configured entry limit"
        )));
    }
    let mut frequencies = HashMap::with_capacity(entries.len());
    let mut total_observations = 0u64;
    let mut total_key_bytes = 0usize;
    for entry in entries {
        if entry.key.is_empty() || entry.observations == 0 {
            return Err(HostBaselineStateError::new(format!(
                "persisted {dimension} frequency contains an empty key or zero count"
            )));
        }
        total_observations = total_observations
            .checked_add(entry.observations)
            .ok_or_else(|| {
                HostBaselineStateError::new(format!(
                    "persisted {dimension} observation total overflow"
                ))
            })?;
        total_key_bytes = total_key_bytes
            .checked_add(entry.key.len())
            .ok_or_else(|| {
                HostBaselineStateError::new(format!("persisted {dimension} key-byte overflow"))
            })?;
        if frequencies.insert(entry.key, entry.observations).is_some() {
            return Err(HostBaselineStateError::new(format!(
                "persisted {dimension} frequencies contain a duplicate key"
            )));
        }
    }
    Ok((frequencies, total_observations, total_key_bytes))
}

type TwoKeyRestore = (HashMap<(String, String), u64>, u64, usize);

fn restore_two_key_frequency(
    entries: Vec<TwoKeyFrequencyState>,
    max_entries: usize,
    dimension: &str,
) -> Result<TwoKeyRestore, HostBaselineStateError> {
    if entries.len() > max_entries {
        return Err(HostBaselineStateError::new(format!(
            "persisted {dimension} frequencies exceed the configured entry limit"
        )));
    }
    let mut frequencies = HashMap::with_capacity(entries.len());
    let mut total_observations = 0u64;
    let mut total_key_bytes = 0usize;
    for entry in entries {
        if entry.first.is_empty() || entry.second.is_empty() || entry.observations == 0 {
            return Err(HostBaselineStateError::new(format!(
                "persisted {dimension} frequency contains an empty key or zero count"
            )));
        }
        total_observations = total_observations
            .checked_add(entry.observations)
            .ok_or_else(|| {
                HostBaselineStateError::new(format!(
                    "persisted {dimension} observation total overflow"
                ))
            })?;
        total_key_bytes = total_key_bytes
            .checked_add(entry.first.len())
            .and_then(|value| value.checked_add(entry.second.len()))
            .ok_or_else(|| {
                HostBaselineStateError::new(format!("persisted {dimension} key-byte overflow"))
            })?;
        if frequencies
            .insert((entry.first, entry.second), entry.observations)
            .is_some()
        {
            return Err(HostBaselineStateError::new(format!(
                "persisted {dimension} frequencies contain a duplicate key"
            )));
        }
    }
    Ok((frequencies, total_observations, total_key_bytes))
}

fn increment<K>(frequencies: &mut HashMap<K, u64>, key: K)
where
    K: Eq + std::hash::Hash,
{
    let count = frequencies.entry(key).or_insert(0);
    *count = count.saturating_add(1);
}

fn frequency_assessment(
    observations: Option<u64>,
    dimension_observations: u64,
    common_observation_threshold: u64,
    available: bool,
) -> HostBaselineFrequencyAssessment {
    if !available {
        return HostBaselineFrequencyAssessment {
            class: HostBaselineFrequencyClass::Unavailable,
            observations: 0,
            dimension_observations,
            rarity_basis_points: None,
        };
    }

    let observations = observations.unwrap_or(0);
    let class = if observations == 0 {
        HostBaselineFrequencyClass::PreviouslyUnseen
    } else if observations < common_observation_threshold {
        HostBaselineFrequencyClass::Rare
    } else {
        HostBaselineFrequencyClass::Common
    };
    let rarity_basis_points = if observations == 0 {
        Some(10_000)
    } else if dimension_observations == 0 {
        None
    } else {
        let uncommon = dimension_observations.saturating_sub(observations);
        let basis_points = u128::from(uncommon) * 10_000 / u128::from(dimension_observations);
        Some(u16::try_from(basis_points.min(10_000)).unwrap_or(10_000))
    };
    HostBaselineFrequencyAssessment {
        class,
        observations,
        dimension_observations,
        rarity_basis_points,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use darkaegis_events::{
        EVENT_SCHEMA_VERSION, EventTimestamp, ExecutableIdentity, FileActivityEvent,
        FileObjectType, FileOperation, FilePath, HostIdentity, NetworkConnectEvent,
        NetworkConnectionOutcome, NetworkDirection, NetworkEndpoint, NetworkTransportProtocol,
        OperatingSystem, ProcessExecEvent, ProcessIdentity, UserIdentity,
    };

    use super::{
        HOST_BASELINE_STATE_SCHEMA_VERSION, HostBaseline, HostBaselineDimension,
        HostBaselineExpectation, HostBaselineFrequencyClass, HostBaselineInputDisposition,
        HostBaselineLearningStatus, HostBaselineMaturity, HostBaselinePhase, HostBaselineState,
        MAINTENANCE_HOST_BASELINE_STATE_SCHEMA_VERSION,
    };

    #[test]
    fn explicit_path_history_policy_requires_reset_before_disable() {
        let mut baseline = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        assert!(!baseline.executable_path_history_enabled());
        baseline
            .configure_executable_path_history(true)
            .expect("empty baseline may enable path learning");
        assert!(baseline.state().executable_path_history_enabled());
        baseline.observe_execution(
            &execution(1, "controlled", Some("/opt/controlled"), "0"),
            Some("parent"),
            HostBaselineInputDisposition::Eligible,
        );
        let encoded = serde_json::to_vec(&baseline.state()).expect("state should encode");
        let state: HostBaselineState =
            serde_json::from_slice(&encoded).expect("state should decode");
        let mut restored = HostBaseline::from_state(state, 8, 1_024, 1, 1, 1, None)
            .expect("same-policy state should restore");
        assert!(restored.executable_path_history_enabled());
        assert!(restored.configure_executable_path_history(false).is_err());
        restored.reset();
        restored
            .configure_executable_path_history(false)
            .expect("reset removes retained observations before disabling");
        let cleared = restored.state();
        assert!(!cleared.executable_path_history_enabled());
        assert!(cleared.executable_path_frequency.is_empty());
        assert_eq!(cleared.retained_executable_path_observations, 0);

        let mut legacy = serde_json::to_value(cleared).expect("state should encode");
        legacy["schema_version"] = serde_json::Value::from(5);
        legacy
            .as_object_mut()
            .expect("state object")
            .remove("executable_path_history_enabled");
        let legacy: HostBaselineState =
            serde_json::from_value(legacy).expect("schema-five state should decode");
        assert!(
            !HostBaseline::from_state(legacy, 8, 1_024, 1, 1, 1, None)
                .expect("schema-five empty state should restore")
                .executable_path_history_enabled()
        );

        let mut populated_default = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        populated_default.observe_execution(
            &execution(2, "default", None, "0"),
            Some("parent"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(
            populated_default
                .configure_executable_path_history(true)
                .is_err()
        );
    }

    #[test]
    fn file_activity_baseline_is_lossless_exact_generation_and_persistent() {
        let mut baseline =
            HostBaseline::with_activity_and_decay(16, 8_192, 1, 1, 2, None, false, true);
        baseline.observe_execution(
            &execution(1, "editor", Some("/usr/bin/editor"), "1000"),
            Some("shell"),
            HostBaselineInputDisposition::Eligible,
        );
        let event = file_activity(2, b"/tmp/non-utf8-\xff");

        let unavailable = baseline
            .observe_file_activity(&event, None, HostBaselineInputDisposition::Eligible)
            .expect("file assessment should be active");
        assert_eq!(
            unavailable.process_file_path_frequency.class,
            HostBaselineFrequencyClass::Unavailable
        );
        assert_eq!(
            unavailable.learning_status,
            Some(HostBaselineLearningStatus::ContextUnavailable)
        );

        let rejected = baseline
            .observe_file_activity(
                &event,
                Some("editor"),
                HostBaselineInputDisposition::HighRisk,
            )
            .expect("file assessment should be active");
        assert_eq!(
            rejected.learning_status,
            Some(HostBaselineLearningStatus::HighRiskRejected)
        );

        for _ in 0..2 {
            baseline.observe_file_activity(
                &event,
                Some("editor"),
                HostBaselineInputDisposition::Eligible,
            );
        }
        let inspection = baseline.inspect(HostBaselineDimension::ProcessFilePath, 0, 16);
        assert_eq!(inspection.total_entries, 1);
        assert_eq!(inspection.entries[0].components[0], "editor");
        assert_eq!(
            inspection.entries[0].components[1],
            "unix_bytes|absolute|2f746d702f6e6f6e2d757466382dff"
        );
        assert_eq!(inspection.entries[0].observations, 2);
        assert_eq!(baseline.snapshot().file_learning_observations, 4);
        assert_eq!(baseline.snapshot().accepted_file_learning_observations, 2);
        assert!(baseline.seal());

        let known = baseline
            .observe_file_activity(
                &file_activity(3, b"/tmp/non-utf8-\xff"),
                Some("editor"),
                HostBaselineInputDisposition::Eligible,
            )
            .expect("file assessment should be active");
        assert_eq!(known.expectation, HostBaselineExpectation::Common);

        let state = baseline.state();
        let restored =
            HostBaseline::from_state_with_activity(state, 16, 8_192, 1, 1, 2, None, false, true)
                .expect("file baseline state should restore");
        assert_eq!(restored.snapshot(), baseline.snapshot());
        let restored_inspection = restored.inspect(HostBaselineDimension::ProcessFilePath, 0, 16);
        assert_eq!(restored_inspection.entries, inspection.entries);
    }

    #[test]
    fn sealed_baseline_distinguishes_common_rare_and_unseen_execution() {
        let mut baseline = HostBaseline::with_limits(16, 4_096, 6, 2, 3);
        for sequence in 1..=5 {
            baseline.observe_execution(
                &execution(sequence, "sshd", Some("/usr/sbin/sshd"), "0"),
                Some("systemd"),
                HostBaselineInputDisposition::Eligible,
            );
        }
        baseline.observe_execution(
            &execution(6, "cron", Some("/usr/sbin/cron"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(baseline.snapshot().maturity, HostBaselineMaturity::Ready);
        assert!(baseline.seal());

        let common = baseline.observe_execution(
            &execution(7, "sshd", Some("/usr/sbin/sshd"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(common.expectation, HostBaselineExpectation::Common);
        assert_eq!(common.process_frequency.observations, 5);
        assert_eq!(common.process_frequency.rarity_basis_points, Some(1_666));

        let rare = baseline.observe_execution(
            &execution(8, "cron", Some("/usr/sbin/cron"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(rare.expectation, HostBaselineExpectation::Rare);
        assert_eq!(rare.process_frequency.observations, 1);
        assert_eq!(rare.process_frequency.rarity_basis_points, Some(8_333));

        let unseen = baseline.observe_execution(
            &execution(9, "curl", Some("/usr/bin/curl"), "1000"),
            Some("bash"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(
            unseen.expectation,
            HostBaselineExpectation::PreviouslyUnseen
        );
        assert_eq!(
            unseen.process_frequency.class,
            HostBaselineFrequencyClass::PreviouslyUnseen
        );
        assert_eq!(unseen.process_frequency.rarity_basis_points, Some(10_000));
        assert_eq!(unseen.learning_status, None);
        assert_eq!(baseline.snapshot(), common.baseline);
    }

    #[test]
    fn high_risk_and_excluded_observations_cannot_poison_learning() {
        let mut baseline = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        let suspicious = execution(1, "payload", Some("/tmp/payload"), "1000");
        let high_risk = baseline.observe_execution(
            &suspicious,
            Some("curl"),
            HostBaselineInputDisposition::HighRisk,
        );
        assert_eq!(
            high_risk.learning_status,
            Some(HostBaselineLearningStatus::HighRiskRejected)
        );
        let excluded = baseline.observe_execution(
            &suspicious,
            Some("curl"),
            HostBaselineInputDisposition::AdministrativelyExcluded,
        );
        assert_eq!(
            excluded.learning_status,
            Some(HostBaselineLearningStatus::AdministrativelyExcluded)
        );
        let snapshot = baseline.snapshot();
        assert_eq!(snapshot.accepted_learning_observations, 0);
        assert_eq!(snapshot.retained_processes, 0);
        assert_eq!(snapshot.high_risk_rejections, 1);
        assert_eq!(snapshot.administrative_exclusions, 1);
        assert!(!baseline.seal());
    }

    #[test]
    fn capacity_rejection_is_atomic_across_dimensions() {
        let mut baseline = HostBaseline::with_limits(1, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", Some("/usr/sbin/sshd"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        let before = baseline.snapshot();
        let rejected = baseline.observe_execution(
            &execution(2, "cron", Some("/usr/sbin/cron"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(
            rejected.learning_status,
            Some(HostBaselineLearningStatus::CapacityRejected)
        );
        let after = baseline.snapshot();
        assert_eq!(
            after.accepted_learning_observations,
            before.accepted_learning_observations
        );
        assert_eq!(after.retained_processes, before.retained_processes);
        assert_eq!(
            after.retained_executable_paths,
            before.retained_executable_paths
        );
        assert_eq!(after.retained_parent_child_relationships, 1);
        assert_eq!(after.retained_user_process_relationships, 1);
        assert_eq!(after.capacity_rejections, 1);
    }

    #[test]
    fn outbound_network_learning_is_atomic_bounded_and_locally_inspectable() {
        let mut baseline = HostBaseline::with_network_and_decay(8, 4_096, 1, 1, 2, None, true);
        let event = network(10, 443, NetworkConnectionOutcome::Succeeded);
        let first = baseline
            .observe_network(&event, Some("curl"))
            .expect("enabled outbound network event should be assessed");
        assert_eq!(first.expectation, HostBaselineExpectation::Learning);
        assert_eq!(
            first.learning_status,
            Some(HostBaselineLearningStatus::Learned)
        );
        assert_eq!(first.baseline.accepted_network_learning_observations, 1);
        assert_eq!(first.baseline.retained_process_destination_relationships, 1);
        assert_eq!(first.baseline.retained_destination_ips, 1);
        assert_eq!(first.baseline.retained_destination_ports, 1);

        let second = baseline
            .observe_network(
                &network(11, 443, NetworkConnectionOutcome::Unknown),
                Some("curl"),
            )
            .expect("unknown UDP-like completion semantics remain eligible");
        assert_eq!(
            second.learning_status,
            Some(HostBaselineLearningStatus::Updated)
        );
        let inspected = baseline.inspect(HostBaselineDimension::ProcessDestination, 0, 8);
        assert_eq!(inspected.entries.len(), 1);
        assert_eq!(inspected.entries[0].components[0], "curl");
        assert_eq!(inspected.entries[0].components[1], "tcp|203.0.113.7:443");
        assert_eq!(inspected.entries[0].observations, 2);
    }

    #[test]
    fn network_baseline_excludes_inbound_and_failed_attempts_without_inventing_process_context() {
        let mut baseline = HostBaseline::with_network_and_decay(8, 4_096, 1, 1, 1, None, true);
        let mut inbound = network(20, 22, NetworkConnectionOutcome::Succeeded);
        inbound.direction = NetworkDirection::Inbound;
        assert!(baseline.observe_network(&inbound, Some("sshd")).is_none());

        let failed = baseline
            .observe_network(
                &network(21, 4444, NetworkConnectionOutcome::Failed),
                Some("scanner"),
            )
            .expect("failed outbound event should still be assessed");
        assert_eq!(
            failed.learning_status,
            Some(HostBaselineLearningStatus::PolicyExcluded)
        );
        assert_eq!(failed.baseline.network_policy_exclusions, 1);
        assert_eq!(failed.baseline.retained_destination_ips, 0);

        let no_command = baseline
            .observe_network(&network(22, 53, NetworkConnectionOutcome::Unknown), None)
            .expect("host destination dimensions do not require command context");
        assert_eq!(
            no_command.process_destination_frequency.class,
            HostBaselineFrequencyClass::Unavailable
        );
        assert_eq!(
            no_command
                .baseline
                .retained_process_destination_relationships,
            0
        );
        assert_eq!(no_command.baseline.retained_destination_ips, 1);
        assert_eq!(no_command.baseline.retained_destination_ports, 1);
    }

    #[test]
    fn sealed_network_baseline_classifies_without_admitting_unseen_destinations() {
        let mut baseline = HostBaseline::with_network_and_decay(8, 4_096, 1, 1, 2, None, true);
        baseline.observe_execution(
            &execution(1, "curl", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        baseline.observe_network(
            &network(2, 443, NetworkConnectionOutcome::Succeeded),
            Some("curl"),
        );
        baseline.observe_network(
            &network(3, 443, NetworkConnectionOutcome::Succeeded),
            Some("curl"),
        );
        assert!(baseline.seal());
        let common = baseline
            .observe_network(
                &network(4, 443, NetworkConnectionOutcome::Succeeded),
                Some("curl"),
            )
            .expect("known destination should be assessed");
        assert_eq!(common.expectation, HostBaselineExpectation::Common);
        let before = common.baseline;
        let unseen = baseline
            .observe_network(
                &network(5, 8443, NetworkConnectionOutcome::Succeeded),
                Some("curl"),
            )
            .expect("unseen destination should be assessed");
        assert_eq!(
            unseen.expectation,
            HostBaselineExpectation::PreviouslyUnseen
        );
        assert_eq!(unseen.baseline, before);
    }

    #[test]
    fn network_baseline_state_round_trip_requires_exact_opt_in_policy() {
        let mut baseline = HostBaseline::with_network_and_decay(8, 4_096, 1, 1, 1, None, true);
        baseline.observe_execution(
            &execution(1, "curl", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        baseline.observe_network(
            &network(2, 443, NetworkConnectionOutcome::Succeeded),
            Some("curl"),
        );
        assert!(baseline.seal());
        let encoded = serde_json::to_vec(&baseline.state()).expect("state should encode");
        let state: HostBaselineState =
            serde_json::from_slice(&encoded).expect("state should decode");
        let restored =
            HostBaseline::from_state_with_network(state.clone(), 8, 4_096, 1, 1, 1, None, true)
                .expect("network state should restore under the exact policy");
        assert_eq!(restored.snapshot(), baseline.snapshot());
        let error = HostBaseline::from_state_with_network(state, 8, 4_096, 1, 1, 1, None, false)
            .expect_err("disabling network policy over retained network state must fail closed");
        assert!(error.to_string().contains("policy"));
    }

    #[test]
    fn empty_learning_state_can_change_network_policy_but_observed_state_cannot() {
        let disabled = HostBaseline::with_network_and_decay(8, 4_096, 2, 2, 1, None, false);
        let mut legacy_empty = disabled.state();
        legacy_empty.schema_version = MAINTENANCE_HOST_BASELINE_STATE_SCHEMA_VERSION;
        let enabled =
            HostBaseline::from_state_with_network(legacy_empty, 8, 4_096, 2, 2, 1, None, true)
                .expect("an explicitly empty learning state may adopt the network opt-in");
        assert!(enabled.snapshot().network_activity_enabled);

        let mut observed = HostBaseline::with_network_and_decay(8, 4_096, 2, 2, 1, None, false);
        observed.observe_execution(
            &execution(1, "curl", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        let error =
            HostBaseline::from_state_with_network(observed.state(), 8, 4_096, 2, 2, 1, None, true)
                .expect_err(
                    "observed execution state must be reset before network learning is enabled",
                );
        assert!(error.to_string().contains("policy"));
    }

    #[test]
    fn excluded_execution_after_reset_blocks_activity_policy_migration() {
        let mut baseline = HostBaseline::with_network_and_decay(8, 4_096, 2, 2, 1, None, true);
        baseline.reset();
        let empty =
            HostBaseline::from_state_with_network(baseline.state(), 8, 4_096, 2, 2, 1, None, false)
                .expect("an empty reset checkpoint may adopt disabled network policy");
        assert!(!empty.snapshot().network_activity_enabled);
        baseline.observe_execution(
            &execution(1, "dactl", None, "0"),
            None,
            HostBaselineInputDisposition::AdministrativelyExcluded,
        );
        assert_eq!(baseline.snapshot().retained_processes, 0);
        assert_eq!(baseline.snapshot().administrative_exclusions, 1);
        HostBaseline::from_state_with_network(baseline.state(), 8, 4_096, 2, 2, 1, None, true)
            .expect("the checkpoint must remain loadable under its original policy");
        let error =
            HostBaseline::from_state_with_network(baseline.state(), 8, 4_096, 2, 2, 1, None, false)
                .expect_err(
                    "excluded post-reset activity must not silently permit policy migration",
                );
        assert!(error.to_string().contains("policy"));
    }

    #[test]
    fn immature_baseline_refuses_seal_and_reset_is_explicit() {
        let mut baseline = HostBaseline::with_limits(4, 1_024, 2, 2, 2);
        baseline.observe_execution(
            &execution(1, "sshd", None, "0"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(!baseline.seal());
        assert_eq!(baseline.snapshot().phase, HostBaselinePhase::Learning);
        baseline.reset();
        let snapshot = baseline.snapshot();
        assert_eq!(snapshot.learning_observations, 0);
        assert_eq!(snapshot.retained_processes, 0);
        assert_eq!(snapshot.maturity, HostBaselineMaturity::Building);
    }

    #[test]
    fn unavailable_context_is_not_mislabeled_as_unseen() {
        let mut baseline = HostBaseline::with_limits(4, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", None, "0"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let assessment = baseline.observe_execution(
            &execution(2, "sshd", None, "0"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(assessment.expectation, HostBaselineExpectation::Common);
        assert_eq!(
            assessment.executable_path_frequency.class,
            HostBaselineFrequencyClass::Unavailable
        );
        assert_eq!(
            assessment.parent_child_frequency.class,
            HostBaselineFrequencyClass::Unavailable
        );
    }

    #[test]
    fn inspection_is_sorted_paginated_bounded_and_read_only() {
        let mut baseline = HostBaseline::with_limits(16, 4_096, 3, 3, 1);
        for (sequence, command, parent) in [
            (1, "zeta", "systemd"),
            (2, "alpha", "shell"),
            (3, "middle", "systemd"),
        ] {
            baseline.observe_execution(
                &execution(
                    sequence,
                    command,
                    Some(&format!("/usr/bin/{command}")),
                    "1000",
                ),
                Some(parent),
                HostBaselineInputDisposition::Eligible,
            );
        }
        let before = baseline.snapshot();

        let first = baseline.inspect(HostBaselineDimension::Process, 0, 2);
        assert_eq!(first.total_entries, 3);
        assert_eq!(first.entries.len(), 2);
        assert_eq!(first.entries[0].components, ["alpha"]);
        assert_eq!(first.entries[1].components, ["middle"]);
        assert_eq!(first.next_offset, Some(2));

        let second = baseline.inspect(HostBaselineDimension::Process, 2, 2);
        assert_eq!(second.entries.len(), 1);
        assert_eq!(second.entries[0].components, ["zeta"]);
        assert_eq!(second.next_offset, None);

        let relationships = baseline.inspect(HostBaselineDimension::ParentChild, 0, 16);
        assert_eq!(relationships.entries[0].components.len(), 2);
        assert_eq!(relationships.total_entries, 3);
        assert_eq!(baseline.snapshot(), before);
    }

    #[test]
    fn execution_user_feature_sums_commands_is_sealed_read_only_and_survives_restore() {
        let mut baseline = HostBaseline::with_limits(16, 8192, 4, 3, 2);
        assert!(
            baseline
                .execution_user_frequency_for_features("1000")
                .is_none()
        );
        for (sequence, command, user) in [
            (1, "a", "1000"),
            (2, "b", "1000"),
            (3, "c", "1000"),
            (4, "d", "2000"),
        ] {
            baseline.observe_execution(
                &execution(sequence, command, None, user),
                None,
                HostBaselineInputDisposition::Eligible,
            );
        }
        baseline.observe_execution(
            &execution(5, "rejected", None, "3000"),
            None,
            HostBaselineInputDisposition::HighRisk,
        );
        assert!(
            baseline
                .execution_user_frequency_for_features("1000")
                .is_none()
        );
        assert!(baseline.seal());
        let before = baseline.state();
        for (user, count, class) in [
            ("1000", 3, HostBaselineFrequencyClass::Common),
            ("2000", 1, HostBaselineFrequencyClass::Rare),
            ("3000", 0, HostBaselineFrequencyClass::PreviouslyUnseen),
        ] {
            let result = baseline
                .execution_user_frequency_for_features(user)
                .expect("history");
            assert_eq!(
                (
                    result.observations,
                    result.dimension_observations,
                    result.class
                ),
                (count, 4, class)
            );
        }
        assert!(baseline.execution_user_frequency_for_features("").is_none());
        assert_eq!(baseline.state(), before);
        let restored =
            HostBaseline::from_state(before.clone(), 16, 8192, 4, 3, 2, None).expect("restored");
        assert_eq!(
            restored.execution_user_frequency_for_features("1000"),
            baseline.execution_user_frequency_for_features("1000")
        );
        assert_eq!(baseline.state(), before);
        baseline.reset();
        assert!(
            baseline
                .execution_user_frequency_for_features("1000")
                .is_none()
        );
    }

    #[test]
    fn rarity_basis_points_does_not_overflow_at_large_retained_counts() {
        let rare = super::frequency_assessment(Some(1), u64::MAX, 2, true);
        assert_eq!(rare.rarity_basis_points, Some(9999));
        let half = super::frequency_assessment(Some(u64::MAX / 2), u64::MAX, 2, true);
        assert_eq!(half.rarity_basis_points, Some(5000));
        let entire = super::frequency_assessment(Some(u64::MAX), u64::MAX, 2, true);
        assert_eq!(entire.rarity_basis_points, Some(0));
        let unseen = super::frequency_assessment(None, u64::MAX, 2, true);
        assert_eq!(unseen.rarity_basis_points, Some(10_000));
    }

    #[test]
    fn execution_user_lookup_respects_admission_capacity_and_empty_decayed_history() {
        let mut baseline = HostBaseline::with_limits(2, 8192, 2, 2, 2);
        for (sequence, command, user, disposition) in [
            (1, "one", "1000", HostBaselineInputDisposition::Eligible),
            (2, "two", "1000", HostBaselineInputDisposition::Eligible),
            (
                3,
                "overflow",
                "2000",
                HostBaselineInputDisposition::Eligible,
            ),
            (
                4,
                "excluded",
                "3000",
                HostBaselineInputDisposition::AdministrativelyExcluded,
            ),
        ] {
            baseline.observe_execution(
                &execution(sequence, command, None, user),
                None,
                disposition,
            );
        }
        assert!(baseline.seal());
        let before = baseline.state();
        assert_eq!(
            baseline
                .execution_user_frequency_for_features("1000")
                .expect("history")
                .observations,
            2
        );
        for user in ["2000", "3000"] {
            assert_eq!(
                baseline
                    .execution_user_frequency_for_features(user)
                    .expect("history")
                    .class,
                HostBaselineFrequencyClass::PreviouslyUnseen
            );
        }
        assert_eq!(baseline.state(), before);

        let mut decaying = HostBaseline::with_decay_half_life(2, 8192, 1, 1, 2, Some(1));
        let anchor = 1_000_000_000;
        decaying.observe_execution(
            &execution_at(1, anchor, "one", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(decaying.seal());
        assert_eq!(decaying.advance_decay(anchor + 2_000_000_000), 2);
        assert_eq!(decaying.snapshot().retained_user_process_observations, 0);
        assert!(
            decaying
                .execution_user_frequency_for_features("1000")
                .is_none()
        );
        assert!(
            decaying
                .execution_user_frequency_for_features("2000")
                .is_none()
        );
    }

    #[test]
    fn port_feature_lookup_is_protocol_specific_sealed_and_read_only() {
        let mut baseline = HostBaseline::with_network_and_decay(16, 4096, 1, 1, 2, None, true);
        assert!(
            baseline
                .destination_port_frequency_for_features(NetworkTransportProtocol::Tcp, 443)
                .is_none()
        );
        for (sequence, port) in [(1, 443), (2, 8443), (3, 443)] {
            baseline.observe_network(
                &network(sequence, port, NetworkConnectionOutcome::Succeeded),
                Some("client"),
            );
        }
        let mut udp = network(4, 443, NetworkConnectionOutcome::Succeeded);
        udp.protocol = NetworkTransportProtocol::Udp;
        udp.destination.address = "192.0.2.99".parse().expect("address");
        baseline.observe_network(&udp, None);
        baseline.observe_network(
            &network(5, 9999, NetworkConnectionOutcome::Failed),
            Some("client"),
        );
        baseline.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let before = baseline.state();
        for (protocol, port, observations, rarity) in [
            (NetworkTransportProtocol::Tcp, 443, 2, 5000),
            (NetworkTransportProtocol::Tcp, 8443, 1, 7500),
            (NetworkTransportProtocol::Udp, 443, 1, 7500),
            (NetworkTransportProtocol::Udp, 8443, 0, 10_000),
            (NetworkTransportProtocol::Tcp, 9999, 0, 10_000),
        ] {
            let frequency = baseline
                .destination_port_frequency_for_features(protocol, port)
                .expect("history");
            assert_eq!(frequency.observations, observations);
            assert_eq!(frequency.dimension_observations, 4);
            assert_eq!(frequency.rarity_basis_points, Some(rarity));
        }
        assert_eq!(baseline.state(), before);
        baseline.reset();
        assert!(
            baseline
                .destination_port_frequency_for_features(NetworkTransportProtocol::Tcp, 443)
                .is_none()
        );
        baseline.observe_execution(
            &execution(2, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        assert!(
            baseline
                .destination_port_frequency_for_features(NetworkTransportProtocol::Tcp, 443)
                .is_none()
        );
        let mut disabled = HostBaseline::with_limits(16, 4096, 1, 1, 1);
        disabled.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(disabled.seal());
        assert!(
            disabled
                .destination_port_frequency_for_features(NetworkTransportProtocol::Tcp, 443)
                .is_none()
        );
    }

    #[test]
    fn destination_feature_lookup_is_opt_in_sealed_scoped_and_read_only() {
        let event = network(10, 443, NetworkConnectionOutcome::Succeeded);
        let mut baseline = HostBaseline::with_network_and_decay(16, 4096, 1, 1, 2, None, true);
        baseline.observe_network(&event, Some("client"));
        assert!(
            baseline
                .destination_ip_frequency_for_features(event.destination)
                .is_none()
        );
        baseline.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let before = baseline.state();
        let mut same = event.destination;
        same.port = 8443;
        assert_eq!(
            baseline
                .destination_ip_frequency_for_features(same)
                .map(|f| f.observations),
            Some(1)
        );
        let mut unknown = event.destination;
        unknown.address = "192.0.2.99".parse().expect("test address");
        assert_eq!(
            baseline
                .destination_ip_frequency_for_features(unknown)
                .map(|f| f.class),
            Some(HostBaselineFrequencyClass::PreviouslyUnseen)
        );
        assert_eq!(baseline.state(), before);
        baseline.reset();
        assert!(
            baseline
                .destination_ip_frequency_for_features(same)
                .is_none()
        );
        baseline.observe_execution(
            &execution(2, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        assert!(
            baseline
                .destination_ip_frequency_for_features(same)
                .is_none()
        );
        let mut disabled = HostBaseline::with_limits(16, 4096, 1, 1, 1);
        disabled.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(disabled.seal());
        assert!(
            disabled
                .destination_ip_frequency_for_features(same)
                .is_none()
        );

        let mut scoped = HostBaseline::with_network_and_decay(16, 4096, 1, 1, 2, None, true);
        let mut ipv6 = event.clone();
        ipv6.destination.address = "fe80::1".parse().expect("test address");
        ipv6.destination.ipv6_scope_id = Some(2);
        scoped.observe_network(&ipv6, None);
        scoped.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(scoped.seal());
        assert_eq!(
            scoped
                .destination_ip_frequency_for_features(ipv6.destination)
                .map(|f| f.observations),
            Some(1)
        );
        ipv6.destination.ipv6_scope_id = Some(3);
        assert_eq!(
            scoped
                .destination_ip_frequency_for_features(ipv6.destination)
                .map(|f| f.observations),
            Some(0)
        );
    }

    #[test]
    fn address_rarity_aggregates_ports_protocols_and_commands_without_mutation() {
        let mut baseline = HostBaseline::with_network_and_decay(16, 4096, 1, 1, 2, None, true);
        let common = network(10, 443, NetworkConnectionOutcome::Succeeded);
        baseline.observe_network(&common, Some("first"));
        let mut other = common.clone();
        other.protocol = NetworkTransportProtocol::Udp;
        other.destination.port = 8443;
        baseline.observe_network(&other, Some("second"));
        let mut rare = common.clone();
        rare.destination.address = "192.0.2.99".parse().expect("test address");
        baseline.observe_network(&rare, Some("third"));
        baseline.observe_execution(
            &execution(1, "client", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let before = baseline.state();
        let mut unseen = common.destination;
        unseen.address = "192.0.2.100".parse().expect("test address");
        for (destination, count, rarity) in [
            (common.destination, 2, 3333),
            (other.destination, 2, 3333),
            (rare.destination, 1, 6666),
            (unseen, 0, 10_000),
        ] {
            let frequency = baseline
                .destination_ip_frequency_for_features(destination)
                .expect("sealed address history");
            assert_eq!(frequency.observations, count);
            assert_eq!(frequency.dimension_observations, 3);
            assert_eq!(frequency.rarity_basis_points, Some(rarity));
        }
        assert_eq!(baseline.state(), before);
    }

    #[test]
    fn path_feature_lookup_is_exact_sealed_read_only_and_excludes_rejected_input() {
        let mut baseline = HostBaseline::with_limits(16, 4096, 3, 2, 2);
        assert!(
            baseline
                .executable_path_frequency_for_features("/opt/common")
                .is_none()
        );
        for (sequence, command, path) in [
            (1, "common", "/opt/common"),
            (2, "alias", "/opt/common"),
            (3, "rare", "/opt/rare"),
        ] {
            baseline.observe_execution(
                &execution(sequence, command, Some(path), "1000"),
                None,
                HostBaselineInputDisposition::Eligible,
            );
        }
        baseline.observe_execution(
            &execution(4, "excluded", Some("/opt/excluded"), "1000"),
            None,
            HostBaselineInputDisposition::AdministrativelyExcluded,
        );
        baseline.observe_execution(
            &execution(5, "high", Some("/opt/high"), "1000"),
            None,
            HostBaselineInputDisposition::HighRisk,
        );
        assert!(
            baseline
                .executable_path_frequency_for_features("/opt/common")
                .is_none()
        );
        assert!(baseline.seal());
        let before = baseline.state();
        for (path, count, rarity) in [
            ("/opt/common", 2, 3333),
            ("/opt/rare", 1, 6666),
            ("/opt/alias", 0, 10_000),
            ("/opt/excluded", 0, 10_000),
            ("/opt/high", 0, 10_000),
        ] {
            let frequency = baseline
                .executable_path_frequency_for_features(path)
                .expect("history");
            assert_eq!(frequency.observations, count);
            assert_eq!(frequency.dimension_observations, 3);
            assert_eq!(frequency.rarity_basis_points, Some(rarity));
        }
        assert_eq!(baseline.state(), before);
        baseline.reset();
        assert!(
            baseline
                .executable_path_frequency_for_features("/opt/common")
                .is_none()
        );
        let mut empty = HostBaseline::with_limits(16, 4096, 1, 1, 1);
        empty.observe_execution(
            &execution(1, "no-path", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(empty.seal());
        assert!(
            empty
                .executable_path_frequency_for_features("/opt/common")
                .is_none()
        );
    }

    #[test]
    fn feature_parent_child_lookup_requires_sealed_exact_history_and_is_read_only() {
        let mut baseline = HostBaseline::with_limits(16, 4_096, 2, 1, 2);
        for sequence in 1..=2 {
            baseline.observe_execution(
                &execution(sequence, "worker", None, "1000"),
                Some("nginx"),
                HostBaselineInputDisposition::Eligible,
            );
        }
        assert!(
            baseline
                .parent_child_frequency_for_features("nginx", "worker")
                .is_none(),
            "learning state cannot answer a seen-before feature"
        );
        assert!(baseline.seal());
        let before = baseline.state();

        let known = baseline.parent_child_frequency_for_features("nginx", "worker");
        assert_eq!(
            known.map(|assessment| assessment.class),
            Some(HostBaselineFrequencyClass::Common)
        );
        assert_eq!(known.map(|assessment| assessment.observations), Some(2));
        let unseen = baseline.parent_child_frequency_for_features("sshd", "worker");
        assert_eq!(
            unseen.map(|assessment| assessment.class),
            Some(HostBaselineFrequencyClass::PreviouslyUnseen)
        );
        assert_eq!(unseen.map(|assessment| assessment.observations), Some(0));
        assert_eq!(
            baseline.state(),
            before,
            "lookups must not change baseline state"
        );

        baseline.reset();
        assert!(
            baseline
                .parent_child_frequency_for_features("nginx", "worker")
                .is_none()
        );

        let mut no_parent = HostBaseline::with_limits(16, 4_096, 1, 1, 1);
        no_parent.observe_execution(
            &execution(3, "worker", None, "1000"),
            None,
            HostBaselineInputDisposition::Eligible,
        );
        assert!(no_parent.seal());
        assert!(
            no_parent
                .parent_child_frequency_for_features("nginx", "worker")
                .is_none()
        );
    }

    #[test]
    fn persisted_state_round_trip_preserves_exact_monitoring_frequencies() {
        let mut baseline = HostBaseline::with_limits(16, 4_096, 2, 2, 1);
        baseline.observe_execution(
            &execution(1, "sshd", Some("/usr/sbin/sshd"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        baseline.observe_execution(
            &execution(2, "cron", Some("/usr/sbin/cron"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let state = baseline.state();
        let encoded = serde_json::to_vec(&state).expect("state should encode");
        let decoded: HostBaselineState =
            serde_json::from_slice(&encoded).expect("state should decode");
        let restored = HostBaseline::from_state(decoded, 16, 4_096, 2, 2, 1, None)
            .expect("valid state should restore");

        assert_eq!(restored.snapshot(), baseline.snapshot());
        for dimension in [
            HostBaselineDimension::Process,
            HostBaselineDimension::ExecutablePath,
            HostBaselineDimension::ParentChild,
            HostBaselineDimension::UserProcess,
        ] {
            assert_eq!(
                restored.inspect(dimension, 0, 16),
                baseline.inspect(dimension, 0, 16)
            );
        }
    }

    #[test]
    fn exact_path_maintenance_admission_is_explicit_atomic_and_persistent() {
        let mut baseline = HostBaseline::with_limits(16, 4_096, 2, 2, 2);
        for (sequence, command) in [(1, "sshd"), (2, "cron")] {
            baseline.observe_execution(
                &execution(sequence, command, None, "0"),
                Some("systemd"),
                HostBaselineInputDisposition::Eligible,
            );
        }
        assert!(baseline.seal());
        let accepted_learning = baseline.snapshot().accepted_learning_observations;
        let software = execution(3, "vendor-agent", None, "0");

        let ordinary = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(
            ordinary.expectation,
            HostBaselineExpectation::PreviouslyUnseen
        );
        assert_eq!(ordinary.learning_status, None);
        assert_eq!(ordinary.baseline.maintenance_admissions, 0);

        let high_risk = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::HighRisk,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(high_risk.learning_status, None);
        assert_eq!(high_risk.baseline, ordinary.baseline);

        let maintenance_high_risk = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::MaintenanceHighRisk,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(
            maintenance_high_risk.learning_status,
            Some(HostBaselineLearningStatus::HighRiskRejected)
        );
        assert_eq!(maintenance_high_risk.baseline.high_risk_rejections, 0);
        assert_eq!(maintenance_high_risk.baseline.maintenance_admissions, 0);
        assert!(
            baseline
                .inspect(HostBaselineDimension::ExecutablePath, 0, 16)
                .entries
                .is_empty()
        );

        let maintenance_excluded = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(
            maintenance_excluded.learning_status,
            Some(HostBaselineLearningStatus::AdministrativelyExcluded)
        );
        assert_eq!(maintenance_excluded.baseline.administrative_exclusions, 0);
        assert_eq!(maintenance_excluded.baseline.maintenance_admissions, 0);

        let admitted = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::MaintenanceApproved,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(
            admitted.expectation,
            HostBaselineExpectation::PreviouslyUnseen
        );
        assert_eq!(
            admitted.learning_status,
            Some(HostBaselineLearningStatus::MaintenanceLearned)
        );
        assert_eq!(admitted.baseline.maintenance_admissions, 1);
        assert_eq!(
            admitted.baseline.accepted_learning_observations,
            accepted_learning
        );
        let paths = baseline.inspect(HostBaselineDimension::ExecutablePath, 0, 16);
        assert_eq!(paths.entries.len(), 1);
        assert_eq!(
            paths.entries[0].components,
            ["/opt/vendor/bin/vendor-agent"]
        );

        let repeated = baseline.observe_execution_with_resolved_path(
            &software,
            Some("systemd"),
            HostBaselineInputDisposition::MaintenanceApproved,
            Some("/opt/vendor/bin/vendor-agent"),
        );
        assert_eq!(repeated.expectation, HostBaselineExpectation::Rare);
        assert_eq!(
            repeated.learning_status,
            Some(HostBaselineLearningStatus::MaintenanceUpdated)
        );
        assert_eq!(repeated.baseline.maintenance_admissions, 2);

        let encoded = serde_json::to_vec(&baseline.state()).expect("state should encode");
        let decoded: HostBaselineState =
            serde_json::from_slice(&encoded).expect("state should decode");
        let restored = HostBaseline::from_state(decoded, 16, 4_096, 2, 2, 2, None)
            .expect("maintenance-admitted state should restore");
        assert_eq!(restored.snapshot(), baseline.snapshot());
    }

    #[test]
    fn maintenance_capacity_rejection_does_not_partially_admit() {
        let mut baseline = HostBaseline::with_limits(1, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", None, "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let before = baseline.snapshot();
        let rejected = baseline.observe_execution_with_resolved_path(
            &execution(2, "new-tool", None, "1000"),
            Some("shell"),
            HostBaselineInputDisposition::MaintenanceApproved,
            Some("/opt/new-tool"),
        );
        assert_eq!(
            rejected.learning_status,
            Some(HostBaselineLearningStatus::MaintenanceCapacityRejected)
        );
        assert_eq!(rejected.baseline.maintenance_admissions, 0);
        assert_eq!(rejected.baseline.maintenance_capacity_rejections, 1);
        assert_eq!(
            rejected.baseline.retained_processes,
            before.retained_processes
        );
        assert_eq!(
            rejected.baseline.retained_executable_paths,
            before.retained_executable_paths
        );
    }

    #[test]
    fn persisted_state_rejects_policy_mismatch_and_counter_tampering() {
        let mut baseline = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", Some("/usr/sbin/sshd"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        let state = baseline.state();
        let mismatch = HostBaseline::from_state(state.clone(), 9, 1_024, 1, 1, 1, None)
            .expect_err("policy mismatch must fail closed");
        assert!(mismatch.to_string().contains("does not match"));

        let mut value = serde_json::to_value(state).expect("state should encode");
        value["accepted_learning_observations"] = serde_json::Value::from(2);
        let tampered: HostBaselineState =
            serde_json::from_value(value).expect("tampered shape should decode");
        let error = HostBaseline::from_state(tampered, 8, 1_024, 1, 1, 1, None)
            .expect_err("counter mismatch must fail closed");
        assert!(error.to_string().contains("inconsistent"));
    }

    #[test]
    fn decay_halves_counts_expires_stale_keys_and_refreshes_only_known_behavior() {
        let mut baseline = HostBaseline::with_decay_half_life(16, 4_096, 5, 2, 2, Some(10));
        let anchor = 1_000_000_000_000u64;
        for sequence in 1..=4 {
            baseline.observe_execution(
                &execution_at(
                    sequence,
                    anchor + sequence,
                    "steady",
                    Some("/usr/bin/steady"),
                    "1000",
                ),
                Some("service"),
                HostBaselineInputDisposition::Eligible,
            );
        }
        baseline.observe_execution(
            &execution_at(5, anchor + 5, "stale", Some("/usr/bin/stale"), "1000"),
            Some("service"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());

        let after_half_life = anchor + 10_000_000_001;
        let recurring = baseline.observe_execution(
            &execution_at(
                6,
                after_half_life,
                "steady",
                Some("/usr/bin/steady"),
                "1000",
            ),
            Some("service"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(recurring.decay_cycles_applied, 1);
        assert!(recurring.monitoring_refreshed);
        assert_eq!(recurring.expectation, HostBaselineExpectation::Common);
        assert_eq!(recurring.process_frequency.observations, 2);

        let expired = baseline.observe_execution(
            &execution_at(
                7,
                after_half_life + 1,
                "stale",
                Some("/usr/bin/stale"),
                "1000",
            ),
            Some("service"),
            HostBaselineInputDisposition::Eligible,
        );
        assert_eq!(expired.decay_cycles_applied, 0);
        assert!(!expired.monitoring_refreshed);
        assert_eq!(
            expired.expectation,
            HostBaselineExpectation::PreviouslyUnseen
        );

        let rejected_refresh = baseline.observe_execution(
            &execution_at(
                8,
                after_half_life + 2,
                "steady",
                Some("/usr/bin/steady"),
                "1000",
            ),
            Some("service"),
            HostBaselineInputDisposition::HighRisk,
        );
        assert!(!rejected_refresh.monitoring_refreshed);

        let snapshot = baseline.snapshot();
        assert_eq!(snapshot.decay_cycles_applied, 1);
        assert_eq!(snapshot.decayed_entries_removed, 4);
        assert_eq!(snapshot.monitoring_refreshes, 1);
        assert_eq!(snapshot.retained_processes, 1);
        assert_eq!(snapshot.retained_process_observations, 3);
        assert_eq!(snapshot.maturity, HostBaselineMaturity::Ready);

        let encoded = serde_json::to_vec(&baseline.state()).expect("state should encode");
        let decoded: HostBaselineState =
            serde_json::from_slice(&encoded).expect("state should decode");
        let restored = HostBaseline::from_state(decoded, 16, 4_096, 5, 2, 2, Some(10))
            .expect("decayed monitoring state should restore");
        assert_eq!(restored.snapshot(), snapshot);
        assert_eq!(
            restored.inspect(HostBaselineDimension::Process, 0, 16),
            baseline.inspect(HostBaselineDimension::Process, 0, 16)
        );
    }

    #[test]
    fn legacy_state_restores_only_while_decay_is_disabled() {
        let mut baseline = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", Some("/usr/sbin/sshd"), "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let mut value = serde_json::to_value(baseline.state()).expect("state should encode");
        value["schema_version"] = serde_json::Value::from(1);
        for field in [
            "decay_half_life_seconds",
            "decay_anchor_unix_ns",
            "decay_cycles_applied",
            "decayed_entries_removed",
            "monitoring_refreshes",
            "sealed_process_commands",
            "retained_process_observations",
            "retained_executable_path_observations",
            "retained_parent_child_observations",
            "retained_user_process_observations",
            "maintenance_admissions",
            "maintenance_capacity_rejections",
        ] {
            value
                .as_object_mut()
                .expect("state should be an object")
                .remove(field);
        }
        let legacy: HostBaselineState =
            serde_json::from_value(value.clone()).expect("legacy state should decode");
        let restored = HostBaseline::from_state(legacy, 8, 1_024, 1, 1, 1, None)
            .expect("legacy state should restore without decay");
        assert_eq!(restored.snapshot().phase, HostBaselinePhase::Monitoring);

        let legacy: HostBaselineState =
            serde_json::from_value(value).expect("legacy state should decode again");
        let error = HostBaseline::from_state(legacy, 8, 1_024, 1, 1, 1, Some(60))
            .expect_err("enabling decay over legacy state must require an explicit reset");
        assert!(error.to_string().contains("legacy"));
    }

    #[test]
    fn schema_two_state_upgrades_with_zero_maintenance_counters() {
        let mut baseline = HostBaseline::with_limits(8, 1_024, 1, 1, 1);
        baseline.observe_execution(
            &execution(1, "sshd", None, "0"),
            Some("systemd"),
            HostBaselineInputDisposition::Eligible,
        );
        assert!(baseline.seal());
        let mut value = serde_json::to_value(baseline.state()).expect("state should encode");
        value["schema_version"] = serde_json::Value::from(2);
        for field in ["maintenance_admissions", "maintenance_capacity_rejections"] {
            value
                .as_object_mut()
                .expect("state should be an object")
                .remove(field);
        }
        let prior: HostBaselineState =
            serde_json::from_value(value).expect("schema-2 state should decode");
        let restored = HostBaseline::from_state(prior, 8, 1_024, 1, 1, 1, None)
            .expect("schema-2 state should upgrade");
        assert_eq!(restored.snapshot().maintenance_admissions, 0);
        assert_eq!(
            restored.state().schema_version(),
            HOST_BASELINE_STATE_SCHEMA_VERSION
        );
    }

    fn execution(
        sequence: u64,
        command: &str,
        path: Option<&str>,
        user_id: &str,
    ) -> ProcessExecEvent {
        ProcessExecEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: format!("exec:boot-1:{sequence}:42:42"),
            timestamp: EventTimestamp {
                observed_unix_ns: sequence,
                source_monotonic_ns: Some(sequence),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: Some("host-1".to_owned()),
                boot_session_id: "boot-1".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(sequence),
            },
            parent: Some(ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 1,
                start_time_monotonic_ns: Some(1),
            }),
            user: UserIdentity {
                user_id: user_id.to_owned(),
                primary_group_id: Some(user_id.to_owned()),
            },
            executable: ExecutableIdentity {
                command: command.to_owned(),
                path: path.map(str::to_owned),
                arguments: None,
                backing: None,
                backing_evidence: None,
            },
            platform: None,
        }
    }

    fn network(sequence: u64, port: u16, outcome: NetworkConnectionOutcome) -> NetworkConnectEvent {
        NetworkConnectEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: format!("network:boot-1:{sequence}:42:42"),
            timestamp: EventTimestamp {
                observed_unix_ns: sequence,
                source_monotonic_ns: Some(sequence),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: Some("host-1".to_owned()),
                boot_session_id: "boot-1".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(1),
            },
            protocol: NetworkTransportProtocol::Tcp,
            source: (outcome == NetworkConnectionOutcome::Succeeded).then_some(NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                port: 50_000,
                ipv6_scope_id: None,
            }),
            destination: NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                port,
                ipv6_scope_id: None,
            },
            direction: NetworkDirection::Outbound,
            outcome,
        }
    }

    fn file_activity(sequence: u64, path: &[u8]) -> FileActivityEvent {
        FileActivityEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: format!("file:boot-1:{sequence}:42:1:{sequence}"),
            timestamp: EventTimestamp {
                observed_unix_ns: sequence,
                source_monotonic_ns: None,
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: Some("host-1".to_owned()),
                boot_session_id: "boot-1".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(1),
            },
            operation: FileOperation::ContentModified,
            path: FilePath::from_unix_bytes(path.to_vec()).expect("path should be valid"),
            previous_path: None,
            object_type: FileObjectType::RegularFile,
            platform: None,
        }
    }

    fn execution_at(
        sequence: u64,
        observed_unix_ns: u64,
        command: &str,
        path: Option<&str>,
        user_id: &str,
    ) -> ProcessExecEvent {
        let mut event = execution(sequence, command, path, user_id);
        event.timestamp.observed_unix_ns = observed_unix_ns;
        event
    }
}
