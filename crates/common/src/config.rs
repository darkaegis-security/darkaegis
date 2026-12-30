//! Versioned agent configuration loading and validation.

use std::collections::HashSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

/// Configuration schema understood by this version of the agent.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default system-wide configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/darkaegis/darkaegis.toml";

/// Default local control socket created by the agent.
pub const DEFAULT_SOCKET_PATH: &str = "/run/darkaegis/agent.sock";

/// Default installed path of the Linux process-telemetry eBPF object.
pub const DEFAULT_PROCESS_EBPF_OBJECT_PATH: &str = "/usr/lib/darkaegis/ebpf/darkaegis-ebpf";

/// Optional CO-RE object for exact current-exec metadata, built without test controls.
pub const DEFAULT_CURRENT_EXEC_OBJECT_PATH: &str =
    "/usr/lib/darkaegis/ebpf/darkaegis-current-exec.bpf.o";

/// Optional GPL same-hook observer reusing the main collector's fork map.
pub const DEFAULT_GRAPH_EXEC_OBJECT_PATH: &str =
    "/usr/lib/darkaegis/ebpf/darkaegis-graph-exec.bpf.o";

/// Optional GPL source for post-success exec arguments; never attached by default.
pub const DEFAULT_EXEC_ARGUMENTS_OBJECT_PATH: &str =
    "/usr/lib/darkaegis/ebpf/darkaegis-exec-arguments.bpf.o";

/// Optional isolated all-process resolved-exec observer; not packaged yet.
pub const DEFAULT_RESOLVED_EXEC_OBJECT_PATH: &str =
    "/usr/lib/darkaegis/ebpf/darkaegis-resolved-exec.bpf.o";

/// Default cgroup-v2 subtree observed by Linux network telemetry.
pub const DEFAULT_NETWORK_CGROUP_PATH: &str = "/sys/fs/cgroup";

/// Maximum accepted size of one local IPC request.
pub const DEFAULT_MAX_IPC_REQUEST_BYTES: usize = 4_096;

/// Number of normalized events retained for each live local subscriber.
pub const DEFAULT_EVENT_STREAM_CAPACITY: usize = 1_024;

/// Default bounded userspace queue for normalized network events.
pub const DEFAULT_NETWORK_QUEUE_CAPACITY: usize = 4_096;

/// Smallest accepted userspace network-event queue.
pub const MIN_NETWORK_QUEUE_CAPACITY: usize = 64;

/// Largest accepted userspace network-event queue.
pub const MAX_NETWORK_QUEUE_CAPACITY: usize = 65_536;

/// Default duplicate-suppression window for repeated UDP destinations.
pub const DEFAULT_UDP_DUPLICATE_WINDOW_SECONDS: u64 = 30;

/// Largest accepted UDP duplicate-suppression window.
pub const MAX_UDP_DUPLICATE_WINDOW_SECONDS: u64 = 3_600;

/// Default bounded userspace queue for normalized filesystem events.
pub const DEFAULT_FILESYSTEM_QUEUE_CAPACITY: usize = 4_096;

/// Smallest accepted userspace filesystem-event queue.
pub const MIN_FILESYSTEM_QUEUE_CAPACITY: usize = 64;

/// Largest accepted userspace filesystem-event queue.
pub const MAX_FILESYSTEM_QUEUE_CAPACITY: usize = 65_536;

/// Maximum number of administrator-supplied filesystem watch roots.
pub const MAX_ADDITIONAL_FILESYSTEM_PATHS: usize = 64;

/// Default queue for executable-image enrichment candidates.
pub const DEFAULT_EXECUTABLE_IMAGE_QUEUE_CAPACITY: usize = 256;

/// Smallest accepted executable-image enrichment queue.
pub const MIN_EXECUTABLE_IMAGE_QUEUE_CAPACITY: usize = 64;

/// Largest accepted executable-image enrichment queue.
pub const MAX_EXECUTABLE_IMAGE_QUEUE_CAPACITY: usize = 4_096;

/// Default maximum distinct keys retained in each host-baseline dimension.
pub const DEFAULT_HOST_BASELINE_ENTRIES_PER_DIMENSION: usize = 4_096;

/// Default combined byte budget for retained host-baseline keys.
pub const DEFAULT_HOST_BASELINE_KEY_BYTES: usize = 16 * 1_024 * 1_024;

/// Default eligible execution observations required before automatic sealing.
pub const DEFAULT_HOST_BASELINE_LEARNING_OBSERVATIONS: u64 = 1_000;

/// Default distinct process commands required before automatic sealing.
pub const DEFAULT_HOST_BASELINE_PROCESS_COMMANDS: usize = 10;

/// Default count at which an observed host-baseline key is considered common.
pub const DEFAULT_HOST_BASELINE_COMMON_OBSERVATIONS: u64 = 5;

/// Default interval between durable host-baseline checkpoints.
pub const DEFAULT_HOST_BASELINE_CHECKPOINT_INTERVAL_SECONDS: u64 = 60;

const MAX_HOST_BASELINE_ENTRIES_PER_DIMENSION: usize = 65_536;
const MAX_HOST_BASELINE_KEY_BYTES: usize = 256 * 1_024 * 1_024;
const MAX_HOST_BASELINE_LEARNING_OBSERVATIONS: u64 = 10_000_000;
const MAX_HOST_BASELINE_EXCLUSIONS: usize = 1_024;
const MAX_HOST_BASELINE_COMMAND_BYTES: usize = 256;
const MAX_HOST_BASELINE_EXCLUDED_PATH_BYTES: usize = 4_096;
const MAX_HOST_BASELINE_EXCLUDED_PATH_TOTAL_BYTES: usize = 1_024 * 1_024;
const MAX_HOST_BASELINE_STATE_PATH_BYTES: usize = 4_096;
const MAX_HOST_BASELINE_CHECKPOINT_INTERVAL_SECONDS: u64 = 3_600;
const MAX_HOST_BASELINE_DECAY_HALF_LIFE_SECONDS: u64 = 31_536_000;
const MAX_ALERT_HISTORY_STATE_PATH_BYTES: usize = 4_096;
const MAX_ALERT_HISTORY_CHECKPOINT_INTERVAL_SECONDS: u64 = 60;
const MAX_ALERT_HISTORY_RETENTION_DAYS: u16 = 30;
const MAX_LOCAL_ALERT_STORE_PATH_BYTES: usize = 4_096;

/// Complete versioned agent configuration.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Schema version used to reject incompatible configuration safely.
    pub schema_version: u32,
    /// Daemon lifecycle, logging, and local IPC settings.
    #[serde(default)]
    pub agent: AgentConfig,
    /// Telemetry modules requested by the administrator.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// Opt-in host-local execution-frequency learning and assessment.
    #[serde(default)]
    pub baseline: HostBaselineConfig,
    /// Separately opt-in protected local cache of recent alert summaries.
    #[serde(default)]
    pub alert_history: AlertHistoryConfig,
    /// Separately opt-in full-alert storage; never implied by collection or summary history.
    #[serde(default)]
    pub local_alert_store: LocalAlertStoreConfig,
    /// Default-off persistent local canonical event history for investigation.
    #[serde(default)]
    pub event_history: EventHistoryConfig,

    /// Default-off, host-local execution permission policy.
    #[serde(default)]
    pub prevention: PreventionConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            agent: AgentConfig::default(),
            telemetry: TelemetryConfig::default(),
            baseline: HostBaselineConfig::default(),
            alert_history: AlertHistoryConfig::default(),
            local_alert_store: LocalAlertStoreConfig::default(),
            event_history: EventHistoryConfig::default(),

            prevention: PreventionConfig::default(),
        }
    }
}

/// Explicit local permission policy. Hashing executable contents requires opt-in.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PreventionConfig {
    /// Restrict ordinary writes from one configured service to one file.
    pub file_write: FileWritePolicy,
    /// Additional named service policies, up to eight service scopes including the legacy profile; every profile has independent controls and evidence paths.
    pub workload_profiles: WorkloadProfileCatalog,
    /// Explicit leased network containment; disabled unless locally configured.
    pub network_isolation: NetworkIsolationConfig,
    /// Default-off response to a completed verified workload behavior chain.
    pub behavior_response: BehaviorResponseConfig,
    /// Default-off audit of child executable identities in one verified system service.
    pub workload: WorkloadAuditConfig,
    /// Local execution policy, disabled unless explicitly configured.
    pub execution: ExecutionPreventionConfig,
}

/// First-write permission policy for one service cgroup and one file identity.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct FileWritePolicy {
    /// Off detaches the guard, Audit records matching changes, and Enforce denies writes, truncation, replacement, removal and new writable shared mappings.
    pub mode: ExecutionPreventionMode,
    /// Exact service directly under system.slice, for example example.service.
    pub service_unit: String,
    /// Absolute path of the existing regular file to protect. Its parent directories must be root-managed.
    pub path: Option<PathBuf>,
    /// Optional printable explanation included in findings.
    pub reason: Option<String>,
}

impl FileWritePolicy {
    fn validate(&self) -> Result<(), ConfigError> {
        let active = self.mode != ExecutionPreventionMode::Off;
        let unit = &self.service_unit;
        if (active || !unit.is_empty()) && (unit.len() > 128 || !unit.ends_with(".service")
            || unit.starts_with('-') || unit == ".service" || !unit.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.@".contains(&b))) {
            return Err(ConfigError::Validation("prevention.file_write.service_unit requires an exact system service name".into()));
        }
        if (active && self.path.is_none()) || self.path.as_ref().is_some_and(|p| !mutation_path(p,512)) {
            return Err(ConfigError::Validation("prevention.file_write.path requires an absolute file path without traversal".into()));
        }
        if self.reason.as_ref().is_some_and(|r| r.trim().is_empty() || r.len()>160 || r.chars().any(char::is_control)) {
            return Err(ConfigError::Validation("prevention.file_write.reason must be 1–160 printable bytes".into()));
        }
        Ok(())
    }
}

/// Stable profile IDs mapped to independently scoped policies.
pub type WorkloadProfileCatalog = std::collections::BTreeMap<String, WorkloadProfileConfig>;

/// A named policy reuses the same source and identity requirements as the legacy profile.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkloadProfileConfig {
    /// Exact service identity and its allowed/exception executable identities.
    pub workload: WorkloadAuditConfig,
    /// Independent Off/Audit/Enforce policy, maintenance, limits and protected state paths.
    pub behavior_response: BehaviorResponseConfig,
}

/// IDs are safe stable selectors, never paths or implicit service-name trust.
pub fn valid_workload_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        && !matches!(
            id,
            "default" | "all" | "__proto__" | "constructor" | "prototype"
        )
}

impl Config {
    /// Select one named policy without inheriting another profile's state or mode.
    pub fn scoped_workload(&self, id: &str) -> Option<Self> {
        let profile = self.prevention.workload_profiles.get(id)?;
        let mut selected = self.clone();
        selected.prevention.workload = profile.workload.clone();
        selected.prevention.behavior_response = profile.behavior_response.clone();
        selected.prevention.workload_profiles.clear();
        Some(selected)
    }

    fn validate_workload_profiles(&self) -> Result<(), ConfigError> {
        let profiles = &self.prevention.workload_profiles;
        let fail = |message: &str| {
            ConfigError::Validation(format!("prevention.workload_profiles: {message}"))
        };
        let legacy = &self.prevention.workload;
        if profiles.len() + usize::from(!legacy.service_unit.is_empty()) > 8 {
            return Err(fail(
                "at most eight service scopes including the legacy profile",
            ));
        }
        let mut units = HashSet::new();
        if !legacy.service_unit.is_empty() {
            units.insert(legacy.service_unit.clone());
        }
        let mut paths = HashSet::new();
        for path in [
            Some(&self.agent.socket_path),
            Some(&self.agent.process_response_state_path),
            Some(&self.event_history.path),
            self.local_alert_store.path.as_ref(),
            self.prevention.execution.mode_state_path.as_ref(),
            self.prevention.execution.decision_store_path.as_ref(),
            self.alert_history.state_path.as_ref(),
            self.baseline.state_path.as_ref(),
            Some(&self.prevention.network_isolation.state_path),
            Some(&self.prevention.behavior_response.mode_state_path),
            Some(&self.prevention.behavior_response.decision_store_path),
        ]
        .into_iter()
        .flatten()
        {
            paths.insert(path.clone());
        }
        for (id, profile) in profiles {
            if !valid_workload_profile_id(id) {
                return Err(fail(
                    "IDs must be 1–32 lowercase ASCII letters/digits/_/-, begin with a letter and not be reserved",
                ));
            }
            if profile.workload.service_unit.is_empty()
                || !units.insert(profile.workload.service_unit.clone())
            {
                return Err(fail(
                    "each profile needs a distinct exact service unit, including disabled profiles",
                ));
            }
            for path in [
                &profile.behavior_response.mode_state_path,
                &profile.behavior_response.decision_store_path,
            ] {
                if !paths.insert(path.clone()) {
                    return Err(fail(
                        "profile mode/decision paths must be independent from every other profile, socket and evidence store",
                    ));
                }
            }
            let selected = self
                .scoped_workload(id)
                .ok_or_else(|| fail("profile disappeared"))?;
            selected
                .validate()
                .map_err(|e| fail(&format!("{id}: {e}")))?;
        }
        Ok(())
    }
}

/// Bind a profile ID and its own policy, preserving the legacy fingerprint contract.
pub fn workload_profile_sha256(config: &Config, id: &str) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let selected = config
        .scoped_workload(id)
        .ok_or("unknown_workload_profile")?;
    let bytes = serde_json::to_vec(&(
        "darkaegis_workload_profile_v1",
        id,
        behavior_policy_sha256(&selected).map_err(|e| e.to_string())?,
    ))
    .map_err(|e| e.to_string())?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Operator-controlled network containment with independent kernel expiry.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkIsolationConfig {
    /// Allow explicit isolate/renew requests; release of an existing owned lease remains available when disabled.
    pub enabled: bool,
    /// Owner-only durable identity, intents and receipts; no automatic replay.
    pub state_path: PathBuf,
    /// Optional absolute root-owned nft executable; otherwise only /usr/sbin/nft and /usr/bin/nft are considered.
    pub nft_path: Option<PathBuf>,
    /// Exact exceptions, one per string: in|out tcp|udp PEER_IP PORT. Reply traffic for that tuple is included.
    pub management_allow: Vec<String>,
    /// Suggested explicit lease duration in seconds; 5 through max_lease_seconds.
    pub default_lease_seconds: u32,
    /// Upper bound on each explicitly selected kernel lease, 5–900 seconds.
    pub max_lease_seconds: u32,
    /// Retain bounded operator receipts for 1–365 days; unfinished intents are never replayed.
    pub history_retention_days: u16,
}
impl Default for NetworkIsolationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            state_path: "/var/lib/darkaegis/network-isolation/state.json".into(),
            nft_path: None,
            management_allow: vec![],
            default_lease_seconds: 300,
            max_lease_seconds: 900,
            history_retention_days: 30,
        }
    }
}
/// Parsed exact management tuple, never passed through a shell or DNS resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkManagementRule {
    /// Traffic initiated towards the host, rather than by the host.
    pub inbound: bool,
    /// UDP instead of TCP.
    pub udp: bool,
    /// One exact peer address; unspecified/multicast peers are refused.
    pub peer: std::net::IpAddr,
    /// Local inbound or remote outbound service port.
    pub port: u16,
}
/// Parse a bounded exact exception; CIDRs, hostnames and command syntax are refused.
pub fn parse_network_management_rule(value: &str) -> Result<NetworkManagementRule, String> {
    if value.len() > 128 || value.chars().any(char::is_control) {
        return Err("management exception must be printable and at most 128 bytes".into());
    }
    let parts = value.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 4 {
        return Err("management exception must be: in|out tcp|udp PEER_IP PORT".into());
    }
    let inbound = match parts[0] {
        "in" => true,
        "out" => false,
        _ => return Err("management direction must be in or out".into()),
    };
    let udp = match parts[1] {
        "udp" => true,
        "tcp" => false,
        _ => return Err("management transport must be tcp or udp".into()),
    };
    let peer: std::net::IpAddr = parts[2]
        .parse()
        .map_err(|_| "management peer must be one exact IP address")?;
    if peer.is_unspecified() || peer.is_multicast() {
        return Err("management peer must be a unicast IP address".into());
    }
    let port: u16 = parts[3]
        .parse()
        .map_err(|_| "management port must be 1–65535")?;
    if port == 0 {
        return Err("management port must be 1–65535".into());
    }
    Ok(NetworkManagementRule {
        inbound,
        udp,
        peer,
        port,
    })
}
/// Configuration fingerprint used by the agent and optional host supervisor.
pub fn network_isolation_policy_sha256(
    config: &NetworkIsolationConfig,
) -> Result<String, serde_json::Error> {
    use sha2::{Digest, Sha256};
    Ok(Sha256::digest(serde_json::to_vec(config)?)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
impl NetworkIsolationConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let fail = |s: &str| ConfigError::Validation(format!("prevention.network_isolation: {s}"));
        if !(5..=900).contains(&self.max_lease_seconds)
            || !(5..=self.max_lease_seconds).contains(&self.default_lease_seconds)
            || !(1..=365).contains(&self.history_retention_days)
        {
            return Err(fail("lease must be 5–900 seconds and history 1–365 days"));
        }
        for path in std::iter::once(&self.state_path).chain(self.nft_path.iter()) {
            if !path.is_absolute()
                || path.file_name().is_none()
                || path
                    .to_str()
                    .is_none_or(|s| s.len() > 1024 || s.chars().any(char::is_control))
                || !path
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            {
                return Err(fail(
                    "state and executable paths must be normalized absolute paths",
                ));
            }
        }
        if self.management_allow.len() > 16 || self.enabled && self.management_allow.is_empty() {
            return Err(fail(
                "enabled isolation requires 1–16 exact management exceptions",
            ));
        }
        let mut parsed = Vec::new();
        for value in &self.management_allow {
            let rule = parse_network_management_rule(value).map_err(|e| fail(&e))?;
            if parsed.contains(&rule) {
                return Err(fail("duplicate management exceptions are not allowed"));
            }
            parsed.push(rule);
        }
        Ok(())
    }
}

/// Explicit response action, selected independently from policy mode.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorResponseAction {
    /// Normal process termination using SIGTERM.
    #[default]
    Terminate,
    /// Force termination using SIGKILL with separate host consent.
    Kill,
}

/// A narrow post-execution response policy; never an execution permission hook.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BehaviorResponseConfig {
    /// Restrict completed writes/renames at explicitly selected persistence locations, with exact native proof; default Off.
    pub respond_to_persistence_mutation: bool,
    /// Restrict successful size changes/removals at selected locations; separate default-Off actor-only permission.
    pub respond_to_file_tampering: bool,
    /// Up to 16 exact selections from telemetry.persistence_evidence directories/files covered by this service policy.
    pub persistence_paths: Vec<PathBuf>,
    /// Respond to the verified service network/write/execute chain. This preserves the original policy; mode remains Off by default.
    pub respond_to_network_execution: bool,
    /// Also respond to a verified unapproved service execution writing another process; requires process-access collection.
    pub respond_to_process_write: bool,
    /// Also respond to directly observed anonymous writable-executable mappings by an unapproved service execution; requires memory collection.
    pub respond_to_executable_memory: bool,
    /// Also respond to an unapproved verified-service execution whose pinned executable has zero directory links; no basename trust is used.
    pub respond_to_unlinked_execution: bool,
    /// Respond to a selected approved image connecting outbound then performing a confirmed cross-process write in the same execution; requires network/process-access sources.
    pub respond_to_approved_network_process_write: bool,
    /// Respond only to a selected approved interpreter with exact qualified script/input evidence followed by a confirmed cross-process write.
    pub respond_to_interpreter_process_write: bool,
    /// Independently restrict a selected approved program after a confirmed cross-process write, without asserting input provenance.
    pub respond_to_selected_process_write: bool,
    /// Explicit terminate (SIGTERM) or kill (SIGKILL); no automatic escalation.
    pub action: BehaviorResponseAction,
    /// Off, Audit (record without acting), or Enforce (exact payload, explicitly selected signal).
    pub mode: ExecutionPreventionMode,
    /// Operator revision, nonzero for a staged behavioral response policy.
    pub policy_version: u64,
    /// Protected persisted mode overrides, separate from the decision journal.
    pub mode_state_path: PathBuf,
    /// Owner-only durable decision journal; no arguments or payloads.
    pub decision_store_path: PathBuf,
    /// Maximum decision age in days; retained intents are never replayed.
    pub retention_days: u16,
    /// Journal capacity, 16–1024 records within a fixed 4 MiB encoded limit.
    pub max_records: u16,
    /// Maximum Enforce dispatch attempts in any sixty-second window, 1–10.
    pub max_actions_per_minute: u16,
    /// Maximum Enforce attempts within one service activation, 1–100.
    pub max_actions_per_activation: u16,
    /// Optional absolute Unix-millisecond expiry of a service maintenance exception.
    pub exception_expires_unix_ms: Option<u64>,
    /// Required printable maintenance reason; findings remain visible.
    pub exception_reason: Option<String>,
}
impl Default for BehaviorResponseConfig {
    fn default() -> Self {
        Self {
            respond_to_file_tampering: false,
            respond_to_persistence_mutation: false,
            persistence_paths: vec![],
            respond_to_network_execution: true,
            respond_to_process_write: false,
            respond_to_executable_memory: false,
            respond_to_unlinked_execution: false,
            respond_to_approved_network_process_write: false,
            respond_to_interpreter_process_write: false,
            respond_to_selected_process_write: false,
            action: BehaviorResponseAction::Terminate,
            mode: ExecutionPreventionMode::Off,
            policy_version: 1,
            mode_state_path: "/var/lib/darkaegis/behavior-response/mode.json".into(),
            decision_store_path: "/var/lib/darkaegis/behavior-response/decisions.json".into(),
            retention_days: 30,
            max_records: 256,
            max_actions_per_minute: 3,
            max_actions_per_activation: 3,
            exception_expires_unix_ms: None,
            exception_reason: None,
        }
    }
}
impl BehaviorResponseConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let fail = |message: &str| {
            ConfigError::Validation(format!("prevention.behavior_response: {message}"))
        };
        if self.policy_version == 0
            || !(1..=365).contains(&self.retention_days)
            || !(16..=1024).contains(&self.max_records)
            || !(1..=10).contains(&self.max_actions_per_minute)
            || !(1..=100).contains(&self.max_actions_per_activation)
        {
            return Err(fail(
                "nonzero revision, 1–365 retention days, 16–1024 records and bounded action limits are required",
            ));
        }
        for path in [&self.mode_state_path, &self.decision_store_path] {
            if !path.is_absolute()
                || path.file_name().is_none()
                || path
                    .to_str()
                    .is_none_or(|s| s.len() > 1024 || s.chars().any(char::is_control))
                || !path
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            {
                return Err(fail("state paths must be normalized absolute file paths"));
            }
        }
        if self.mode_state_path == self.decision_store_path {
            return Err(fail("mode and decision paths must differ"));
        }
        match (&self.exception_expires_unix_ms, &self.exception_reason) {
            (None, None) => {}
            (Some(until), Some(reason))
                if *until > 0
                    && *until <= 253402300799000
                    && !reason.trim().is_empty()
                    && reason.len() <= 500
                    && !reason.chars().any(char::is_control) => {}
            _ => {
                return Err(fail(
                    "maintenance requires a finite positive expiry and a printable reason of 1–500 bytes",
                ));
            }
        }
        Ok(())
    }
}

/// Fingerprint shared by native mode control and the optional config supervisor.
/// Include the configured mode so an explicit file-mode change supersedes an old override.
pub fn behavior_policy_sha256(config: &Config) -> Result<String, serde_json::Error> {
    use sha2::{Digest, Sha256};
    // Preserve older fingerprints when added permissions remain disabled.
    // Transported configuration still includes every editable field.
    fn not_opted_in(value: &bool) -> bool {
        !*value
    }
    #[derive(Serialize)]
    struct WorkloadFingerprint<'a> {
        mode: WorkloadAuditMode,
        policy_version: u64,
        service_unit: &'a str,
        root_executable: &'a Path,
        allowed_executables: &'a [PathBuf],
        exception_executables: &'a [PathBuf],
        exception_reason: &'a Option<String>,
        #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
        network_chain_executables: &'a [PathBuf],
        #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
        interpreter_executables: &'a [PathBuf],
        #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
        process_write_executables: &'a [PathBuf],
        #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
        persistence_executables: &'a [PathBuf],
        #[serde(skip_serializing_if = "not_opted_in")]
        allow_ssh_payload_response: bool,
    }
    let w = &config.prevention.workload;
    let workload = WorkloadFingerprint {
        mode: w.mode,
        policy_version: w.policy_version,
        service_unit: &w.service_unit,
        root_executable: &w.root_executable,
        allowed_executables: &w.allowed_executables,
        exception_executables: &w.exception_executables,
        exception_reason: &w.exception_reason,
        network_chain_executables: &w.network_chain_executables,
        interpreter_executables: &w.interpreter_executables,
        process_write_executables: &w.process_write_executables,
        persistence_executables: &w.persistence_executables,
        allow_ssh_payload_response: w.allow_ssh_payload_response,
    };
    // Keep the original field order and omit the new permission when false:
    // unrelated upgrades must not invalidate existing persisted mode overrides.
    #[derive(Serialize)]
    struct LegacyPersistenceEvidence<'a> {
        recover_cgroup_scopes: bool,
        enabled: bool,
        object_path: &'a Path,
        cgroup_paths: &'a [PathBuf],
        directories: &'a [PathBuf],
        files: &'a [PathBuf],
        process_capacity: usize,
        queue_capacity: usize,
    }
    let source = &config.telemetry.persistence_evidence;
    let legacy_source = LegacyPersistenceEvidence {
        recover_cgroup_scopes: source.recover_cgroup_scopes,
        enabled: source.enabled,
        object_path: &source.object_path,
        cgroup_paths: &source.cgroup_paths,
        directories: &source.directories,
        files: &source.files,
        process_capacity: source.process_capacity,
        queue_capacity: source.queue_capacity,
    };
    #[derive(Serialize)]
    struct BehaviorFingerprint<'a> {
        respond_to_network_execution: bool,
        respond_to_process_write: bool,
        respond_to_executable_memory: bool,
        respond_to_unlinked_execution: bool,
        action: BehaviorResponseAction,
        mode: ExecutionPreventionMode,
        policy_version: u64,
        mode_state_path: &'a Path,
        decision_store_path: &'a Path,
        retention_days: u16,
        max_records: u16,
        max_actions_per_minute: u16,
        max_actions_per_activation: u16,
        exception_expires_unix_ms: Option<u64>,
        exception_reason: &'a Option<String>,
        #[serde(skip_serializing_if = "not_opted_in")]
        respond_to_approved_network_process_write: bool,
        #[serde(skip_serializing_if = "not_opted_in")]
        respond_to_interpreter_process_write: bool,
        #[serde(skip_serializing_if = "not_opted_in")]
        respond_to_selected_process_write: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        interpreter_evidence: Option<&'a InterpreterEvidenceConfig>,
        #[serde(skip_serializing_if = "not_opted_in")]
        respond_to_persistence_mutation: bool,
        #[serde(skip_serializing_if = "<[PathBuf]>::is_empty")]
        persistence_paths: &'a [PathBuf],
        #[serde(skip_serializing_if = "Option::is_none")]
        persistence_evidence: Option<LegacyPersistenceEvidence<'a>>,
        #[serde(skip_serializing_if = "not_opted_in")]
        respond_to_file_tampering: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_tampering_evidence: Option<&'a PersistenceEvidenceConfig>,
    }
    let b = &config.prevention.behavior_response;
    let behavior = BehaviorFingerprint {
        respond_to_network_execution: b.respond_to_network_execution,
        respond_to_process_write: b.respond_to_process_write,
        respond_to_executable_memory: b.respond_to_executable_memory,
        respond_to_unlinked_execution: b.respond_to_unlinked_execution,
        action: b.action,
        mode: b.mode,
        policy_version: b.policy_version,
        mode_state_path: &b.mode_state_path,
        decision_store_path: &b.decision_store_path,
        retention_days: b.retention_days,
        max_records: b.max_records,
        max_actions_per_minute: b.max_actions_per_minute,
        max_actions_per_activation: b.max_actions_per_activation,
        exception_expires_unix_ms: b.exception_expires_unix_ms,
        exception_reason: &b.exception_reason,
        respond_to_approved_network_process_write: b.respond_to_approved_network_process_write,
        respond_to_interpreter_process_write: b.respond_to_interpreter_process_write,
        respond_to_selected_process_write: b.respond_to_selected_process_write,
        interpreter_evidence: b
            .respond_to_interpreter_process_write
            .then_some(&config.telemetry.interpreter_evidence),
        respond_to_persistence_mutation: b.respond_to_persistence_mutation,
        persistence_paths: &b.persistence_paths,
        persistence_evidence: b.respond_to_persistence_mutation.then_some(legacy_source),
        respond_to_file_tampering: b.respond_to_file_tampering,
        file_tampering_evidence: b.respond_to_file_tampering.then_some(source),
    };
    let bytes = serde_json::to_vec(&(
        workload,
        behavior,
        config.agent.process_termination_enabled,
        config.agent.process_force_termination_enabled,
        config.telemetry.process_identity.enabled,
    ))?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Only explicitly selected response classes require their optional sources.
pub fn behavior_response_sources_configured(config: &Config) -> bool {
    let policy = &config.prevention.behavior_response;
    config.telemetry.processes
        && config.telemetry.process_identity.enabled
        && config.telemetry.signal_context.enabled
        && config.telemetry.signal_context.executable_images
        && (!policy.respond_to_network_execution
            || (config.telemetry.network.enabled
                && config.telemetry.network.outbound
                && config.telemetry.filesystem.enabled
                && config.telemetry.filesystem.temporary_file_execution))
        && (!policy.respond_to_approved_network_process_write
            || (config.telemetry.network.enabled
                && config.telemetry.network.outbound
                && config.telemetry.signal_context.process_access
                && !config
                    .prevention
                    .workload
                    .network_chain_executables
                    .is_empty()))
        && (!policy.respond_to_interpreter_process_write
            || (config.telemetry.interpreter_evidence.enabled
                && config.telemetry.signal_context.process_access
                && !config
                    .prevention
                    .workload
                    .interpreter_executables
                    .is_empty()))
        && (!policy.respond_to_persistence_mutation
            || (config.telemetry.persistence_evidence.enabled
                && !policy.persistence_paths.is_empty()))
        && (!policy.respond_to_file_tampering
            || (config.telemetry.persistence_evidence.enabled
                && (config.telemetry.persistence_evidence.collect_truncate
                    || config.telemetry.persistence_evidence.collect_unlink)
                && !policy.persistence_paths.is_empty()))
        && (!policy.respond_to_selected_process_write
            || (config.telemetry.signal_context.process_access
                && !config
                    .prevention
                    .workload
                    .process_write_executables
                    .is_empty()))
        && (!policy.respond_to_process_write || config.telemetry.signal_context.process_access)
        && (!policy.respond_to_executable_memory || config.telemetry.signal_context.memory_activity)
        && (policy.respond_to_network_execution
            || policy.respond_to_process_write
            || policy.respond_to_executable_memory
            || policy.respond_to_unlinked_execution
            || policy.respond_to_approved_network_process_write
            || policy.respond_to_interpreter_process_write
            || policy.respond_to_selected_process_write
            || policy.respond_to_persistence_mutation
            || policy.respond_to_file_tampering)
}

/// This initial workload profile observes policy violations and never denies execution.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadAuditMode {
    /// Do not observe workload policy.
    #[default]
    Off,
    /// Report verified policy violations without automatic response.
    Audit,
}

/// SSH system units supported by the explicit network-payload response permission.
pub fn ssh_payload_service_unit(unit: &str) -> bool {
    matches!(unit, "ssh.service" | "sshd.service")
        || unit
            .strip_prefix("sshd@")
            .and_then(|s| s.strip_suffix(".service"))
            .is_some_and(|instance| {
                !instance.is_empty()
                    && instance
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            })
}

/// Only the flat system service and stock SSH template slice are supported.
/// Other services retain their existing flat-cgroup workload boundary.
pub fn workload_service_cgroup(unit: &str, group: &str) -> bool {
    group == format!("/system.slice/{unit}")
        || ssh_payload_service_unit(unit)
            && unit.starts_with("sshd@")
            && group == format!("/system.slice/system-sshd.slice/{unit}")
}

/// One explicit service-scoped child-image audit policy per host.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkloadAuditConfig {
    /// Up to 16 allowed executable paths explicitly restricted by persistence response; exception identities cannot be selected.
    pub persistence_executables: Vec<PathBuf>,
    /// Off or Audit only; enforcement is not implemented by this profile.
    pub mode: WorkloadAuditMode,
    /// Operator policy revision; nonzero when auditing.
    pub policy_version: u64,
    /// Exact system service unit; user units and delegated workloads are unsupported.
    pub service_unit: String,
    /// Expected root-owned main executable of the service.
    pub root_executable: PathBuf,
    /// Root-controlled executable paths whose live file identities are allowed for children.
    pub allowed_executables: Vec<PathBuf>,
    /// Explicit service-scoped exception identities, separate from the regular allow list.
    pub exception_executables: Vec<PathBuf>,
    /// Required operator reason when exception identities are configured.
    pub exception_reason: Option<String>,
    /// Up to 16 explicitly allowed executable paths selected for network/file provenance or the separate approved network/process-write behavior restriction.
    pub network_chain_executables: Vec<PathBuf>,
    /// Up to 16 distinct allowed runtime paths selected for the separate qualified interpreter/process-write restriction; no network-root authority is implied.
    pub interpreter_executables: Vec<PathBuf>,
    /// Up to 16 distinct allowed images selected for confirmed cross-process-write findings without input or network provenance.
    pub process_write_executables: Vec<PathBuf>,
    /// Permit only the internal network/write/execute policy to respond to verified unapproved SSH children; Off by default and does not enable Enforce.
    pub allow_ssh_payload_response: bool,
}
impl WorkloadAuditConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let fail = |s: &str| ConfigError::Validation(format!("prevention.workload: {s}"));
        if self.mode == WorkloadAuditMode::Off
            && self.service_unit.is_empty()
            && self.root_executable.as_os_str().is_empty()
            && self.allowed_executables.is_empty()
            && self.exception_executables.is_empty()
            && self.exception_reason.is_none()
            && self.network_chain_executables.is_empty()
            && self.interpreter_executables.is_empty()
            && self.process_write_executables.is_empty()
            && self.persistence_executables.is_empty()
            && !self.allow_ssh_payload_response
            && self.policy_version == 0
        {
            return Ok(());
        }
        if self.service_unit.len() > 128
            || !self.service_unit.ends_with(".service")
            || self.service_unit.starts_with('-')
            || !self
                .service_unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.@".contains(&b))
        {
            return Err(fail("an exact system service name is required"));
        }
        if self.mode == WorkloadAuditMode::Audit && self.policy_version == 0 {
            return Err(fail("audit requires a nonzero policy_version"));
        }
        if self.allow_ssh_payload_response && !ssh_payload_service_unit(&self.service_unit) {
            return Err(fail(
                "allow_ssh_payload_response requires ssh.service, sshd.service or an exact nonempty sshd@instance.service",
            ));
        }
        if self.allowed_executables.len() > 64 || self.exception_executables.len() > 32 {
            return Err(fail(
                "at most 64 allowed and 32 exception executable identities",
            ));
        }
        let selected: HashSet<_> = self.network_chain_executables.iter().collect();
        if self.network_chain_executables.len() > 16
            || selected.len() != self.network_chain_executables.len()
            || selected.iter().any(|path| {
                !self.allowed_executables.contains(path)
                    || self.exception_executables.contains(path)
            })
        {
            return Err(fail(
                "network_chain_executables must be up to 16 distinct allowed executable paths, with no exception paths",
            ));
        }
        let interpreters: HashSet<_> = self.interpreter_executables.iter().collect();
        if self.interpreter_executables.len() > 16
            || interpreters.len() != self.interpreter_executables.len()
            || interpreters.iter().any(|path| {
                !self.allowed_executables.contains(path)
                    || self.exception_executables.contains(path)
            })
        {
            return Err(fail(
                "interpreter_executables must be up to 16 distinct allowed executable paths, with no exception paths",
            ));
        }
        let writers: HashSet<_> = self.process_write_executables.iter().collect();
        if self.process_write_executables.len() > 16
            || writers.len() != self.process_write_executables.len()
            || writers.iter().any(|path| {
                !self.allowed_executables.contains(path)
                    || self.exception_executables.contains(path)
            })
        {
            return Err(fail(
                "process_write_executables requires up to 16 distinct allowed paths without exception identities",
            ));
        }
        let persistence: HashSet<_> = self.persistence_executables.iter().collect();
        if persistence.len() != self.persistence_executables.len()
            || persistence.len() > 16
            || persistence.iter().any(|p| {
                !self.allowed_executables.contains(p) || self.exception_executables.contains(p)
            })
        {
            return Err(fail(
                "persistence_executables requires up to 16 distinct allowed paths without exception identities",
            ));
        }
        let mut seen = HashSet::new();
        let mut bytes = 0;
        for (index, path) in std::iter::once(&self.root_executable)
            .chain(&self.allowed_executables)
            .chain(&self.exception_executables)
            .enumerate()
        {
            let s = path.to_string_lossy();
            bytes += s.len();
            if !path.is_absolute()
                || path.file_name().is_none()
                || s.len() > 1024
                || s.chars().any(char::is_control)
                || !path
                    .components()
                    .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
            {
                return Err(fail(
                    "executable paths must be bounded absolute file paths without traversal",
                ));
            }
            if index > 0 && !seen.insert(path) {
                return Err(fail("allow/exception executable paths must be distinct"));
            }
        }
        if bytes > 16_384 {
            return Err(fail("executable paths exceed the 16 KiB combined limit"));
        }
        if !self.exception_executables.is_empty()
            && self.exception_reason.as_ref().is_none_or(|s| {
                s.trim().is_empty() || s.len() > 500 || s.chars().any(char::is_control)
            })
        {
            return Err(fail("exceptions require a printable reason of 1–500 bytes"));
        }
        Ok(())
    }
}

/// Whether a digest match is observed or denied.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPreventionMode {
    /// Do not attach a permission hook.
    #[default]
    Off,
    /// Permit execution and record would-block matches.
    Audit,
    /// Deny exact blocked digest matches before execution.
    Enforce,
}

/// Optional operator explanations keyed by the lowercase digest on the execution blocklist.
pub type ExecutionBlockReasons = std::collections::BTreeMap<String, String>;

/// Per-host execution exceptions indexed by exact, resolved absolute path.
pub type ExecutionPathApprovals =
    std::collections::BTreeMap<String, darkaegis_events::ExecutionPathApproval>;

/// Local, explicitly consented executable-content inspection settings.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ExecutionPreventionConfig {
    /// Off, audit, or enforce.
    pub mode: ExecutionPreventionMode,
    /// Separate opt-in for hashing the kernel event descriptor locally.
    pub content_hashing_enabled: bool,
    /// Operator-supplied revision; nonzero for an active policy.
    pub policy_version: u64,
    /// Operator-authored policy label.
    pub policy_label: Option<String>,
    /// Protected state file for persistent mode changes.
    pub mode_state_path: Option<PathBuf>,
    /// Exact, non-root mountpoints checked again at attachment.
    pub mount_paths: Vec<PathBuf>,
    /// Exact SHA-256 digests to record or deny.
    pub blocked_sha256: Vec<String>,
    /// Operator reason for a blocked SHA-256, captured with a confirmed denial.
    pub blocked_sha256_reasons: ExecutionBlockReasons,
    /// Exact paths pinned to one SHA-256 with expiring approval and an audit reason.
    pub path_approvals: ExecutionPathApprovals,
    /// Maximum file size hashed before an unavailable, allowed decision.
    pub max_inspection_bytes: u64,
    /// Maximum userspace wait per dequeued request; unavailable requests allow.
    pub inspection_timeout_ms: u64,
    /// Optional owner-protected, bounded local prevention history (no contents).
    pub decision_store_path: Option<PathBuf>,
}

impl Default for ExecutionPreventionConfig {
    fn default() -> Self {
        Self {
            mode: ExecutionPreventionMode::Off,
            content_hashing_enabled: false,
            policy_version: 0,
            policy_label: None,
            mode_state_path: None,
            mount_paths: Vec::new(),
            blocked_sha256: Vec::new(),
            blocked_sha256_reasons: Default::default(),
            path_approvals: Default::default(),
            max_inspection_bytes: 16 * 1024 * 1024,
            inspection_timeout_ms: 250,
            decision_store_path: None,
        }
    }
}

impl ExecutionPreventionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.mode == ExecutionPreventionMode::Off
            && !self.content_hashing_enabled
            && self.policy_version == 0
            && self.policy_label.is_none()
            && self.mount_paths.is_empty()
            && self.blocked_sha256.is_empty()
            && self.blocked_sha256_reasons.is_empty()
            && self.path_approvals.is_empty()
            && self.mode_state_path.is_none()
            && self.decision_store_path.is_none()
            && self.inspection_timeout_ms == 250
        {
            return Ok(());
        }
        if !self.content_hashing_enabled || self.policy_version == 0 {
            return Err(ConfigError::Validation("prevention.execution requires content_hashing_enabled=true and a nonzero policy_version".to_owned()));
        }
        if self.policy_label.as_ref().is_some_and(|label| {
            label.trim().is_empty()
                || label.chars().count() > 80
                || label.chars().any(char::is_control)
        }) {
            return Err(ConfigError::Validation(
                "prevention.execution policy_label must be 1-80 printable characters".to_owned(),
            ));
        }
        if let Some(path) = &self.mode_state_path {
            if !path.is_absolute()
                || path.file_name().is_none()
                || !path
                    .components()
                    .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            {
                return Err(ConfigError::Validation("prevention.execution mode_state_path must be an absolute file path without traversal".to_owned()));
            }
        }
        if !(10..=2000).contains(&self.inspection_timeout_ms) {
            return Err(ConfigError::Validation(
                "prevention.execution inspection_timeout_ms must be 10-2000".to_owned(),
            ));
        }
        if let Some(path) = &self.decision_store_path {
            if !path.is_absolute()
                || path.file_name().is_none()
                || path.to_string_lossy().len() > 4096
                || path.to_string_lossy().chars().any(char::is_control)
                || !path
                    .components()
                    .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                || Some(path) == self.mode_state_path.as_ref()
            {
                return Err(ConfigError::Validation("prevention.execution decision_store_path must be a distinct absolute file path without traversal".to_owned()));
            }
        }
        if self.mount_paths.is_empty() || self.mount_paths.len() > 16 {
            return Err(ConfigError::Validation(
                "prevention.execution requires 1-16 exact mount paths".to_owned(),
            ));
        }
        let mut seen = HashSet::new();
        let mut total_path_bytes = 0usize;
        for path in &self.mount_paths {
            let text = path.to_string_lossy();
            total_path_bytes = total_path_bytes.saturating_add(text.len());
            if path == Path::new("/")
                || !path.is_absolute()
                || text.len() > 4096
                || total_path_bytes > 8192
                || text.chars().any(char::is_control)
                || !path
                    .components()
                    .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                || !seen.insert(path)
            {
                return Err(ConfigError::Validation("prevention.execution mount paths must be distinct, absolute, non-root paths without traversal".to_owned()));
            }
        }
        if !(1..=16 * 1024 * 1024).contains(&self.max_inspection_bytes) {
            return Err(ConfigError::Validation(
                "prevention.execution max_inspection_bytes must be 1-16777216".to_owned(),
            ));
        }
        if (self.blocked_sha256.is_empty() && self.path_approvals.is_empty())
            || self.blocked_sha256.len() > 256
        {
            return Err(ConfigError::Validation(
                "prevention.execution requires 1-256 blocked SHA-256 digests".to_owned(),
            ));
        }
        let mut digests = HashSet::new();
        for value in &self.blocked_sha256 {
            if value.len() != 64
                || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                || !digests.insert(value.to_ascii_lowercase())
            {
                return Err(ConfigError::Validation(
                    "prevention.execution digests must be distinct 64-character SHA-256 hex values"
                        .to_owned(),
                ));
            }
        }
        if self.path_approvals.len() > 32 {
            return Err(ConfigError::Validation(
                "at most 32 execution paths can be pinned".into(),
            ));
        }
        for (name, approval) in &self.path_approvals {
            let path = Path::new(name);
            if !approval.valid()
                || name.len() > 4095
                || !name.starts_with('/')
                || name.chars().any(char::is_control)
                || name.ends_with(" (deleted)")
                || name[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
                || !self
                    .mount_paths
                    .iter()
                    .any(|m| path != m && path.starts_with(m))
            {
                return Err(ConfigError::Validation("invalid execution path approval; use an exact path below a protected mount, lowercase SHA-256, approver, reason and expiration".into()));
            }
        }
        for (digest, reason) in &self.blocked_sha256_reasons {
            if !digests.contains(digest) {
                return Err(ConfigError::Validation(
                    "each execution block reason requires a lowercase SHA-256 from blocked_sha256"
                        .into(),
                ));
            }
            if !darkaegis_events::valid_execution_block_reason(reason) {
                return Err(ConfigError::Validation("execution block reasons must be nonblank, printable text up to 512 UTF-8 bytes".into()));
            }
        }
        Ok(())
    }
}

impl Config {
    /// Loads an explicitly selected file, or the system default when present.
    ///
    /// Missing explicit files are errors. A missing system default selects the
    /// built-in configuration so developers can run the binary before packaging.
    pub fn load(path: Option<&Path>) -> Result<LoadedConfig, ConfigError> {
        if let Some(path) = path {
            return Self::load_file(path);
        }

        let default_path = Path::new(DEFAULT_CONFIG_PATH);
        match fs::read_to_string(default_path) {
            Ok(contents) => Self::parse(&contents, ConfigSource::File(default_path.to_path_buf())),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let config = Self::default();
                config.validate()?;
                Ok(LoadedConfig {
                    config,
                    source: ConfigSource::BuiltInDefaults,
                    file_sha256: None,
                })
            }
            Err(source) => Err(ConfigError::Read {
                path: default_path.to_path_buf(),
                source,
            }),
        }
    }

    /// Validates all cross-field and security-sensitive configuration invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (index, source) in self.telemetry.required_sources.iter().enumerate() {
            if self.telemetry.required_sources[..index].contains(source) {
                return Err(ConfigError::Validation(format!(
                    "telemetry.required_sources contains duplicate source {}",
                    source.as_str()
                )));
            }
        }
        self.telemetry
            .interpreter_evidence
            .validate(&self.telemetry)?;
        self.telemetry
            .persistence_evidence
            .validate(&self.telemetry)?;
        self.telemetry.identity_context.validate(&self.telemetry)?;
        self.event_history.validate()?;
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::Validation(format!(
                "unsupported schema_version {}; expected {CONFIG_SCHEMA_VERSION}",
                self.schema_version
            )));
        }

        validate_socket_path(&self.agent.socket_path)?;
        validate_socket_path(&self.agent.process_response_state_path)?;
        if self.agent.process_response_state_path == self.agent.socket_path {
            return Err(ConfigError::Validation(
                "process response history must not share a socket path".to_owned(),
            ));
        }

        self.prevention.file_write.validate()?;
        self.prevention.execution.validate()?;
        self.prevention.network_isolation.validate()?;
        self.prevention.workload.validate()?;
        self.prevention.behavior_response.validate()?;
        self.validate_workload_profiles()?;
        let behavior = &self.prevention.behavior_response;
        validate_persistence_policy(behavior, &self.telemetry.persistence_evidence)?;
        if behavior.respond_to_approved_network_process_write
            && (self
                .prevention
                .workload
                .network_chain_executables
                .is_empty()
                || !self.telemetry.network.enabled
                || !self.telemetry.network.outbound
                || !self.telemetry.signal_context.process_access)
        {
            return Err(ConfigError::Validation("approved network/process-write response requires selected allowed network-chain executables, outbound network and process-access collection".into()));
        }
        if behavior.respond_to_interpreter_process_write
            && (self.prevention.workload.interpreter_executables.is_empty()
                || !self.telemetry.interpreter_evidence.enabled
                || !self.telemetry.signal_context.process_access)
        {
            return Err(ConfigError::Validation("interpreter/process-write response requires selected allowed interpreter paths, qualified interpreter evidence and process-access collection".into()));
        }
        if behavior.respond_to_selected_process_write
            && (self
                .prevention
                .workload
                .process_write_executables
                .is_empty()
                || !self.telemetry.signal_context.process_access)
        {
            return Err(ConfigError::Validation("selected process-write response requires selected allowed program paths and process-access collection".into()));
        }
        if behavior.respond_to_process_write && !self.telemetry.signal_context.process_access {
            return Err(ConfigError::Validation(
                "process-write response requires telemetry.signal_context.process_access".into(),
            ));
        }
        if behavior.respond_to_executable_memory && !self.telemetry.signal_context.memory_activity {
            return Err(ConfigError::Validation(
                "executable-memory response requires telemetry.signal_context.memory_activity"
                    .into(),
            ));
        }
        if self.agent.process_force_termination_enabled
            && (!self.agent.process_termination_enabled || !self.telemetry.process_identity.enabled)
        {
            return Err(ConfigError::Validation("force termination requires agent.process_termination_enabled and exact process identity".into()));
        }
        if behavior.mode != ExecutionPreventionMode::Off
            && (self.prevention.workload.mode != WorkloadAuditMode::Audit
                || !behavior_response_sources_configured(self))
        {
            return Err(ConfigError::Validation("behavior response requires workload Audit, exact process/executable identity and the sources for at least one explicitly selected response class".into()));
        }
        if behavior.mode == ExecutionPreventionMode::Enforce
            && !self.agent.process_termination_enabled
        {
            return Err(ConfigError::Validation(
                "behavior Enforce additionally requires agent.process_termination_enabled".into(),
            ));
        }
        if behavior.mode == ExecutionPreventionMode::Enforce
            && behavior.action == BehaviorResponseAction::Kill
            && !self.agent.process_force_termination_enabled
        {
            return Err(ConfigError::Validation("behavior kill Enforce additionally requires agent.process_force_termination_enabled".into()));
        }
        for path in [&behavior.mode_state_path, &behavior.decision_store_path] {
            if [
                Some(&self.agent.socket_path),
                Some(&self.agent.process_response_state_path),
                Some(&self.event_history.path),
                self.local_alert_store.path.as_ref(),
                self.prevention.execution.mode_state_path.as_ref(),
                self.prevention.execution.decision_store_path.as_ref(),
                self.alert_history.state_path.as_ref(),
                self.baseline.state_path.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|other| other == path)
            {
                return Err(ConfigError::Validation("behavior response state must not overlap sockets or other evidence/mode stores".into()));
            }
        }
        if self.prevention.workload.mode == WorkloadAuditMode::Audit
            && (!self.telemetry.processes
                || !self.telemetry.signal_context.enabled
                || !self.telemetry.signal_context.executable_images)
        {
            return Err(ConfigError::Validation("workload auditing requires explicitly enabled processes and signal_context.executable_images".into()));
        }
        if self.prevention.workload.mode == WorkloadAuditMode::Audit
            && (!self
                .prevention
                .workload
                .network_chain_executables
                .is_empty()
                || self.prevention.workload.allow_ssh_payload_response)
            && (!self.telemetry.process_identity.enabled
                || !self.telemetry.network.enabled
                || !self.telemetry.network.outbound
                || ((self.prevention.workload.allow_ssh_payload_response
                    || !behavior.respond_to_approved_network_process_write)
                    && (!self.telemetry.filesystem.enabled
                        || !self.telemetry.filesystem.temporary_file_execution)))
        {
            return Err(ConfigError::Validation("approved network-chain roots require exact process identity and outbound network; network/file provenance and SSH payload permission also require temporary-file execution collection".into()));
        }
        if let Some(path) = &self.prevention.execution.decision_store_path {
            if [
                Some(&self.agent.socket_path),
                self.baseline.state_path.as_ref(),
                self.alert_history.state_path.as_ref(),
                self.local_alert_store.path.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|other| other == path)
            {
                return Err(ConfigError::Validation("prevention execution decision store must differ from agent socket and other state paths".to_owned()));
            }
        }

        if !(128..=65_536).contains(&self.agent.max_ipc_request_bytes) {
            return Err(ConfigError::Validation(
                "agent.max_ipc_request_bytes must be between 128 and 65536".to_owned(),
            ));
        }

        if !self.telemetry.process_ebpf_object_path.is_absolute() {
            return Err(ConfigError::Validation(
                "telemetry.process_ebpf_object_path must be absolute".to_owned(),
            ));
        }
        let identity = &self.telemetry.process_identity;
        if !identity.object_path.is_absolute() || !identity.bpffs_root.is_absolute() {
            return Err(ConfigError::Validation(
                "telemetry.process_identity paths must be absolute".to_owned(),
            ));
        }
        if identity.enabled && (!self.telemetry.processes || !self.telemetry.signal_context.enabled)
        {
            return Err(ConfigError::Validation(
                "telemetry.process_identity requires processes and signal_context".to_owned(),
            ));
        }
        if identity.enabled
            && (self.telemetry.current_exec.enabled
                || self.telemetry.resolved_exec_observer.enabled)
        {
            return Err(ConfigError::Validation("exact process_identity cannot be combined with the legacy experimental exec observers".to_owned()));
        }

        if !(16..=65_536).contains(&self.telemetry.event_stream_capacity) {
            return Err(ConfigError::Validation(
                "telemetry.event_stream_capacity must be between 16 and 65536".to_owned(),
            ));
        }

        self.telemetry.network.validate()?;

        self.telemetry.filesystem.validate()?;

        if self.telemetry.filesystem.input_access
            && (!self.telemetry.processes || !self.telemetry.process_identity.enabled)
        {
            return Err(ConfigError::Validation(
                "input access requires processes and exact process_identity collection".into(),
            ));
        }
        self.telemetry.signal_context.validate()?;
        if self.telemetry.signal_context.enabled && !self.telemetry.processes {
            return Err(ConfigError::Validation(
                "telemetry.signal_context requires telemetry.processes = true".to_owned(),
            ));
        }
        if self.telemetry.process_arguments.enabled && !self.telemetry.processes {
            return Err(ConfigError::Validation(
                "telemetry.process_arguments requires telemetry.processes = true".to_owned(),
            ));
        }

        if self.telemetry.resolved_exec_observer.enabled && !self.telemetry.processes {
            return Err(ConfigError::Validation(
                "telemetry.resolved_exec_observer requires telemetry.processes = true".to_owned(),
            ));
        }
        if !self
            .telemetry
            .resolved_exec_observer
            .object_path
            .is_absolute()
        {
            return Err(ConfigError::Validation(
                "telemetry.resolved_exec_observer.object_path must be absolute".to_owned(),
            ));
        }

        if !self.telemetry.process_arguments.object_path.is_absolute()
            || !self.telemetry.process_arguments.bpffs_root.is_absolute()
        {
            return Err(ConfigError::Validation(
                "telemetry.process_arguments paths must be absolute".to_owned(),
            ));
        }
        if !(64..=16_384).contains(&self.telemetry.process_arguments.cache_capacity) {
            return Err(ConfigError::Validation(
                "telemetry.process_arguments.cache_capacity must be between 64 and 16384"
                    .to_owned(),
            ));
        }
        if !self.telemetry.current_exec.object_path.is_absolute() {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.object_path must be absolute".to_owned(),
            ));
        }
        if self.telemetry.current_exec.enabled && !self.telemetry.processes {
            return Err(ConfigError::Validation(
                "telemetry.current_exec requires telemetry.processes = true".to_owned(),
            ));
        }
        if !self
            .telemetry
            .current_exec
            .graph_bridge_object_path
            .is_absolute()
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_bridge_object_path must be absolute".to_owned(),
            ));
        }
        if !self
            .telemetry
            .current_exec
            .graph_bridge_bpffs_root
            .is_absolute()
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_bridge_bpffs_root must be absolute".to_owned(),
            ));
        }
        if self.telemetry.current_exec.graph_bridge && !self.telemetry.current_exec.enabled {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_bridge requires current_exec.enabled = true"
                    .to_owned(),
            ));
        }
        if self.telemetry.current_exec.graph_missing_fork_observer
            && !self.telemetry.current_exec.graph_bridge
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_missing_fork_observer requires graph_bridge = true"
                    .to_owned(),
            ));
        }
        if self.telemetry.current_exec.graph_ordered_lifecycle_observer
            && !self.telemetry.current_exec.graph_missing_fork_observer
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_ordered_lifecycle_observer requires graph_missing_fork_observer = true"
                    .to_owned(),
            ));
        }
        if !(1..=65_536).contains(
            &self
                .telemetry
                .current_exec
                .graph_ordered_exit_boundary_capacity,
        ) {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_ordered_exit_boundary_capacity must be 1..=65536"
                    .to_owned(),
            ));
        }
        if self.telemetry.current_exec.graph_ordered_journal_observer
            && !self.telemetry.current_exec.graph_ordered_lifecycle_observer
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_ordered_journal_observer requires graph_ordered_lifecycle_observer = true".to_owned(),
            ));
        }
        if !self
            .telemetry
            .current_exec
            .graph_ordered_journal_path
            .is_absolute()
        {
            return Err(ConfigError::Validation(
                "telemetry.current_exec.graph_ordered_journal_path must be absolute".to_owned(),
            ));
        }
        if !(1..=256).contains(
            &self
                .telemetry
                .current_exec
                .graph_ordered_journal_batch_records,
        ) || !(1..=65_536).contains(
            &self
                .telemetry
                .current_exec
                .graph_ordered_journal_queue_capacity,
        ) {
            return Err(ConfigError::Validation(
                "telemetry.current_exec journal batch must be 1..=256 and queue capacity 1..=65536"
                    .to_owned(),
            ));
        }

        self.baseline.validate()?;
        self.alert_history.validate()?;
        self.local_alert_store.validate()?;
        if let Some(store_path) = self.local_alert_store.path.as_ref() {
            if store_path == &self.agent.socket_path
                || self.baseline.state_path.as_ref() == Some(store_path)
                || self.alert_history.state_path.as_ref() == Some(store_path)
                || store_path == &self.telemetry.current_exec.graph_ordered_journal_path
            {
                return Err(ConfigError::Validation(
                    "local_alert_store.path must differ from the agent socket and other state paths"
                        .to_owned(),
                ));
            }
        }
        if let Some(alert_path) = self.alert_history.state_path.as_ref() {
            if alert_path == &self.agent.socket_path
                || self.baseline.state_path.as_ref() == Some(alert_path)
            {
                return Err(ConfigError::Validation(
                    "alert_history.state_path must differ from the agent socket and baseline state paths"
                        .to_owned(),
                ));
            }
        }
        if self.baseline.enabled && !self.telemetry.processes {
            return Err(ConfigError::Validation(
                "baseline requires telemetry.processes = true".to_owned(),
            ));
        }
        if self.baseline.executable_path_history && !self.baseline.enabled {
            return Err(ConfigError::Validation(
                "baseline.executable_path_history requires baseline.enabled = true".to_owned(),
            ));
        }
        if self.baseline.file_activity && !self.baseline.enabled {
            return Err(ConfigError::Validation(
                "baseline.file_activity requires baseline.enabled = true".to_owned(),
            ));
        }
        if self.baseline.file_activity && !self.telemetry.filesystem.enabled {
            return Err(ConfigError::Validation(
                "baseline.file_activity requires telemetry.filesystem.enabled = true".to_owned(),
            ));
        }
        if self
            .telemetry
            .network
            .enrichment
            .process_destination_baseline
            && !self.baseline.enabled
        {
            return Err(ConfigError::Validation(
                "network process-destination baselining requires baseline.enabled = true"
                    .to_owned(),
            ));
        }
        if self
            .telemetry
            .network
            .enrichment
            .process_destination_baseline
            && !self.telemetry.network.outbound
        {
            return Err(ConfigError::Validation(
                "network process-destination baselining requires outbound network capture"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    fn load_file(path: &Path) -> Result<LoadedConfig, ConfigError> {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;

        Self::parse(&contents, ConfigSource::File(path.to_path_buf()))
    }

    fn parse(contents: &str, source: ConfigSource) -> Result<LoadedConfig, ConfigError> {
        let config = toml::from_str::<Self>(contents).map_err(|error| ConfigError::Parse {
            source: source.clone(),
            message: error.to_string(),
        })?;
        config.validate()?;
        use sha2::{Digest, Sha256};
        let file_sha256 = Some(Sha256::digest(contents.as_bytes()).iter().map(|b| format!("{b:02x}")).collect());
        Ok(LoadedConfig { config, source, file_sha256 })
    }
}

/// Independently opted-in, bounded local metadata history; never enables capture.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct EventHistoryConfig {
    /// Persist enabled canonical telemetry locally; false keeps the graph volatile.
    pub enabled: bool,
    /// Owner-only SQLite journal in a dedicated mode-0700 directory.
    pub path: PathBuf,
    /// Combined database/sidecar budget in bytes, between 32 MiB and 16 GiB.
    pub max_bytes: u64,
    /// Maximum retained observation age in hours, 1 through 8760; size may shorten it.
    pub retention_hours: u64,
}
impl Default for EventHistoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/var/lib/darkaegis/event-history/events.sqlite3".into(),
            max_bytes: 256 * 1024 * 1024,
            retention_hours: 24,
        }
    }
}
impl EventHistoryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(32 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&self.max_bytes)
            || !(1..=8760).contains(&self.retention_hours)
            || self
                .path
                .to_str()
                .is_none_or(|s| s.len() > 1024 || s.chars().any(char::is_control))
            || !self.path.is_absolute()
            || self.path.file_name().is_none()
            || self
                .path
                .components()
                .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
        {
            return Err(ConfigError::Validation("event_history requires a normalized absolute path, 32 MiB–16 GiB budget and 1–8760 retention hours".into()));
        }
        Ok(())
    }
}

/// Optional local retention of emitted alert summaries. The complete alert
/// continues to use the existing local security-log sink.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AlertHistoryConfig {
    /// Protected owner-only JSON state path; absent disables additional storage.
    pub state_path: Option<PathBuf>,
    /// Period between atomic checkpoints for dirty summaries.
    pub checkpoint_interval_seconds: u64,
    /// Maximum age of a retained summary, including after restart.
    pub retention_days: u16,
}

impl Default for AlertHistoryConfig {
    fn default() -> Self {
        Self {
            state_path: None,
            checkpoint_interval_seconds: 5,
            retention_days: 7,
        }
    }
}

impl AlertHistoryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=MAX_ALERT_HISTORY_CHECKPOINT_INTERVAL_SECONDS)
            .contains(&self.checkpoint_interval_seconds)
        {
            return Err(ConfigError::Validation(format!(
                "alert_history.checkpoint_interval_seconds must be between 1 and {MAX_ALERT_HISTORY_CHECKPOINT_INTERVAL_SECONDS}"
            )));
        }
        if !(1..=MAX_ALERT_HISTORY_RETENTION_DAYS).contains(&self.retention_days) {
            return Err(ConfigError::Validation(format!(
                "alert_history.retention_days must be between 1 and {MAX_ALERT_HISTORY_RETENTION_DAYS}"
            )));
        }
        if let Some(path) = &self.state_path {
            let Some(text) = path.to_str() else {
                return Err(ConfigError::Validation(
                    "alert_history.state_path must be valid UTF-8".to_owned(),
                ));
            };
            if text.is_empty()
                || text.len() > MAX_ALERT_HISTORY_STATE_PATH_BYTES
                || text.chars().any(char::is_control)
                || !path.is_absolute()
                || path
                    .components()
                    .any(|component| component == Component::ParentDir)
                || path.file_name().is_none()
            {
                return Err(ConfigError::Validation(
                    "alert_history.state_path must be an absolute, normalized file path without controls"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Preview opt-in for full local alert persistence. It is independent of the
/// summary checkpoint and every telemetry collection setting.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LocalAlertStoreConfig {
    /// Must be set explicitly; absent or false leaves full-alert persistence off.
    pub enabled: bool,
    /// Absolute path to the database inside an existing owner-only directory.
    pub path: Option<PathBuf>,
    /// Maximum full alert records retained.
    pub max_records: usize,
    /// Maximum logical age of retained alerts.
    pub retention_days: u16,
    /// Main SQLite database page cap, excluding journal and filesystem overhead.
    pub max_database_bytes: u64,
    /// Maximum alerts waiting for the dedicated writer.
    pub queue_capacity: usize,
    /// Interval between retention checks, including when no alerts arrive.
    pub maintenance_interval_seconds: u64,
    /// Separately opted-in, minimized cited process-fault evidence.
    pub fault_evidence: LocalFaultEvidenceConfig,
}

/// The full-alert store does not enable source evidence by implication.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LocalFaultEvidenceConfig {
    /// Default-off permission to retain cited process-fault metadata.
    pub enabled: bool,
    /// Evidence lifetime, no longer than the parent alert lifetime.
    pub retention_days: u16,
}

impl Default for LocalFaultEvidenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_days: 7,
        }
    }
}

impl Default for LocalAlertStoreConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            max_records: 10_000,
            retention_days: 7,
            max_database_bytes: 64 * 1024 * 1024,
            queue_capacity: 256,
            maintenance_interval_seconds: 60,
            fault_evidence: LocalFaultEvidenceConfig::default(),
        }
    }
}

impl LocalAlertStoreConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=100_000).contains(&self.max_records)
            || !(1..=30).contains(&self.retention_days)
            || !(1_048_576..=268_435_456).contains(&self.max_database_bytes)
            || !self.max_database_bytes.is_multiple_of(4096)
            || !(1..=4_096).contains(&self.queue_capacity)
            || !(1..=3_600).contains(&self.maintenance_interval_seconds)
        {
            return Err(ConfigError::Validation(
                "local_alert_store limits are outside supported ranges".to_owned(),
            ));
        }
        if self.enabled && self.path.is_none() {
            return Err(ConfigError::Validation(
                "local_alert_store.enabled requires local_alert_store.path".to_owned(),
            ));
        }
        if !(1..=30).contains(&self.fault_evidence.retention_days)
            || (self.fault_evidence.enabled
                && (!self.enabled || self.fault_evidence.retention_days > self.retention_days))
        {
            return Err(ConfigError::Validation(
                "local_alert_store.fault_evidence requires an enabled parent store and a 1..=30 day lifetime no longer than the parent".to_owned(),
            ));
        }
        if let Some(path) = self.path.as_ref() {
            let Some(text) = path.to_str() else {
                return Err(ConfigError::Validation(
                    "local_alert_store.path must be valid UTF-8".to_owned(),
                ));
            };
            if text.is_empty()
                || text.len() > MAX_LOCAL_ALERT_STORE_PATH_BYTES
                || text.chars().any(char::is_control)
                || !path.is_absolute()
                || path.file_name().is_none()
                || path
                    .components()
                    .any(|component| component == Component::ParentDir)
            {
                return Err(ConfigError::Validation(
                    "local_alert_store.path must be absolute and normalized without controls"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Opt-in, bounded host-local execution-frequency baseline.
///
/// Enabling the baseline does not send data off-host and does not turn rarity
/// into a security alert. Persistence remains separately opt-in through an
/// explicit protected local state path.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HostBaselineConfig {
    /// Learn and assess canonical process-execution events.
    pub enabled: bool,
    /// Explicitly resolve and retain broad executable-path frequency during learning.
    /// Exclusions and maintenance can still resolve paths under their own policies.
    /// Turning this off after use requires an explicit baseline reset.
    pub executable_path_history: bool,
    /// Learn exact process-command to canonical file-path relationships.
    pub file_activity: bool,
    /// Seal monitoring state as soon as configured minimums are met.
    pub auto_seal: bool,
    /// Maximum distinct keys retained in each frequency dimension.
    pub max_entries_per_dimension: usize,
    /// Combined byte budget for all retained keys.
    pub max_key_bytes: usize,
    /// Eligible observations required before sealing.
    pub minimum_learning_observations: u64,
    /// Distinct process commands required before sealing.
    pub minimum_process_commands: usize,
    /// Observations required for one key to be classified as common.
    pub common_observation_threshold: u64,
    /// Exact process command labels excluded from learning.
    pub excluded_process_commands: Vec<String>,
    /// Exact absolute executable paths excluded from learning when safely resolvable.
    pub excluded_executable_paths: Vec<String>,
    /// Optional protected local JSON state file used across daemon restarts.
    pub state_path: Option<PathBuf>,
    /// Seconds between atomic persistence checkpoints while state is dirty.
    pub checkpoint_interval_seconds: u64,
    /// Optional count half-life used to age retained observations.
    pub decay_half_life_seconds: Option<u64>,
}

impl Default for HostBaselineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            executable_path_history: false,
            file_activity: false,
            auto_seal: true,
            max_entries_per_dimension: DEFAULT_HOST_BASELINE_ENTRIES_PER_DIMENSION,
            max_key_bytes: DEFAULT_HOST_BASELINE_KEY_BYTES,
            minimum_learning_observations: DEFAULT_HOST_BASELINE_LEARNING_OBSERVATIONS,
            minimum_process_commands: DEFAULT_HOST_BASELINE_PROCESS_COMMANDS,
            common_observation_threshold: DEFAULT_HOST_BASELINE_COMMON_OBSERVATIONS,
            excluded_process_commands: Vec::new(),
            excluded_executable_paths: Vec::new(),
            state_path: None,
            checkpoint_interval_seconds: DEFAULT_HOST_BASELINE_CHECKPOINT_INTERVAL_SECONDS,
            decay_half_life_seconds: None,
        }
    }
}

impl HostBaselineConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=MAX_HOST_BASELINE_ENTRIES_PER_DIMENSION).contains(&self.max_entries_per_dimension)
        {
            return Err(ConfigError::Validation(format!(
                "baseline.max_entries_per_dimension must be between 1 and {MAX_HOST_BASELINE_ENTRIES_PER_DIMENSION}"
            )));
        }
        if !(1..=MAX_HOST_BASELINE_KEY_BYTES).contains(&self.max_key_bytes) {
            return Err(ConfigError::Validation(format!(
                "baseline.max_key_bytes must be between 1 and {MAX_HOST_BASELINE_KEY_BYTES}"
            )));
        }
        if !(1..=MAX_HOST_BASELINE_LEARNING_OBSERVATIONS)
            .contains(&self.minimum_learning_observations)
        {
            return Err(ConfigError::Validation(format!(
                "baseline.minimum_learning_observations must be between 1 and {MAX_HOST_BASELINE_LEARNING_OBSERVATIONS}"
            )));
        }
        if !(1..=self.max_entries_per_dimension).contains(&self.minimum_process_commands) {
            return Err(ConfigError::Validation(
                "baseline.minimum_process_commands must be between 1 and baseline.max_entries_per_dimension"
                    .to_owned(),
            ));
        }
        if self.common_observation_threshold == 0 {
            return Err(ConfigError::Validation(
                "baseline.common_observation_threshold must be greater than zero".to_owned(),
            ));
        }
        if !(1..=MAX_HOST_BASELINE_CHECKPOINT_INTERVAL_SECONDS)
            .contains(&self.checkpoint_interval_seconds)
        {
            return Err(ConfigError::Validation(format!(
                "baseline.checkpoint_interval_seconds must be between 1 and {MAX_HOST_BASELINE_CHECKPOINT_INTERVAL_SECONDS}"
            )));
        }
        if let Some(decay_half_life_seconds) = self.decay_half_life_seconds {
            if !self.enabled {
                return Err(ConfigError::Validation(
                    "baseline.decay_half_life_seconds requires baseline.enabled = true".to_owned(),
                ));
            }
            if !(1..=MAX_HOST_BASELINE_DECAY_HALF_LIFE_SECONDS).contains(&decay_half_life_seconds) {
                return Err(ConfigError::Validation(format!(
                    "baseline.decay_half_life_seconds must be between 1 and {MAX_HOST_BASELINE_DECAY_HALF_LIFE_SECONDS}"
                )));
            }
        }
        if self.state_path.is_some() && !self.enabled {
            return Err(ConfigError::Validation(
                "baseline.state_path requires baseline.enabled = true".to_owned(),
            ));
        }
        if let Some(state_path) = &self.state_path {
            let Some(state_path_text) = state_path.to_str() else {
                return Err(ConfigError::Validation(
                    "baseline.state_path must be valid UTF-8".to_owned(),
                ));
            };
            if state_path_text.is_empty()
                || state_path_text.len() > MAX_HOST_BASELINE_STATE_PATH_BYTES
            {
                return Err(ConfigError::Validation(format!(
                    "baseline.state_path must contain between 1 and {MAX_HOST_BASELINE_STATE_PATH_BYTES} bytes"
                )));
            }
            if !state_path.is_absolute() {
                return Err(ConfigError::Validation(
                    "baseline.state_path must be absolute".to_owned(),
                ));
            }
            if state_path
                .components()
                .any(|component| component == Component::ParentDir)
            {
                return Err(ConfigError::Validation(
                    "baseline.state_path must not contain '..' components".to_owned(),
                ));
            }
            if state_path.file_name().is_none() {
                return Err(ConfigError::Validation(
                    "baseline.state_path must name a file".to_owned(),
                ));
            }
            if state_path_text.chars().any(char::is_control) {
                return Err(ConfigError::Validation(
                    "baseline.state_path must not contain control characters".to_owned(),
                ));
            }
        }
        if self.excluded_process_commands.len() > MAX_HOST_BASELINE_EXCLUSIONS {
            return Err(ConfigError::Validation(format!(
                "baseline.excluded_process_commands cannot contain more than {MAX_HOST_BASELINE_EXCLUSIONS} entries"
            )));
        }
        let mut unique = HashSet::with_capacity(self.excluded_process_commands.len());
        for command in &self.excluded_process_commands {
            if command.is_empty() || command.len() > MAX_HOST_BASELINE_COMMAND_BYTES {
                return Err(ConfigError::Validation(format!(
                    "baseline.excluded_process_commands entries must contain between 1 and {MAX_HOST_BASELINE_COMMAND_BYTES} bytes"
                )));
            }
            if !unique.insert(command) {
                return Err(ConfigError::Validation(
                    "baseline.excluded_process_commands cannot contain duplicates".to_owned(),
                ));
            }
        }
        if self.excluded_executable_paths.len() > MAX_HOST_BASELINE_EXCLUSIONS {
            return Err(ConfigError::Validation(format!(
                "baseline.excluded_executable_paths cannot contain more than {MAX_HOST_BASELINE_EXCLUSIONS} entries"
            )));
        }
        let mut unique = HashSet::with_capacity(self.excluded_executable_paths.len());
        let mut total_bytes = 0usize;
        for path in &self.excluded_executable_paths {
            let path_bytes = path.as_bytes();
            if path_bytes.is_empty() || path_bytes.len() > MAX_HOST_BASELINE_EXCLUDED_PATH_BYTES {
                return Err(ConfigError::Validation(format!(
                    "baseline.excluded_executable_paths entries must contain between 1 and {MAX_HOST_BASELINE_EXCLUDED_PATH_BYTES} bytes"
                )));
            }
            let parsed = Path::new(path);
            if !parsed.is_absolute() {
                return Err(ConfigError::Validation(
                    "baseline.excluded_executable_paths entries must be absolute".to_owned(),
                ));
            }
            if parsed
                .components()
                .any(|component| component == Component::ParentDir)
            {
                return Err(ConfigError::Validation(
                    "baseline.excluded_executable_paths entries must not contain '..' components"
                        .to_owned(),
                ));
            }
            if path.chars().any(char::is_control) {
                return Err(ConfigError::Validation(
                    "baseline.excluded_executable_paths entries must not contain control characters"
                        .to_owned(),
                ));
            }
            if !unique.insert(path) {
                return Err(ConfigError::Validation(
                    "baseline.excluded_executable_paths cannot contain duplicates".to_owned(),
                ));
            }
            total_bytes = total_bytes.saturating_add(path_bytes.len());
            if total_bytes > MAX_HOST_BASELINE_EXCLUDED_PATH_TOTAL_BYTES {
                return Err(ConfigError::Validation(format!(
                    "baseline.excluded_executable_paths cannot exceed {MAX_HOST_BASELINE_EXCLUDED_PATH_TOTAL_BYTES} total bytes"
                )));
            }
        }
        Ok(())
    }
}

fn validate_socket_path(path: &Path) -> Result<(), ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::Validation(
            "agent.socket_path must be absolute".to_owned(),
        ));
    }

    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(ConfigError::Validation(
            "agent.socket_path must not contain '..' components".to_owned(),
        ));
    }

    if path.file_name().is_none() {
        return Err(ConfigError::Validation(
            "agent.socket_path must name a socket file".to_owned(),
        ));
    }

    Ok(())
}

/// Daemon lifecycle, logging, and local IPC configuration.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Separately permit explicit SIGKILL for exact verified process executions. Disabled by default; never escalates SIGTERM automatically.
    pub process_force_termination_enabled: bool,
    /// Consent to verified-process SIGTERM. Disabled by default; automatic response additionally requires the separate behavior policy in Enforce.
    pub process_termination_enabled: bool,
    /// Protected local response journal. Requests must be durably recorded before a signal is sent.
    pub process_response_state_path: PathBuf,
    /// Minimum severity emitted by structured logging.
    pub log_level: LogLevel,
    /// Encoding used for messages written to stdout.
    pub log_format: LogFormat,
    /// Filesystem path of the local Unix control socket.
    pub socket_path: PathBuf,
    /// Per-request memory bound for local IPC input.
    pub max_ipc_request_bytes: usize,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            process_force_termination_enabled: false,
            process_termination_enabled: false,
            process_response_state_path: PathBuf::from(
                "/var/lib/darkaegis/process-response/history.json",
            ),
            log_level: LogLevel::Info,
            log_format: LogFormat::Json,
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            max_ipc_request_bytes: DEFAULT_MAX_IPC_REQUEST_BYTES,
        }
    }
}

/// Supported structured-log severity filters.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Highly detailed diagnostic output.
    Trace,
    /// Developer-oriented diagnostic output.
    Debug,
    /// Normal operational messages.
    #[default]
    Info,
    /// Recoverable or degraded behavior.
    Warn,
    /// Operation failures requiring attention.
    Error,
}

impl Display for LogLevel {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        };
        formatter.write_str(value)
    }
}

/// Supported encodings for local operational logs.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line, suitable for journal and machine processing.
    #[default]
    Json,
    /// Compact human-readable text for interactive development.
    Compact,
}

/// Collector enablement requested by configuration.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Expected evidence sources, independent of collector enablement and response.
    pub required_sources: Vec<darkaegis_events::MonitoringSource>,
    /// Default-Off selected file mutations with exact operation-time attribution.
    #[serde(default)]
    pub persistence_evidence: PersistenceEvidenceConfig,
    /// Default-Off interpreter launch/input observations in explicit cgroup v2 scopes.
    #[serde(default)]
    pub interpreter_evidence: InterpreterEvidenceConfig,
    /// Opt-in bounded user/group investigation context.
    #[serde(default)]
    pub identity_context: IdentityContextConfig,
    /// Collect process lifecycle events.
    pub processes: bool,
    /// Explicit opt-in to the separately licensed exact task-birth source.
    #[serde(default)]
    pub process_identity: ProcessIdentitySourceConfig,
    /// Separately opted-in post-success process arguments (sensitive data).
    #[serde(default)]
    pub process_arguments: ProcessArgumentsConfig,

    /// Installed eBPF object used by Linux process, network, and signal collectors.
    pub process_ebpf_object_path: PathBuf,
    /// Per-subscriber capacity of the bounded live-event stream.
    pub event_stream_capacity: usize,
    /// Collect process-associated network events.
    #[serde(default, deserialize_with = "deserialize_network_config")]
    pub network: NetworkTelemetryConfig,
    /// Collect selected security-relevant filesystem events.
    #[serde(default, deserialize_with = "deserialize_filesystem_config")]
    pub filesystem: FilesystemTelemetryConfig,
    /// Publish selected security signals with exact-generation process context.
    #[serde(default)]
    pub signal_context: SignalContextTelemetryConfig,
    /// Observe exact current-exec metadata; does not collect executable bytes.
    #[serde(default)]
    pub current_exec: CurrentExecTelemetryConfig,
    /// Research-only, observe-only pre-success resolved-exec stream.
    #[serde(default)]
    pub resolved_exec_observer: ResolvedExecObserverConfig,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            required_sources: Vec::new(),
            persistence_evidence: PersistenceEvidenceConfig::default(),
            interpreter_evidence: InterpreterEvidenceConfig::default(),
            identity_context: IdentityContextConfig::default(),
            processes: false,
            process_identity: ProcessIdentitySourceConfig::default(),
            process_arguments: ProcessArgumentsConfig::default(),

            process_ebpf_object_path: PathBuf::from(DEFAULT_PROCESS_EBPF_OBJECT_PATH),
            event_stream_capacity: DEFAULT_EVENT_STREAM_CAPACITY,
            network: NetworkTelemetryConfig::default(),
            filesystem: FilesystemTelemetryConfig::default(),
            signal_context: SignalContextTelemetryConfig::default(),
            current_exec: CurrentExecTelemetryConfig::default(),
            resolved_exec_observer: ResolvedExecObserverConfig::default(),
        }
    }
}

/// Bounded identity metadata for investigations; no new response authority.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityContextConfig {
    /// Collect event-proven user/group context across all enabled telemetry families.
    pub enabled: bool,
    /// Resolve only relevant numeric IDs through bounded source-host account/group files.
    pub account_names: bool,
    /// Read separately timed process credentials through exact live identity guards.
    pub process_snapshots: bool,
    /// Bound optional live reads to 1–128 attempts per second; original event IDs remain available.
    pub max_snapshots_per_second: u32,
    /// Maximum exact-process admission/cache entries, 64–16384; no unbounded host inventory.
    pub cache_capacity: usize,
    /// Minimum resampling interval for unchanged incidental process context, 30–3600 seconds.
    pub refresh_seconds: u64,
}
impl Default for IdentityContextConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            account_names: true,
            process_snapshots: true,
            max_snapshots_per_second: 32,
            cache_capacity: 2048,
            refresh_seconds: 300,
        }
    }
}
impl IdentityContextConfig {
    fn validate(&self, telemetry: &TelemetryConfig) -> Result<(), ConfigError> {
        if !(1..=128).contains(&self.max_snapshots_per_second)
            || !(64..=16384).contains(&self.cache_capacity)
            || !(30..=3600).contains(&self.refresh_seconds)
        {
            return Err(ConfigError::Validation("telemetry.identity_context requires max_snapshots_per_second 1–128, cache_capacity 64–16384 and refresh_seconds 30–3600".into()));
        }
        if self.enabled && (!telemetry.processes || !telemetry.process_identity.enabled) {
            return Err(ConfigError::Validation(
                "telemetry.identity_context requires enabled exact process identity telemetry"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Exact selected regular-file mutation evidence, independent of response/export.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PersistenceEvidenceConfig {
    /// Retry missing or recreated cgroups with fresh proof; record loss and changed selections stay latched.
    pub recover_cgroup_scopes: bool,
    /// Opt in to successful write/rename metadata. No contents or arguments are read.
    pub enabled: bool,
    /// Protected GPL CO-RE object for the separately qualified observer.
    pub object_path: PathBuf,
    /// Up to eight explicit protected non-root cgroup-v2 directories; identity is held.
    pub cgroup_paths: Vec<PathBuf>,
    /// Selected directories' immediate regular-file children, never recursive.
    pub directories: Vec<PathBuf>,
    /// Exact selected filenames; a pinned parent also covers creation/replacement.
    pub files: Vec<PathBuf>,
    /// Bounded execution anchors and pending associations, 16–4096; exhaustion after historical reclamation revokes response eligibility.
    pub process_capacity: usize,
    /// Bounded native delivery queue, 64–4096; loss is visible and revokes eligibility.
    pub queue_capacity: usize,
    /// Observe successful non-no-op size changes, including truncate/ftruncate/O_TRUNC; default Off.
    pub collect_truncate: bool,
    /// Observe successful regular-file entry removal, without claiming data erasure; default Off.
    pub collect_unlink: bool,
}
impl Default for PersistenceEvidenceConfig {
    fn default() -> Self {
        Self {
            collect_truncate: false,
            collect_unlink: false,
            recover_cgroup_scopes: true,
            enabled: false,
            object_path: "/usr/lib/darkaegis/ebpf/darkaegis-persistence-mutation.bpf.o".into(),
            cgroup_paths: vec![],
            directories: vec![],
            files: vec![],
            process_capacity: 256,
            queue_capacity: 256,
        }
    }
}
fn mutation_path(path: &Path, maximum: usize) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .to_str()
            .is_some_and(|s| s.len() <= maximum && !s.chars().any(char::is_control))
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
impl PersistenceEvidenceConfig {
    fn validate(&self, telemetry: &TelemetryConfig) -> Result<(), ConfigError> {
        let fail =
            |s: &str| ConfigError::Validation(format!("telemetry.persistence_evidence: {s}"));
        if !mutation_path(&self.object_path, 4096)
            || self.cgroup_paths.len() > 8
            || self.directories.len() + self.files.len() > 16
            || !(16..=4096).contains(&self.process_capacity)
            || !(64..=4096).contains(&self.queue_capacity)
            || self.cgroup_paths.iter().any(|p| !mutation_path(p, 4096))
            || self.directories.iter().any(|p| !mutation_path(p, 3840))
            || self
                .files
                .iter()
                .any(|p| !mutation_path(p, 4096) || p.file_name().is_none_or(|n| n.len() > 255))
        {
            return Err(fail(
                "requires bounded normalized absolute paths, at most eight cgroups, sixteen selections and bounded capacities",
            ));
        }
        let groups: HashSet<_> = self.cgroup_paths.iter().collect();
        let targets: HashSet<_> = self.directories.iter().chain(&self.files).collect();
        if groups.len() != self.cgroup_paths.len()
            || targets.len() != self.directories.len() + self.files.len()
            || self.files.iter().any(|f| {
                f.parent()
                    .is_some_and(|p| self.directories.iter().any(|d| p == d))
            })
        {
            return Err(fail(
                "duplicate/overlapping exact selections are not allowed",
            ));
        }
        if self.enabled
            && (!telemetry.processes
                || !telemetry.process_identity.enabled
                || groups.is_empty()
                || targets.is_empty())
        {
            return Err(fail(
                "enabled collection requires exact process telemetry and explicit cgroup and file/directory selections",
            ));
        }
        Ok(())
    }
}
fn validate_persistence_policy(
    policy: &BehaviorResponseConfig,
    source: &PersistenceEvidenceConfig,
) -> Result<(), ConfigError> {
    let fail = |s: &str| {
        ConfigError::Validation(format!(
            "prevention.behavior_response.persistence_paths: {s}"
        ))
    };
    let paths: HashSet<_> = policy.persistence_paths.iter().collect();
    if paths.len() != policy.persistence_paths.len()
        || paths.len() > 16
        || paths.iter().any(|p| !mutation_path(p, 4096))
    {
        return Err(fail(
            "requires up to sixteen distinct normalized exact selection paths",
        ));
    }
    if policy.respond_to_file_tampering && !(source.collect_truncate || source.collect_unlink) {
        return Err(fail(
            "file-tampering response requires explicit truncate or unlink collection",
        ));
    }
    if (policy.respond_to_persistence_mutation || policy.respond_to_file_tampering)
        && (!source.enabled
            || paths.is_empty()
            || paths
                .iter()
                .any(|p| !source.directories.contains(p) && !source.files.contains(p)))
    {
        return Err(fail(
            "enabled response requires collection and an explicit nonempty subset of its exact directory/file selections",
        ));
    }
    Ok(())
}

/// Metadata-only interpreter evidence; observation never grants response authority.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct InterpreterEvidenceConfig {
    /// Opt in to scoped interpreter evidence. Existing collectors remain independent.
    pub enabled: bool,
    /// Protected GPL CO-RE object; unavailable hooks stop only this optional source.
    pub object_path: PathBuf,
    /// Explicit non-root cgroup v2 directories. Exact directory identities are held; replaced scopes require restart.
    pub cgroup_paths: Vec<PathBuf>,
    /// Observe kernel script handoffs and successful interpreter installation; no statement-execution claim.
    pub kernel_script_launches: bool,
    /// Consent to bounded argument inspection of pinned runtimes in selected scopes to confirm file-operand reads. No other arguments are published.
    pub explicit_input_reads: bool,
    /// Trusted shell image for the direct-file grammar; supply its expected SHA-256 too. Names alone grant no profile.
    pub shell_executable: Option<PathBuf>,
    /// Expected lowercase SHA-256 of the protected shell image. A changed image is unavailable until explicitly updated.
    pub shell_sha256: Option<String>,
    /// Trusted CPython image for the direct-file grammar; supply its expected SHA-256 too.
    pub python_executable: Option<PathBuf>,
    /// Expected lowercase SHA-256 of the protected CPython image; never a script signature.
    pub python_sha256: Option<String>,
    /// Maximum active exact processes and pending bindings. Reaching the bound reports a gap instead of evicting proof.
    pub process_capacity: usize,
}
impl Default for InterpreterEvidenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            object_path: "/usr/lib/darkaegis/ebpf/darkaegis-interpreter-evidence.bpf.o".into(),
            cgroup_paths: vec![],
            kernel_script_launches: true,
            explicit_input_reads: false,
            shell_executable: None,
            shell_sha256: None,
            python_executable: None,
            python_sha256: None,
            process_capacity: 256,
        }
    }
}
impl InterpreterEvidenceConfig {
    fn validate(&self, telemetry: &TelemetryConfig) -> Result<(), ConfigError> {
        let fail = |message: &str| {
            ConfigError::Validation(format!("telemetry.interpreter_evidence: {message}"))
        };
        let normalized = |p: &Path| {
            p.is_absolute()
                && p != Path::new("/")
                && p.to_str()
                    .is_some_and(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
                && p.components().all(|c| {
                    matches!(
                        c,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )
                })
        };
        if !normalized(&self.object_path)
            || self.cgroup_paths.len() > 8
            || self.cgroup_paths.iter().any(|p| !normalized(p))
            || self
                .cgroup_paths
                .iter()
                .enumerate()
                .any(|(i, p)| self.cgroup_paths[..i].contains(p))
            || !(1..=4096).contains(&self.process_capacity)
        {
            return Err(fail(
                "requires normalized paths, at most eight unique explicit scopes and a capacity of 1–4096",
            ));
        }
        for (path, hash) in [
            (&self.shell_executable, &self.shell_sha256),
            (&self.python_executable, &self.python_sha256),
        ] {
            match (path, hash) {
                (None, None) => {}
                (Some(p), Some(h))
                    if normalized(p)
                        && h.len() == 64
                        && h.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {}
                _ => {
                    return Err(fail(
                        "runtime pins require both a normalized image path and its lowercase expected SHA-256",
                    ));
                }
            }
        }
        if self.enabled
            && (!telemetry.processes
                || !telemetry.process_identity.enabled
                || self.cgroup_paths.is_empty()
                || (!self.kernel_script_launches && !self.explicit_input_reads))
        {
            return Err(fail(
                "enabled collection requires exact process telemetry, explicit scopes and at least one observation kind",
            ));
        }
        if self.enabled
            && self.explicit_input_reads
            && self.shell_executable.is_none()
            && self.python_executable.is_none()
        {
            return Err(fail(
                "input reads require at least one explicitly pinned runtime; this option consents to scoped argument inspection",
            ));
        }
        Ok(())
    }
}

/// Host-kernel exact generation selection, for local observation.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessIdentitySourceConfig {
    /// Explicit GPL source selection; false preserves the legacy source.
    pub enabled: bool,
    /// Root-installed GPL task-birth metadata object.
    pub object_path: PathBuf,
    /// Existing bpffs root for short-lived private shared-map pins.
    pub bpffs_root: PathBuf,
}
impl Default for ProcessIdentitySourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            object_path: PathBuf::from("/usr/lib/darkaegis/ebpf/darkaegis-task-birth.bpf.o"),
            bpffs_root: PathBuf::from("/sys/fs/bpf"),
        }
    }
}

impl TelemetryConfig {
    /// Returns stable names for every requested collector.
    pub fn enabled_modules(&self) -> Vec<&'static str> {
        let mut modules = Vec::with_capacity(8);
        if self.identity_context.enabled {
            modules.push("identity_context");
        }
        if self.interpreter_evidence.enabled {
            modules.push("interpreter_evidence");
        }
        if self.persistence_evidence.enabled {
            modules.push("persistence_evidence");
        }
        if self.processes {
            modules.push("processes");
        }
        if self.process_arguments.enabled {
            modules.push("process_arguments");
        }

        if self.network.enabled {
            modules.push("network");
        }
        if self.filesystem.enabled {
            modules.push("filesystem");
        }
        if self.signal_context.enabled {
            modules.push("signal_context");
        }
        if self.current_exec.enabled {
            modules.push("current_exec");
        }
        if self.resolved_exec_observer.enabled {
            modules.push("resolved_exec_observer");
        }
        modules
    }
}

/// Experimental metadata-only source. It never publishes events or scores.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedExecObserverConfig {
    /// Explicitly enable all-process observation; defaults off.
    pub enabled: bool,
    /// Separate GPL CO-RE object. The installed main eBPF object is unchanged.
    pub object_path: PathBuf,
}

impl Default for ResolvedExecObserverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            object_path: PathBuf::from(DEFAULT_RESOLVED_EXEC_OBJECT_PATH),
        }
    }
}

/// Sensitive exec-time argv capture, held only in finite agent memory.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessArgumentsConfig {
    /// Explicit administrator consent; defaults false on every upgrade.
    pub enabled: bool,
    /// GPL CO-RE object built with the exact-fork-map variant.
    pub object_path: PathBuf,
    /// Existing bpffs root used only for a short-lived map handoff pin.
    pub bpffs_root: PathBuf,
    /// Maximum exact exec observations retained in agent memory.
    pub cache_capacity: usize,
}

impl Default for ProcessArgumentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            object_path: PathBuf::from(DEFAULT_EXEC_ARGUMENTS_OBJECT_PATH),
            bpffs_root: PathBuf::from("/sys/fs/bpf"),
            cache_capacity: 1_024,
        }
    }
}

/// Separately opt-in kernel source for exact current-exec metadata.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CurrentExecTelemetryConfig {
    /// Attach the CO-RE source and maintain its exact-generation state.
    pub enabled: bool,
    /// Production object; a test-injection object is refused at attach.
    pub object_path: PathBuf,
    /// Observe same-hook exact exec and fork-graph identity without publication.
    pub graph_bridge: bool,
    /// Observe pre-attach execs with unavailable fork history; never publish them.
    pub graph_missing_fork_observer: bool,
    /// Observe exact exec and leader exit on one ring; never publish either.
    pub graph_ordered_lifecycle_observer: bool,
    /// Finite exact-exit replay boundaries before only the shadow gate stops.
    pub graph_ordered_exit_boundary_capacity: usize,
    /// Experimental observe-only durable journal worker; never a canonical owner.
    pub graph_ordered_journal_observer: bool,
    /// Fresh owner-only journal path; existing state is refused at startup.
    pub graph_ordered_journal_path: PathBuf,
    /// Maximum exact lifecycle records synchronized in one journal batch.
    pub graph_ordered_journal_batch_records: usize,
    /// Finite handoff queue; overflow stops only the journal observer.
    pub graph_ordered_journal_queue_capacity: usize,
    /// GPL CO-RE graph-exec object.
    pub graph_bridge_object_path: PathBuf,
    /// Existing bpffs root for the short-lived shared-map pin.
    pub graph_bridge_bpffs_root: PathBuf,
}

impl Default for CurrentExecTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            object_path: PathBuf::from(DEFAULT_CURRENT_EXEC_OBJECT_PATH),
            graph_bridge: false,
            graph_missing_fork_observer: false,
            graph_ordered_lifecycle_observer: false,
            graph_ordered_exit_boundary_capacity: 65_536,
            graph_ordered_journal_observer: false,
            graph_ordered_journal_path: PathBuf::from("/var/lib/darkaegis/graph-ordered.journal"),
            graph_ordered_journal_batch_records: 64,
            graph_ordered_journal_queue_capacity: 4096,
            graph_bridge_object_path: PathBuf::from(DEFAULT_GRAPH_EXEC_OBJECT_PATH),
            graph_bridge_bpffs_root: PathBuf::from("/sys/fs/bpf"),
        }
    }
}

/// Opt-in publication of contextualized local security signals.
///
/// Established feature switches default on behind the disabled master switch.
/// Newly integrated signal families default off so an upgrade cannot broaden
/// collection when an existing installation later enables the module.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SignalContextTelemetryConfig {
    /// Start the integrated signal-context source.
    pub enabled: bool,
    /// Collect selected fatal process signals and publish their graph context.
    pub process_faults: bool,
    /// Collect successful direct credential transitions for signal context.
    pub privilege_changes: bool,
    /// Collect successful executable mappings and protection changes.
    pub memory_activity: bool,
    /// Inspect successful process executions for main-image ELF hardening metadata.
    pub executable_images: bool,
    /// Measure a pinned main image when it matches the executing kernel file.
    pub executable_sha256: bool,
    /// Collect successful cross-process access operations without their content.
    pub process_access: bool,
    /// Capacity of the userspace executable-image enrichment queue.
    pub executable_image_queue_capacity: usize,
}

impl Default for SignalContextTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            process_faults: true,
            privilege_changes: true,
            memory_activity: false,
            executable_images: false,
            executable_sha256: false,
            process_access: false,
            executable_image_queue_capacity: DEFAULT_EXECUTABLE_IMAGE_QUEUE_CAPACITY,
        }
    }
}

impl SignalContextTelemetryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.executable_sha256 && !(self.enabled && self.executable_images) {
            return Err(ConfigError::Validation(
                "telemetry.signal_context.executable_sha256 requires enabled signal_context and executable_images".to_owned(),
            ));
        }
        if self.enabled
            && !self.process_faults
            && !self.privilege_changes
            && !self.memory_activity
            && !self.executable_images
            && !self.process_access
        {
            return Err(ConfigError::Validation(
                "enabled signal-context telemetry requires at least one capture family".to_owned(),
            ));
        }
        if !(MIN_EXECUTABLE_IMAGE_QUEUE_CAPACITY..=MAX_EXECUTABLE_IMAGE_QUEUE_CAPACITY)
            .contains(&self.executable_image_queue_capacity)
        {
            return Err(ConfigError::Validation(format!(
                "telemetry.signal_context.executable_image_queue_capacity must be between {MIN_EXECUTABLE_IMAGE_QUEUE_CAPACITY} and {MAX_EXECUTABLE_IMAGE_QUEUE_CAPACITY}"
            )));
        }
        Ok(())
    }
}

/// Bounded, high-value filesystem collection policy.
///
/// The category switches are the sensible scope that becomes effective only
/// after the master `enabled` setting is explicitly selected. Input access
/// requires its own explicit directories and permission; broad read monitoring
/// remains unsupported.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemTelemetryConfig {
    /// Start the currently supported filesystem collectors.
    pub enabled: bool,
    /// Collect writes under system configuration roots such as `/etc`.
    pub system_configuration_writes: bool,
    /// Collect completed writes and regular `.service` creation metadata.
    pub service_unit_writes: bool,
    /// Collect writes to cron and other scheduled-task configuration.
    pub scheduled_task_writes: bool,
    /// Collect writes to SSH client and server configuration.
    pub ssh_configuration_writes: bool,
    /// Collect writes to user `authorized_keys` files.
    pub authorized_keys_writes: bool,
    /// Collect writes to `/etc/sudoers` and `/etc/sudoers.d`.
    pub sudoers_writes: bool,
    /// Collect writes to interactive and login shell startup files.
    pub shell_startup_writes: bool,
    /// Collect creation of files that become executable.
    pub executable_file_creation: bool,
    /// Collect execution from temporary-memory and temporary-disk locations.
    pub temporary_file_execution: bool,
    /// Collect writes to privileged executable locations.
    pub privileged_binary_writes: bool,
    /// Additional absolute roots selected by the administrator.
    pub additional_watch_paths: Vec<PathBuf>,
    /// Observe regular-file access in explicitly selected directories; metadata only, not script-execution proof. Off by default.
    pub input_access: bool,
    /// Up to 32 non-root absolute directories; immediate children only, with no recursive or mount-wide read monitoring.
    pub input_access_directories: Vec<PathBuf>,
    /// Capacity of the bounded userspace filesystem-event handoff queue.
    pub queue_capacity: usize,
}

impl Default for FilesystemTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            system_configuration_writes: true,
            service_unit_writes: true,
            scheduled_task_writes: true,
            ssh_configuration_writes: true,
            authorized_keys_writes: true,
            sudoers_writes: true,
            shell_startup_writes: true,
            executable_file_creation: false,
            temporary_file_execution: false,
            privileged_binary_writes: true,
            additional_watch_paths: Vec::new(),
            input_access: false,
            input_access_directories: Vec::new(),
            queue_capacity: DEFAULT_FILESYSTEM_QUEUE_CAPACITY,
        }
    }
}

impl FilesystemTelemetryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_FILESYSTEM_QUEUE_CAPACITY..=MAX_FILESYSTEM_QUEUE_CAPACITY)
            .contains(&self.queue_capacity)
        {
            return Err(ConfigError::Validation(format!(
                "telemetry.filesystem.queue_capacity must be between {MIN_FILESYSTEM_QUEUE_CAPACITY} and {MAX_FILESYSTEM_QUEUE_CAPACITY}"
            )));
        }

        if self.additional_watch_paths.len() > MAX_ADDITIONAL_FILESYSTEM_PATHS {
            return Err(ConfigError::Validation(format!(
                "telemetry.filesystem.additional_watch_paths accepts at most {MAX_ADDITIONAL_FILESYSTEM_PATHS} entries"
            )));
        }
        for path in &self.additional_watch_paths {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| component == Component::ParentDir)
                || path.parent().is_none()
            {
                return Err(ConfigError::Validation(
                    "telemetry.filesystem.additional_watch_paths entries must be absolute, non-root paths without '..' components"
                        .to_owned(),
                ));
            }
        }

        let has_close_write_scope = self.system_configuration_writes
            || self.service_unit_writes
            || self.scheduled_task_writes
            || self.ssh_configuration_writes
            || self.authorized_keys_writes
            || self.sudoers_writes
            || self.shell_startup_writes
            || self.privileged_binary_writes
            || !self.additional_watch_paths.is_empty();
        if self.enabled && self.executable_file_creation {
            return Err(ConfigError::Validation(
                "telemetry.filesystem.executable_file_creation is not yet available in the daemon; set it to false"
                    .to_owned(),
            ));
        }
        if self.input_access_directories.len() > 32
            || self.input_access_directories.iter().any(|p| {
                !p.is_absolute()
                    || p.parent().is_none()
                    || p.to_str()
                        .is_none_or(|s| s.len() > 1024 || s.chars().any(char::is_control))
                    || !p
                        .components()
                        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            })
        {
            return Err(ConfigError::Validation("telemetry.filesystem.input_access_directories requires at most 32 normalized non-root absolute directories".into()));
        }
        if self.input_access && (!self.enabled || self.input_access_directories.is_empty()) {
            return Err(ConfigError::Validation(
                "input access requires filesystem.enabled and explicit input_access_directories"
                    .into(),
            ));
        }
        if self.enabled
            && !has_close_write_scope
            && !self.temporary_file_execution
            && !self.input_access
        {
            return Err(ConfigError::Validation(
                "enabled filesystem telemetry requires at least one close-write category, additional watch path, or temporary execution"
                    .to_owned(),
            ));
        }

        Ok(())
    }
}

/// Bounded network collection and enrichment policy.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkTelemetryConfig {
    /// Start network collection.
    pub enabled: bool,
    /// Cgroup-v2 subtree whose socket operations are observed.
    pub cgroup_path: PathBuf,
    /// Collect accepted inbound connections.
    pub inbound: bool,
    /// Collect outbound connection activity.
    pub outbound: bool,
    /// Collect TCP socket activity.
    pub tcp: bool,
    /// Collect connected and explicitly addressed UDP activity.
    pub udp: bool,
    /// Suppress repeated UDP observations for one process/socket/destination.
    pub udp_duplicate_window_seconds: u64,
    /// Retain failed connection attempts when the collector can observe them.
    pub failed_attempts: bool,
    /// Capacity of the bounded userspace network-event handoff queue.
    pub queue_capacity: usize,
    /// Optional derived metadata, disabled unless explicitly requested.
    pub enrichment: NetworkEnrichmentConfig,
}

impl Default for NetworkTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cgroup_path: PathBuf::from(DEFAULT_NETWORK_CGROUP_PATH),
            inbound: true,
            outbound: true,
            tcp: true,
            udp: true,
            udp_duplicate_window_seconds: DEFAULT_UDP_DUPLICATE_WINDOW_SECONDS,
            failed_attempts: true,
            queue_capacity: DEFAULT_NETWORK_QUEUE_CAPACITY,
            enrichment: NetworkEnrichmentConfig::default(),
        }
    }
}

impl NetworkTelemetryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.cgroup_path.is_absolute()
            || self
                .cgroup_path
                .components()
                .any(|component| component == Component::ParentDir)
        {
            return Err(ConfigError::Validation(
                "telemetry.network.cgroup_path must be absolute and must not contain '..' components"
                    .to_owned(),
            ));
        }

        if !(MIN_NETWORK_QUEUE_CAPACITY..=MAX_NETWORK_QUEUE_CAPACITY).contains(&self.queue_capacity)
        {
            return Err(ConfigError::Validation(format!(
                "telemetry.network.queue_capacity must be between {MIN_NETWORK_QUEUE_CAPACITY} and {MAX_NETWORK_QUEUE_CAPACITY}"
            )));
        }

        if !(1..=MAX_UDP_DUPLICATE_WINDOW_SECONDS).contains(&self.udp_duplicate_window_seconds) {
            return Err(ConfigError::Validation(format!(
                "telemetry.network.udp_duplicate_window_seconds must be between 1 and {MAX_UDP_DUPLICATE_WINDOW_SECONDS}"
            )));
        }

        if self.enabled && !self.inbound && !self.outbound {
            return Err(ConfigError::Validation(
                "enabled network telemetry requires inbound or outbound collection".to_owned(),
            ));
        }

        if self.enabled && !self.tcp && !self.udp {
            return Err(ConfigError::Validation(
                "enabled network telemetry requires TCP or UDP collection".to_owned(),
            ));
        }

        if self.enabled && self.inbound && !self.tcp {
            return Err(ConfigError::Validation(
                "enabled inbound network telemetry requires TCP collection; inbound UDP is not yet available"
                    .to_owned(),
            ));
        }

        if self.enrichment.any_enabled() && !self.enabled {
            return Err(ConfigError::Validation(
                "network enrichment requires telemetry.network.enabled = true".to_owned(),
            ));
        }

        if self.enrichment.threat_reputation && !self.enrichment.allow_external_lookups {
            return Err(ConfigError::Validation(
                "network threat reputation requires enrichment.allow_external_lookups = true"
                    .to_owned(),
            ));
        }

        if self.enrichment.allow_external_lookups && !self.enrichment.threat_reputation {
            return Err(ConfigError::Validation(
                "enrichment.allow_external_lookups requires an enabled external enrichment provider"
                    .to_owned(),
            ));
        }

        if let Some(feature) = self.enrichment.first_unavailable_feature() {
            return Err(ConfigError::Validation(format!(
                "network enrichment '{feature}' is not available in v0.0.1"
            )));
        }

        Ok(())
    }
}

/// Optional network metadata policy; every feature defaults off.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkEnrichmentConfig {
    /// Associate separately observed DNS activity with numeric endpoints.
    pub dns_association: bool,
    /// Add autonomous-system metadata without rewriting the observed endpoint.
    pub asn: bool,
    /// Add geographic metadata without rewriting the observed endpoint.
    pub geo_ip: bool,
    /// Query configured threat-intelligence reputation providers.
    pub threat_reputation: bool,
    /// Derive bounded TLS handshake metadata without packet payload retention.
    pub tls_metadata: bool,
    /// Score how unusual a destination is for the local host.
    pub destination_rarity: bool,
    /// Model normal process-to-destination relationships on the local host.
    pub process_destination_baseline: bool,
    /// Permit explicitly configured providers to disclose addresses off-host.
    pub allow_external_lookups: bool,
}

impl NetworkEnrichmentConfig {
    fn any_enabled(&self) -> bool {
        self.dns_association
            || self.asn
            || self.geo_ip
            || self.threat_reputation
            || self.tls_metadata
            || self.destination_rarity
            || self.process_destination_baseline
    }

    fn first_unavailable_feature(&self) -> Option<&'static str> {
        [
            (self.dns_association, "dns_association"),
            (self.asn, "asn"),
            (self.geo_ip, "geo_ip"),
            (self.threat_reputation, "threat_reputation"),
            (self.tls_metadata, "tls_metadata"),
            (self.destination_rarity, "destination_rarity"),
        ]
        .into_iter()
        .find_map(|(enabled, name)| enabled.then_some(name))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum NetworkConfigInput {
    Structured(NetworkTelemetryConfig),
    Legacy(bool),
}

fn deserialize_network_config<'de, D>(deserializer: D) -> Result<NetworkTelemetryConfig, D::Error>
where
    D: Deserializer<'de>,
{
    match NetworkConfigInput::deserialize(deserializer)? {
        NetworkConfigInput::Structured(config) => Ok(config),
        NetworkConfigInput::Legacy(false) => Ok(NetworkTelemetryConfig::default()),
        NetworkConfigInput::Legacy(true) => Err(serde::de::Error::custom(
            "legacy telemetry.network = true is unsupported; use the structured telemetry.network table",
        )),
    }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum FilesystemConfigInput {
    Structured(FilesystemTelemetryConfig),
    Legacy(bool),
}

fn deserialize_filesystem_config<'de, D>(
    deserializer: D,
) -> Result<FilesystemTelemetryConfig, D::Error>
where
    D: Deserializer<'de>,
{
    match FilesystemConfigInput::deserialize(deserializer)? {
        FilesystemConfigInput::Structured(config) => Ok(config),
        FilesystemConfigInput::Legacy(false) => Ok(FilesystemTelemetryConfig::default()),
        FilesystemConfigInput::Legacy(true) => Err(serde::de::Error::custom(
            "legacy telemetry.filesystem = true is unsupported; use the structured telemetry.filesystem table",
        )),
    }
}

/// Validated configuration together with its origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedConfig {
    /// Parsed and validated settings.
    pub config: Config,
    /// Origin reported in status and startup logs.
    pub source: ConfigSource,
    /// Digest of the original configuration file, when present.
    pub file_sha256: Option<String>,
}

/// Origin of the active configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigSource {
    /// Compiled defaults because no system configuration exists.
    BuiltInDefaults,
    /// Explicit or system-wide TOML file.
    File(PathBuf),
}

impl Display for ConfigSource {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuiltInDefaults => formatter.write_str("built-in defaults"),
            Self::File(path) => path.display().fmt(formatter),
        }
    }
}

/// Configuration loading or validation failure with actionable context.
#[derive(Debug)]
pub enum ConfigError {
    /// The selected file could not be read.
    Read {
        /// Path that failed.
        path: PathBuf,
        /// Underlying filesystem failure.
        source: io::Error,
    },
    /// TOML syntax or shape was invalid.
    Parse {
        /// Origin being parsed.
        source: ConfigSource,
        /// Parser diagnostic.
        message: String,
    },
    /// Parsed values violated a runtime invariant.
    Validation(String),
}

impl Display for ConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(formatter, "failed to read {}: {source}", path.display())
            }
            Self::Parse { source, message } => {
                write!(
                    formatter,
                    "failed to parse configuration from {source}: {message}"
                )
            }
            Self::Validation(message) => write!(formatter, "invalid configuration: {message}"),
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Parse { .. } | Self::Validation(_) => None,
        }
    }
}

#[cfg(test)]
mod file_write_policy_tests {
    use super::*;

    #[test]
    fn file_write_is_off_without_a_selector_and_independent_of_execution_mode() {
        let mut config=Config::default();
        assert_eq!(config.prevention.file_write.mode,ExecutionPreventionMode::Off);
        config.prevention.file_write=FileWritePolicy {
            mode:ExecutionPreventionMode::Enforce,
            service_unit:"example.service".into(),
            path:Some("/etc/example.conf".into()),
            reason:Some("Selected policy".into()),
        };
        assert!(config.validate().is_ok());
        assert_eq!(config.prevention.execution.mode,ExecutionPreventionMode::Off);
    }

    #[test]
    fn file_write_requires_an_exact_service_and_existing_file_selector_when_enabled() {
        let mut p=FileWritePolicy{mode:ExecutionPreventionMode::Audit,..Default::default()};
        assert!(p.validate().is_err());
        p.service_unit="writer.service".into();
        assert!(p.validate().is_err());
        for path in ["relative","/etc/../tmp/test","/"] {
            p.path=Some(path.into());
            assert!(p.validate().is_err());
        }
        p.path=Some("/etc/example.conf".into());
        for unit in ["*.service","group/writer.service","writer.timer"] {
            p.service_unit=unit.into();
            assert!(p.validate().is_err());
        }
        p.service_unit="writer.service".into();p.reason=Some("bad\nline".into());
        assert!(p.validate().is_err());
    }
}
