//! Deterministic, typed feature extraction from bounded process context.

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr};

use darkaegis_behavior::{
    AncestryTermination, ContextProcessIdentity, HostBaselineFrequencyAssessment,
    HostBaselineFrequencyClass, ProcessAccessFeatureEvidence, ProcessAccessFeatureMechanism,
    ProcessContextAvailability, ProcessExecutableEvidence, ProcessExecutedChildrenEvidence,
    ProcessFaultFeatureEvidence, ProcessLifetimeEvidence, ProcessMemfdExecutableEvidence,
    ProcessMemoryFeatureEvidence, ProcessNetworkEvidence, ProcessPrivilegeActivity,
    ProcessPrivilegeTargetEvidence, ProcessSignalContext,
};
use darkaegis_detection::{is_authorized_keys_path, is_cron_path, is_systemd_service_path};
use darkaegis_events::{
    ElfStackPolicy, FileObjectType, FileOperation, FilePath, FilePathKind, MAX_EVENT_ID_CHARS,
    NetworkConnectionOutcome, NetworkDirection, NetworkEndpoint, NetworkTransportProtocol,
    PrivilegeEventKind, PrivilegeOutcome, ProcessIdentity, RuntimeStackState,
};
use serde::{Deserialize, Serialize};

/// Current compatibility version for the ordered process-feature contract.
pub const FEATURE_SCHEMA_VERSION: u32 = 23;

/// Fixed-point scale for normalized features: 10,000 basis points equals 1.0.
pub const NORMALIZED_FEATURE_SCALE: u16 = 10_000;

/// Maximum evidence references retained for one feature value.
///
/// The source process context is already bounded more tightly today. This
/// independent ceiling prevents a future context expansion from silently
/// making vectors unbounded.
const MAX_FEATURE_EVIDENCE_REFERENCES: usize = 16;

/// Total source-reference budget keeping worst-case vectors within local IPC frames.
pub const MAX_FEATURE_VECTOR_EVIDENCE_REFERENCES: usize = 256;

/// Stable feature name and ordering key for schema version 22.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessFeatureName {
    /// Whether the exact direct parent command is a recognized web server.
    ParentIsWebserver,
    /// Whether any retained exact ancestor command is a recognized web server.
    AncestorIsWebserver,
    /// Whether the exact direct parent command is a recognized shell.
    SpawnedByShell,
    /// Exact ancestor count when retained ancestry reaches the root.
    ProcessTreeDepth,
    /// Distinct paths with retained create or content-modification activity.
    FilesWritten,
    /// Whether a regular systemd service unit was created.
    CreatedSystemdUnit,
    /// Whether regular cron configuration was created or modified.
    ModifiedCron,
    /// Whether a regular SSH authorized-keys file was created or modified.
    ModifiedAuthorizedKeys,
    /// Whether a successful credential transition was retained.
    PrivilegeChangeFlag,
    /// Whether the subject command is a recognized privilege mediator.
    PrivilegeMediatorFlag,
    /// Whether a retained transition moved a non-root authority to root.
    BecameRootFlag,
    /// Whether a retained privilege operation explicitly lacked a TTY.
    PrivilegeOperationWithoutTtyFlag,
    /// Whether a successful outbound connection used a non-loopback unicast destination.
    ExternalNetworkConnection,
    /// Whether the exact parent-command/subject-command pair exists in a sealed host baseline.
    ParentChildSeenBefore,
    /// One minus the exact pair's relative frequency in retained sealed baseline history.
    ParentChildRarity,
    /// Whether the confirmed current executable is beneath /tmp or /var/tmp.
    ExecutableInTmp,
    /// Whether the confirmed current executable is beneath /dev/shm.
    ExecutableInDevShm,
    /// Whether the latest retained successful outbound address exists in sealed history.
    DestinationSeenBefore,
    /// One minus the latest successful connection's protocol/port relative frequency.
    DestinationPortRare,
    /// One minus the latest successful connection's address relative frequency.
    NetworkDestinationRarity,
    /// One minus the confirmed current executable path's relative frequency.
    ProcessPathRarity,
    /// Completed lifetime in whole milliseconds from retained fork identity to exit.
    ProcessLifetimeMs,
    /// Main executable uses ELF ET_DYN rather than ET_EXEC.
    ExecutablePositionIndependent,
    /// ELF PT_GNU_STACK requests executable stack permission.
    ExecutableStackRequested,
    /// Main runtime stack had execute permission at image-inspection time.
    RuntimeExecutableStack,
    /// Closed RELRO header category: absent, segment_present, or full.
    ExecutableRelro,
    /// A retained successful executable operation had explicit anonymous backing.
    AnonymousExecutableMemory,
    /// A retained successful operation requested writable and executable memory.
    WritableAndExecutableMemory,
    /// A retained exact previous writable/non-executable protection became executable.
    WritableToExecutableTransition,
    /// A retained successful executable mapping was classified as memfd-backed.
    MemfdExecutableMapping,
    /// A retained successful executable mapping was classified as deleted-file-backed.
    DeletedFileExecutableMapping,
    /// A successful cross-process access was performed after the latest exact exec.
    CrossProcessAccessFlag,
    /// Explicit mechanism of the latest retained successful actor access.
    CrossProcessAccessMechanism,
    /// A validated selected fatal fault was retained after the latest exact exec.
    SelectedFatalProcessFault,
    /// A retained fatal fault explicitly reports a control-protection violation.
    ControlProtectionFault,
    /// Current successful main executable was explicitly correlated with memfd.
    MemfdMainExecutable,
    /// Pinned current file-backed main image had zero links at inspection.
    DeletedFileMainExecutable,
    /// Number of distinct retained positive-proof exploit-relevant categories.
    ExploitChainEvidenceFamilyCount,
    /// Execution user was rare or unseen in sealed retained host history.
    UncommonUserFlag,
    /// One minus the confirmed credential target user's sealed execution frequency.
    PrivilegeTargetUserRarity,
    /// Direct executed child generations in the current retained graph snapshot.
    RetainedExecutedChildren,
}

impl ProcessFeatureName {
    fn ordered() -> &'static [Self] {
        &[
            Self::ParentIsWebserver,
            Self::AncestorIsWebserver,
            Self::SpawnedByShell,
            Self::ProcessTreeDepth,
            Self::FilesWritten,
            Self::CreatedSystemdUnit,
            Self::ModifiedCron,
            Self::ModifiedAuthorizedKeys,
            Self::PrivilegeChangeFlag,
            Self::PrivilegeMediatorFlag,
            Self::BecameRootFlag,
            Self::PrivilegeOperationWithoutTtyFlag,
            Self::ExternalNetworkConnection,
            Self::ParentChildSeenBefore,
            Self::ParentChildRarity,
            Self::ExecutableInTmp,
            Self::ExecutableInDevShm,
            Self::DestinationSeenBefore,
            Self::DestinationPortRare,
            Self::NetworkDestinationRarity,
            Self::ProcessPathRarity,
            Self::ProcessLifetimeMs,
            Self::ExecutablePositionIndependent,
            Self::ExecutableStackRequested,
            Self::RuntimeExecutableStack,
            Self::ExecutableRelro,
            Self::AnonymousExecutableMemory,
            Self::WritableAndExecutableMemory,
            Self::WritableToExecutableTransition,
            Self::MemfdExecutableMapping,
            Self::DeletedFileExecutableMapping,
            Self::CrossProcessAccessFlag,
            Self::CrossProcessAccessMechanism,
            Self::SelectedFatalProcessFault,
            Self::ControlProtectionFault,
            Self::MemfdMainExecutable,
            Self::DeletedFileMainExecutable,
            Self::ExploitChainEvidenceFamilyCount,
            Self::UncommonUserFlag,
            Self::PrivilegeTargetUserRarity,
            Self::RetainedExecutedChildren,
        ]
    }
}

impl Display for ProcessFeatureName {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ParentIsWebserver => "parent_is_webserver",
            Self::AncestorIsWebserver => "ancestor_is_webserver",
            Self::SpawnedByShell => "spawned_by_shell",
            Self::ProcessTreeDepth => "process_tree_depth",
            Self::FilesWritten => "files_written",
            Self::CreatedSystemdUnit => "created_systemd_unit",
            Self::ModifiedCron => "modified_cron",
            Self::ModifiedAuthorizedKeys => "modified_authorized_keys",
            Self::PrivilegeChangeFlag => "privilege_change_flag",
            Self::PrivilegeMediatorFlag => "privilege_mediator_flag",
            Self::BecameRootFlag => "became_root_flag",
            Self::PrivilegeOperationWithoutTtyFlag => "privilege_operation_without_tty_flag",
            Self::ExternalNetworkConnection => "external_network_connection",
            Self::ParentChildSeenBefore => "parent_child_seen_before",
            Self::ParentChildRarity => "parent_child_rarity",
            Self::ExecutableInTmp => "executable_in_tmp",
            Self::ExecutableInDevShm => "executable_in_dev_shm",
            Self::DestinationSeenBefore => "destination_seen_before",
            Self::DestinationPortRare => "destination_port_rare",
            Self::NetworkDestinationRarity => "network_destination_rarity",
            Self::ProcessPathRarity => "process_path_rarity",
            Self::ProcessLifetimeMs => "process_lifetime_ms",
            Self::ExecutablePositionIndependent => "executable_position_independent",
            Self::ExecutableStackRequested => "executable_stack_requested",
            Self::RuntimeExecutableStack => "runtime_executable_stack",
            Self::ExecutableRelro => "executable_relro",
            Self::AnonymousExecutableMemory => "anonymous_executable_memory",
            Self::WritableAndExecutableMemory => "writable_and_executable_memory",
            Self::WritableToExecutableTransition => "writable_to_executable_transition",
            Self::MemfdExecutableMapping => "memfd_executable_mapping",
            Self::DeletedFileExecutableMapping => "deleted_file_executable_mapping",
            Self::CrossProcessAccessFlag => "cross_process_access_flag",
            Self::CrossProcessAccessMechanism => "cross_process_access_mechanism",
            Self::SelectedFatalProcessFault => "selected_fatal_process_fault",
            Self::ControlProtectionFault => "control_protection_fault",
            Self::MemfdMainExecutable => "memfd_main_executable",
            Self::DeletedFileMainExecutable => "deleted_file_main_executable",
            Self::ExploitChainEvidenceFamilyCount => "exploit_chain_evidence_family_count",
            Self::UncommonUserFlag => "uncommon_user_flag",
            Self::PrivilegeTargetUserRarity => "privilege_target_user_rarity",
            Self::RetainedExecutedChildren => "retained_executed_children",
        })
    }
}

/// Primitive value class and closed numeric range or category set for one feature.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FeatureValueType {
    /// Boolean value represented semantically rather than as an arbitrary number.
    Binary,
    /// Closed ordered category vocabulary; labels have no numeric risk ordering.
    Categorical {
        /// Stable admissible labels in schema order.
        categories: Vec<String>,
    },
    /// Unsigned count constrained to the inclusive range.
    Count {
        /// Smallest valid count.
        minimum: u64,
        /// Largest valid count.
        maximum: u64,
    },
    /// Normalized 0..1 scalar stored as deterministic integer basis points.
    NormalizedContinuous {
        /// Smallest permitted fixed-point value.
        minimum_basis_points: u16,
        /// Largest permitted fixed-point value; divide by 10,000 for model input.
        maximum_basis_points: u16,
    },
}

/// Defined handling for evidence that cannot produce a reliable value.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureMissingPolicy {
    /// Preserve an explicit reason; never substitute zero or false.
    ExplicitUnavailable,
}

/// One immutable definition within a feature-schema version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureDefinition {
    /// Zero-based position in model input order.
    pub position: u16,
    /// Stable machine-readable feature name.
    pub name: ProcessFeatureName,
    /// Primitive type and allowed range.
    pub value_type: FeatureValueType,
    /// Behavior when exact source evidence is unavailable.
    pub missing: FeatureMissingPolicy,
    /// Stable human-readable semantics for this schema version.
    pub description: String,
}

/// Complete ordered compatibility contract for one feature-schema version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureSchema {
    /// Schema version that models must declare exactly.
    pub version: u32,
    /// Ordered feature definitions.
    pub features: Vec<FeatureDefinition>,
}

/// Returns the immutable version-17 feature contract in model input order.
pub fn feature_schema() -> FeatureSchema {
    let descriptions: [&str; 40] = [
        "Exact direct parent command is nginx, apache2, or httpd.",
        "At least one exact retained ancestor command is nginx, apache2, or httpd.",
        "Exact direct parent command is sh, bash, or dash.",
        "Exact number of ancestors from the subject to a retained root.",
        "Distinct canonical paths with retained create or content-modification activity.",
        "A regular file was created at a recognized systemd service-unit path.",
        "A regular file was created or modified at a recognized cron path.",
        "A regular SSH authorized-keys file was created or modified.",
        "At least one successful credential transition was retained for the subject.",
        "Subject command is sudo, su, doas, or pkexec.",
        "A retained successful transition moved non-root effective authority to root.",
        "At least one retained privilege operation explicitly reported no TTY.",
        "At least one successful outbound TCP connection or UDP association used a non-loopback unicast destination; private LAN and possibly host-owned interface addresses count.",
        "Exact parent-command/subject-command pair was retained in the sealed host baseline before this read-only query; command labels are not executable identities.",
        "One minus the exact command pair's relative frequency among retained sealed host-baseline parent-child observations, rounded down to basis points; divide by 10,000 for a 0..1 scalar. This is not malware confidence or executable trust.",
        "The latest exact execution's pinned main-executable Unix path is beneath /tmp or /var/tmp; this is a location observation, not a maliciousness verdict or invocation-path classification.",
        "The latest exact execution's pinned main-executable Unix path is beneath /dev/shm; this does not imply anonymous or memfd backing, nor maliciousness.",
        "The numeric destination address (including IPv6 scope, ignoring port) of the latest retained successful outbound connection exists in the opt-in sealed host baseline at query time. Requires complete retained network evidence and active loss-free outbound TCP/UDP collection; no connection or unavailable history stays unavailable. This is address history, not executable trust, Internet reachability, or maliciousness.",
        "One minus the latest retained successful outbound connection's exact transport-protocol/destination-port frequency among all retained sealed host-baseline protocol/port observations, rounded down to basis points. Address and process command are not keys. Requires opt-in nonempty sealed network history and complete loss-free outbound TCP/UDP evidence. This is host history at query time, not maliciousness, service identity, a port-risk label, or pre-connection novelty.",
        "One minus the latest retained successful outbound connection's numeric destination-address frequency among all retained sealed host-baseline address observations, rounded down to basis points. IPv6 scope is part of the key; port, protocol, and command are not. Requires opt-in nonempty sealed network history and complete loss-free outbound TCP/UDP evidence. This is host history at query time, not reputation, trust, malware confidence, or pre-connection novelty.",
        "One minus the confirmed latest execution's pinned UTF-8 Unix path frequency among all retained sealed host-baseline executable-path observations, rounded down to basis points. Requires exact canonical image evidence and nonempty sealed path history. Non-UTF-8, unavailable, and ambiguous paths stay unavailable. This is path history at query time, not binary identity, content reputation, trust, or novelty before execution; command labels and invocation aliases are not keys.",
        "Completed process lifetime in whole milliseconds: floor((canonical monotonic exit - retained fork-time identity) / 1,000,000). Requires a still-retained exact generation with confirmed exit evidence. Running, evicted, missing, or inconsistent lifecycle evidence stays unavailable. Start precision is inherited from the collector's clock-tick identity; re-execution does not restart lifetime. This is not current process age, CPU time, or time since the latest exec; queries read no clock.",
        "The latest exact execution's pinned main ELF image uses ET_DYN rather than ET_EXEC. Requires canonical image evidence; missing inspection is unavailable. This is image position independence, not active ASLR, exploit prevention, or a safety verdict.",
        "The latest exact main ELF image's PT_GNU_STACK requests execute permission. Non-executable declaration is false; absent declaration is unavailable, not false. This is header policy, not observed runtime permission or maliciousness.",
        "The main runtime stack had execute permission at the latest exact image-inspection snapshot. Unavailable inspection stays unavailable. This is a point-in-time procfs observation, not current stack state, declared policy, or proof of exploitation.",
        "RELRO header metadata for the latest exact main ELF image: absent (no PT_GNU_RELRO), segment_present (segment without complete immediate-binding evidence), full (segment plus BIND_NOW evidence). Categories are not ordered risk scores and do not prove runtime page protection or general binary safety. Missing inspection stays unavailable.",
        "A retained successful executable memory operation after the latest exact exec explicitly reported anonymous backing. Positive canonical evidence is true; absent evidence stays unavailable, not false. This is observed activity, not a complete mapping inventory, current memory state, or proof of exploitation.",
        "A retained successful memory operation after the latest exact exec requested both write and execute permissions. Positive canonical evidence is true; absent evidence stays unavailable, not false. It does not prove those permissions remain active, malicious intent, or execution of mapped bytes.",
        "A retained successful protection change after the latest exact exec changed explicitly known prior writable/non-executable protection to executable protection. Both RW-to-RX and RW-to-RWX qualify; mapping creation, already executable prior state, and unknown previous protection do not establish this transition. Positive evidence is true; absent evidence remains unavailable, not false. It does not prove code execution or exploitation.",
        "A retained successful executable mapping after the latest exact exec was explicitly classified as memfd-backed by canonical correlated evidence. Positive proof is true; absent, unknown, or ordinary file backing remains unavailable, not false. This describes an observed mapping, not the main executable, execution of mapped bytes, a complete inventory, or malicious intent.",
        "A retained successful executable mapping after the latest exact exec was explicitly classified as deleted-file-backed by canonical correlated evidence. Positive proof is true; absent, unknown, or linked-file backing remains unavailable, not false. This describes deletion at observation, not a pathname guess, the main executable, code execution, or exploitation.",
        "A retained canonical successful cross-process access performed by this actor after its latest exact exec. Positive proof is true; missing proof remains unavailable, never false. Being a target does not qualify. Debugging and diagnostics can legitimately produce this activity; it does not prove memory modification, injection, or malicious intent.",
        "Explicit mechanism of the latest retained successful cross-process actor access: ptrace, process_vm_writev, or proc_mem. Ties use the canonical event identifier. Missing mechanism remains unavailable independently of the access flag. Categories are not ordered risk levels; inferred source attribution remains inferred.",
        "A validated canonical selected fatal process fault was retained after the latest exact exec. Positive proof only: missing source stays unavailable, never false. This is a termination observation, not a complete crash inventory, exploit verdict, or proof that a core file exists.",
        "A validated canonical fatal fault explicitly reports control_protection_violation after the latest exact exec. Generic SIGSEGV, unknown signal-delivery cause, or selected non-protection faults are not proof; absence stays unavailable. This retains inferred evidence strength and does not prove ROP, malicious intent, protection coverage, or prevention of every attack.",
        "The current retained canonical successful exec explicitly correlates its main executable with a memfd. Positive proof only: mappings, names, paths, creation alone, failed execution, or missing capture do not qualify. A subsequent ordinary exec clears proof. This is inferred backing, not trust, maliciousness, or a deleted-file classification.",
        "The latest exact execution has a validated pinned main-image snapshot explicitly classified as a zero-link deleted file. Cites the image event, not a memory mapping or filename guess. Requires opt-in image capture; memfd, synthetic anonymous file names, linked controls and missing evidence stay unavailable, never false. Re-exec clears proof. Does not identify deletion time, maliciousness or subsequent image state.",
        "Count of distinct retained positive-proof categories for the latest exact execution: executable-memory activity, actor cross-process access, selected fatal fault, and unusual main-executable backing. Related flags within a category count once, with one canonical representative event per category. Range 1 through 4; no proof remains unavailable, never zero. This is a lower bound over retained selected evidence, not statistical independence, temporal chain reconstruction, probability, severity, maliciousness, or complete exploit coverage. Posture, rarity, locations and ordinary network/file/privilege activity do not count.",
        "The exact process's latest execution user is rare or previously unseen in sealed retained execution history, summed across command names using the existing common-observation threshold. False means common in that history, not trusted. Missing identity, disabled/unsealed/empty history and mismatched lookup stay unavailable. References the exact process generation without copying user IDs. Not current credentials, account inventory, privilege rarity, maliciousness, severity or an exploit evidence category.",
        "One minus the latest retained successful credential transition target user's relative frequency in sealed host execution history, summed across command names and rounded down to basis points. Uses the explicitly confirmed effective target user when available, otherwise the real/primary target user. Requires opted-in privilege capture, complete retained privilege history, exact generation/latest-exec source and nonempty sealed baseline. Missing, disabled, unsealed, stale or mismatched evidence stays unavailable. Cites only the canonical transition, not user IDs or raw counts. This is target-user execution frequency, not frequency of privilege calls, current authority, administrator intent, maliciousness, severity or an exploit category.",
    ];

    let descriptions = descriptions.into_iter().chain(std::iter::once(
        "Number of direct exact-generation children with canonical successful exec evidence in the current retained graph snapshot. Exited children count while retained; child or parent re-execution does not add a generation. Zero means none retained, not no forks occurred. Fork-only children, grandchildren, PID-only matches and evidence-only placeholders do not count. Eviction or PID replacement can decrease the value. More than 16 child proofs is explicitly unavailable rather than a partial count. Requires active loss-free process collection. No new fork collector, cumulative spawn history, process arguments, query learning or alert is introduced.",
    ));
    let features = ProcessFeatureName::ordered()
        .iter()
        .copied()
        .zip(descriptions)
        .enumerate()
        .map(|(position, (name, description))| FeatureDefinition {
            position: u16::try_from(position).unwrap_or(u16::MAX),
            name,
            value_type: match name {
                ProcessFeatureName::RetainedExecutedChildren => FeatureValueType::Count {
                    minimum: 0,
                    maximum: 16,
                },
                ProcessFeatureName::ExploitChainEvidenceFamilyCount => FeatureValueType::Count {
                    minimum: 1,
                    maximum: 4,
                },
                ProcessFeatureName::ProcessTreeDepth
                | ProcessFeatureName::FilesWritten
                | ProcessFeatureName::ProcessLifetimeMs => FeatureValueType::Count {
                    minimum: 0,
                    maximum: u64::MAX,
                },
                ProcessFeatureName::ParentChildRarity
                | ProcessFeatureName::DestinationPortRare
                | ProcessFeatureName::NetworkDestinationRarity
                | ProcessFeatureName::ProcessPathRarity => FeatureValueType::NormalizedContinuous {
                    minimum_basis_points: 0,
                    maximum_basis_points: NORMALIZED_FEATURE_SCALE,
                },
                ProcessFeatureName::PrivilegeTargetUserRarity => {
                    FeatureValueType::NormalizedContinuous {
                        minimum_basis_points: 0,
                        maximum_basis_points: NORMALIZED_FEATURE_SCALE,
                    }
                }
                ProcessFeatureName::ExecutableRelro => FeatureValueType::Categorical {
                    categories: ["absent", "segment_present", "full"]
                        .map(str::to_owned)
                        .to_vec(),
                },
                ProcessFeatureName::CrossProcessAccessMechanism => FeatureValueType::Categorical {
                    categories: ["ptrace", "process_vm_writev", "proc_mem"]
                        .map(str::to_owned)
                        .to_vec(),
                },
                ProcessFeatureName::ParentIsWebserver
                | ProcessFeatureName::AnonymousExecutableMemory
                | ProcessFeatureName::WritableAndExecutableMemory
                | ProcessFeatureName::WritableToExecutableTransition
                | ProcessFeatureName::MemfdExecutableMapping
                | ProcessFeatureName::DeletedFileExecutableMapping
                | ProcessFeatureName::CrossProcessAccessFlag
                | ProcessFeatureName::SelectedFatalProcessFault
                | ProcessFeatureName::ControlProtectionFault
                | ProcessFeatureName::MemfdMainExecutable
                | ProcessFeatureName::DeletedFileMainExecutable
                | ProcessFeatureName::AncestorIsWebserver
                | ProcessFeatureName::SpawnedByShell
                | ProcessFeatureName::CreatedSystemdUnit
                | ProcessFeatureName::ModifiedCron
                | ProcessFeatureName::ModifiedAuthorizedKeys
                | ProcessFeatureName::PrivilegeChangeFlag
                | ProcessFeatureName::PrivilegeMediatorFlag
                | ProcessFeatureName::BecameRootFlag
                | ProcessFeatureName::PrivilegeOperationWithoutTtyFlag
                | ProcessFeatureName::ExternalNetworkConnection
                | ProcessFeatureName::ParentChildSeenBefore
                | ProcessFeatureName::ExecutableInTmp
                | ProcessFeatureName::ExecutableInDevShm
                | ProcessFeatureName::DestinationSeenBefore
                | ProcessFeatureName::ExecutablePositionIndependent
                | ProcessFeatureName::ExecutableStackRequested
                | ProcessFeatureName::RuntimeExecutableStack
                | ProcessFeatureName::UncommonUserFlag => FeatureValueType::Binary,
            },
            missing: FeatureMissingPolicy::ExplicitUnavailable,
            description: description.to_owned(),
        })
        .collect();

    FeatureSchema {
        version: FEATURE_SCHEMA_VERSION,
        features,
    }
}

/// Why one value cannot be derived without inventing evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureUnavailableReason {
    /// The process generation was not retained.
    ProcessNotObserved,
    /// The retained PID belongs to another known generation.
    GenerationMismatch,
    /// Exact generation identity was absent.
    GenerationUnavailable,
    /// Required evidence is missing, invalid, or ambiguous; no narrower cause
    /// can be established from the retained inputs.
    EvidenceUnavailable,
    /// No qualifying positive source was retained for this process generation.
    /// This does not prove the activity never occurred.
    NoQualifyingEvidence,
    /// A qualifying source exists, but no usable sealed local comparison was supplied.
    BaselineUnavailable,
    /// Ancestry stopped before reaching a known root.
    AncestryIncomplete,
    /// Older activity evidence was omitted by a retention bound.
    EvidenceTruncated,
}

/// Typed value or explicit missing state for one ordered feature.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum FeatureObservation {
    /// Reliable boolean value.
    Binary {
        /// Derived value.
        value: bool,
    },
    /// One schema-defined category label, not an ordinal score.
    Categorical {
        /// Must exactly match a label in the feature's closed vocabulary.
        value: String,
    },
    /// Reliable unsigned count.
    Count {
        /// Derived count.
        value: u64,
    },
    /// Reliable normalized scalar, quantized without floating-point arithmetic.
    NormalizedContinuous {
        /// Value in 0..10,000 basis points; divide by 10,000 for a 0..1 scalar.
        value_basis_points: u16,
    },
    /// No reliable value can be derived from retained evidence.
    Unavailable {
        /// Exact reason no default value was substituted.
        reason: FeatureUnavailableReason,
    },
}

/// Human-auditable source reference supporting a feature value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FeatureEvidence {
    /// Canonical event identifier.
    Event {
        /// Exact source event identifier.
        event_id: String,
    },
    /// Exact process generation used for lineage evidence.
    Process {
        /// Exact source process identity.
        process: ProcessIdentity,
    },
}

/// One value in deterministic schema order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureValue {
    /// Stable schema name.
    pub name: ProcessFeatureName,
    /// Typed value or explicit unavailable state.
    pub observation: FeatureObservation,
    /// Bounded source references that explain a known value.
    pub evidence: Vec<FeatureEvidence>,
}

/// Ordered feature vector for one exact process generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFeatureVector {
    /// Feature compatibility version.
    pub schema_version: u32,
    /// Exact process generation represented by this vector.
    pub process: ProcessIdentity,
    /// Values in the exact order declared by [`feature_schema`].
    pub values: Vec<FeatureValue>,
}

impl ProcessFeatureVector {
    /// Validates schema version, order, value types, ranges, and evidence bounds.
    pub fn validate(&self) -> Result<(), FeatureValidationError> {
        if self.schema_version != FEATURE_SCHEMA_VERSION {
            return Err(FeatureValidationError::UnsupportedSchemaVersion {
                observed: self.schema_version,
            });
        }
        if !exact_process_identity(self.process) {
            return Err(FeatureValidationError::InvalidProcessIdentity);
        }
        let schema = feature_schema();
        if self.values.len() != schema.features.len() {
            return Err(FeatureValidationError::WrongFeatureCount {
                observed: self.values.len(),
                expected: schema.features.len(),
            });
        }
        if self
            .values
            .iter()
            .map(|value| value.evidence.len())
            .sum::<usize>()
            > MAX_FEATURE_VECTOR_EVIDENCE_REFERENCES
        {
            return Err(FeatureValidationError::VectorEvidenceLimitExceeded);
        }
        for (value, definition) in self.values.iter().zip(&schema.features) {
            if value.name != definition.name {
                return Err(FeatureValidationError::WrongFeatureOrder {
                    expected: definition.name,
                    observed: value.name,
                });
            }
            if value.evidence.len() > MAX_FEATURE_EVIDENCE_REFERENCES {
                return Err(FeatureValidationError::EvidenceLimitExceeded {
                    feature: value.name,
                });
            }
            if value.evidence.iter().any(|evidence| match evidence {
                FeatureEvidence::Event { event_id } => !valid_event_id(event_id),
                FeatureEvidence::Process { process } => !exact_process_identity(*process),
            }) {
                return Err(FeatureValidationError::InvalidEvidence {
                    feature: value.name,
                });
            }
            if value.name == ProcessFeatureName::RetainedExecutedChildren
                && !valid_executed_children_value(value, self.process)
            {
                return Err(FeatureValidationError::InvalidEvidence {
                    feature: value.name,
                });
            }
            let valid_type = matches!(
                (&definition.value_type, &value.observation),
                (FeatureValueType::Binary, FeatureObservation::Binary { .. })
                    | (
                        FeatureValueType::Categorical { .. },
                        FeatureObservation::Categorical { .. }
                    )
                    | (
                        FeatureValueType::Count { .. },
                        FeatureObservation::Count { .. }
                    )
                    | (
                        FeatureValueType::NormalizedContinuous { .. },
                        FeatureObservation::NormalizedContinuous { .. }
                    )
                    | (_, FeatureObservation::Unavailable { .. })
            );
            if !valid_type {
                return Err(FeatureValidationError::WrongValueType {
                    feature: value.name,
                });
            }
            if matches!(value.observation, FeatureObservation::Unavailable { .. })
                && !value.evidence.is_empty()
            {
                return Err(FeatureValidationError::UnavailableHasEvidence {
                    feature: value.name,
                });
            }
            if let (
                FeatureValueType::Categorical { categories },
                FeatureObservation::Categorical { value: category },
            ) = (&definition.value_type, &value.observation)
            {
                if !categories.contains(category) {
                    return Err(FeatureValidationError::InvalidCategory {
                        feature: value.name,
                    });
                }
            }
            if let (
                FeatureValueType::Count { minimum, maximum },
                FeatureObservation::Count { value: count },
            ) = (&definition.value_type, &value.observation)
            {
                if count < minimum || count > maximum {
                    return Err(FeatureValidationError::CountOutOfRange {
                        feature: value.name,
                    });
                }
            }
            if let (
                FeatureValueType::NormalizedContinuous {
                    minimum_basis_points,
                    maximum_basis_points,
                },
                FeatureObservation::NormalizedContinuous { value_basis_points },
            ) = (&definition.value_type, &value.observation)
            {
                if value_basis_points < minimum_basis_points
                    || value_basis_points > maximum_basis_points
                {
                    return Err(FeatureValidationError::NormalizedValueOutOfRange {
                        feature: value.name,
                    });
                }
            }
        }
        let expected = exploit_chain_evidence_family_count(&self.values);
        let aggregate = &self.values[37];
        if aggregate.evidence != expected.evidence
            || match (&aggregate.observation, &expected.observation) {
                (
                    FeatureObservation::Unavailable { .. },
                    FeatureObservation::Unavailable { .. },
                ) => false,
                (observed, expected) => observed != expected,
            }
        {
            return Err(FeatureValidationError::InconsistentEvidenceFamilyCount);
        }
        let user = &self.values[38];
        if matches!(user.observation, FeatureObservation::Binary { .. })
            && user.evidence
                != vec![FeatureEvidence::Process {
                    process: self.process,
                }]
        {
            return Err(FeatureValidationError::InvalidEvidence { feature: user.name });
        }
        let target = &self.values[39];
        if matches!(
            target.observation,
            FeatureObservation::NormalizedContinuous { .. }
        ) && !matches!(target.evidence.as_slice(), [FeatureEvidence::Event { event_id }] if event_id.starts_with("privilege:"))
        {
            return Err(FeatureValidationError::InvalidEvidence {
                feature: target.name,
            });
        }
        Ok(())
    }
}

fn exact_process_identity(process: ProcessIdentity) -> bool {
    process.pid != 0 && process.start_time_monotonic_ns.is_some()
}

fn valid_event_id(value: &str) -> bool {
    let length = value.chars().count();
    length != 0
        && length <= MAX_EVENT_ID_CHARS
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Read-only baseline observation tied to the exact command labels in context.
#[derive(Clone, Copy, Debug)]
pub struct ParentChildBaselineMatch<'a> {
    /// Command label of the exact retained parent generation.
    pub parent_command: &'a str,
    /// Command label of the exact retained subject generation.
    pub child_command: &'a str,
    /// Frequency observed in the sealed host baseline before this query.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Read-only address frequency tied to one exact retained canonical connection.
#[derive(Clone, Copy, Debug)]
pub struct DestinationBaselineMatch<'a> {
    /// Canonical event selected from this exact process generation's context.
    pub event_id: &'a str,
    /// Exact endpoint bound to that event; history uses address and scope only.
    pub destination: NetworkEndpoint,
    /// Frequency in the sealed opt-in network baseline before this query.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Read-only protocol/port frequency tied to one exact canonical connection.
#[derive(Clone, Copy, Debug)]
pub struct DestinationPortBaselineMatch<'a> {
    /// Canonical event selected from this exact process generation's context.
    pub event_id: &'a str,
    /// Endpoint must match the selected event, although address is not a history key.
    pub destination: NetworkEndpoint,
    /// Protocol remains part of the port-history key (TCP and UDP are distinct).
    pub protocol: NetworkTransportProtocol,
    /// Frequency among all retained sealed protocol/port observations.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Read-only path frequency tied to the exact retained main-executable image.
#[derive(Clone, Copy, Debug)]
pub struct ExecutablePathBaselineMatch<'a> {
    /// Canonical image event matched to the graph's latest exact execution.
    pub event_id: &'a str,
    /// Exact pinned path, not an invocation alias or command label.
    pub path: &'a FilePath,
    /// Frequency among all retained sealed executable-path observations.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Read-only execution-user frequency bound to an exact process and user.
#[derive(Clone, Copy, Debug)]
pub struct ExecutionUserBaselineMatch<'a> {
    /// Exact graph generation supplying execution identity.
    pub process: ProcessIdentity,
    /// Latest canonical execution user, not a credential-transition target.
    pub user_id: &'a str,
    /// User marginal across retained sealed user/command observations.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Sealed execution-user marginal bound to a canonical credential target source.
#[derive(Clone, Copy, Debug)]
pub struct PrivilegeTargetUserBaselineMatch<'a> {
    /// Exact credential-transition identifier selected under the graph read.
    pub event_id: &'a str,
    /// Explicit confirmed target user, not the subject's execution user.
    pub target_user_id: &'a str,
    /// Relative execution frequency across commands in the existing baseline.
    pub frequency: HostBaselineFrequencyAssessment,
}

/// Optional retained evidence captured for one read-only feature query.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessFeatureSupplement<'a> {
    /// Exact command-pair history, if available.
    pub parent_child_baseline: Option<ParentChildBaselineMatch<'a>>,
    /// Pinned image matching the graph's latest exact exec.
    pub executable_evidence: Option<&'a ProcessExecutableEvidence>,
    /// Exact connection's sealed numeric destination history.
    pub destination_baseline: Option<DestinationBaselineMatch<'a>>,
    /// Exact connection's sealed protocol/port history.
    pub destination_port_baseline: Option<DestinationPortBaselineMatch<'a>>,
    /// Confirmed current image's sealed executable-path history.
    pub executable_path_baseline: Option<ExecutablePathBaselineMatch<'a>>,
    /// Canonical exit of the exact still-retained generation.
    pub lifetime_evidence: Option<&'a ProcessLifetimeEvidence>,
    /// Five positive memory proof slots for the latest exact execution.
    pub memory_evidence: Option<&'a ProcessMemoryFeatureEvidence>,
    /// Latest successful actor-access source after the latest exact exec.
    pub access_evidence: Option<&'a ProcessAccessFeatureEvidence>,
    /// Two selected fatal-fault source slots from the same graph read.
    pub fault_evidence: Option<&'a ProcessFaultFeatureEvidence>,
    /// Optional backing proof of the latest successful exec itself.
    pub memfd_executable_evidence: Option<&'a ProcessMemfdExecutableEvidence>,
    /// Same cached main image, supplied only while opt-in image capture is active.
    pub deleted_executable_evidence: Option<&'a ProcessExecutableEvidence>,
    /// Existing sealed execution-user history for this exact subject.
    pub execution_user_baseline: Option<ExecutionUserBaselineMatch<'a>>,
    /// Current exact execution's latest successful confirmed credential target.
    pub privilege_target_evidence: Option<&'a ProcessPrivilegeTargetEvidence>,
    /// Existing sealed execution-user history for that exact target source.
    pub privilege_target_user_baseline: Option<PrivilegeTargetUserBaselineMatch<'a>>,
    /// Exact child-execution snapshot from the same immutable graph read.
    pub executed_children_evidence: Option<&'a ProcessExecutedChildrenEvidence>,
}

/// Stateless deterministic extractor for schema version 23.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessFeatureExtractor;

impl ProcessFeatureExtractor {
    /// Extracts one ordered vector from bounded exact-generation graph context.
    ///
    /// A disabled filesystem collector cannot establish negative file features.
    /// An active collector still observes only its configured path policy.
    /// Network negatives require complete outbound TCP/UDP collection and no
    /// reported loss; unknown outcomes cannot establish a positive connection.
    pub fn extract(
        &self,
        context: &ProcessSignalContext,
        filesystem_collection_active: bool,
        network_collection_complete: bool,
        network_evidence: &[ProcessNetworkEvidence],
    ) -> Result<ProcessFeatureVector, FeatureExtractionError> {
        self.extract_with_parent_child_baseline(
            context,
            filesystem_collection_active,
            network_collection_complete,
            network_evidence,
            None,
        )
    }

    /// Extracts the same vector with an optional read-only sealed-baseline lookup.
    ///
    /// The caller must derive the lookup from this context's exact parent and
    /// subject commands. A missing or immature baseline remains unavailable;
    /// it is not treated as an unseen relationship.
    pub fn extract_with_parent_child_baseline(
        &self,
        context: &ProcessSignalContext,
        filesystem_collection_active: bool,
        network_collection_complete: bool,
        network_evidence: &[ProcessNetworkEvidence],
        parent_child_baseline: Option<ParentChildBaselineMatch<'_>>,
    ) -> Result<ProcessFeatureVector, FeatureExtractionError> {
        self.extract_with_retained_evidence(
            context,
            filesystem_collection_active,
            network_collection_complete,
            network_evidence,
            parent_child_baseline,
            None,
        )
    }

    /// Includes optional latest-execution image evidence from the same graph read.
    ///
    /// The graph must have matched the image's timestamp to its latest exec and
    /// cleared it on re-execution. Missing inspection is never classified from
    /// command labels, invocation aliases, or unrelated file activity.
    pub fn extract_with_retained_evidence(
        &self,
        context: &ProcessSignalContext,
        filesystem_collection_active: bool,
        network_collection_complete: bool,
        network_evidence: &[ProcessNetworkEvidence],
        parent_child_baseline: Option<ParentChildBaselineMatch<'_>>,
        executable_evidence: Option<&ProcessExecutableEvidence>,
    ) -> Result<ProcessFeatureVector, FeatureExtractionError> {
        self.extract_with_supplement(
            context,
            filesystem_collection_active,
            network_collection_complete,
            network_evidence,
            ProcessFeatureSupplement {
                parent_child_baseline,
                executable_evidence,
                destination_baseline: None,
                destination_port_baseline: None,
                executable_path_baseline: None,
                lifetime_evidence: None,
                memory_evidence: None,
                access_evidence: None,
                fault_evidence: None,
                memfd_executable_evidence: None,
                deleted_executable_evidence: None,
                execution_user_baseline: None,
                privilege_target_evidence: None,
                privilege_target_user_baseline: None,
                executed_children_evidence: None,
            },
        )
    }

    /// Extracts using optional read-only baseline and image evidence.
    pub fn extract_with_supplement(
        &self,
        context: &ProcessSignalContext,
        filesystem_collection_active: bool,
        network_collection_complete: bool,
        network_evidence: &[ProcessNetworkEvidence],
        supplement: ProcessFeatureSupplement<'_>,
    ) -> Result<ProcessFeatureVector, FeatureExtractionError> {
        let ProcessFeatureSupplement {
            parent_child_baseline,
            executable_evidence,
            destination_baseline,
            destination_port_baseline,
            executable_path_baseline,
            lifetime_evidence,
            memory_evidence,
            access_evidence,
            fault_evidence,
            memfd_executable_evidence,
            deleted_executable_evidence,
            execution_user_baseline,
            privilege_target_evidence,
            privilege_target_user_baseline,
            executed_children_evidence,
        } = supplement;
        if context.availability != ProcessContextAvailability::Available {
            let vector = unavailable_vector(
                context.requested_process,
                availability_reason(context.availability),
            );
            vector
                .validate()
                .map_err(FeatureExtractionError::InvalidVector)?;
            return Ok(vector);
        }
        let identity = context
            .identity
            .as_ref()
            .ok_or(FeatureExtractionError::MissingSubjectIdentity)?;
        if identity.process != context.requested_process {
            return Err(FeatureExtractionError::SubjectIdentityMismatch);
        }

        let parent_web = direct_parent_binary(context, identity, is_web_server_command);
        let ancestor_web = ancestor_binary(context, is_web_server_command);
        let parent_shell = direct_parent_binary(context, identity, is_shell_command);
        let depth = exact_depth(context);
        let files_written = files_written(context, filesystem_collection_active);
        let created_systemd_unit = persistence_file_activity(
            context,
            filesystem_collection_active,
            FileOperation::Created,
            is_systemd_service_path,
        );
        let modified_cron =
            persistence_file_write(context, filesystem_collection_active, is_cron_path);
        let modified_authorized_keys = persistence_file_write(
            context,
            filesystem_collection_active,
            is_authorized_keys_path,
        );
        let privilege_change = privilege_change(context);
        let privilege_mediator = known_binary(
            identity.privilege_mediator,
            vec![FeatureEvidence::Process {
                process: identity.process,
            }],
        );
        let became_root = became_root(context);
        let without_tty = privilege_without_tty(context);
        let external_network =
            external_network_connection(context, network_collection_complete, network_evidence);
        let parent_child_seen_before =
            parent_child_seen_before(context, identity, parent_child_baseline);
        let parent_child_rarity = parent_child_rarity(context, identity, parent_child_baseline);
        let executable_in_tmp =
            executable_location(identity, executable_evidence, &[b"/tmp", b"/var/tmp"]);
        let executable_in_dev_shm =
            executable_location(identity, executable_evidence, &[b"/dev/shm"]);
        let destination_seen_before = destination_seen_before(
            context,
            network_collection_complete,
            network_evidence,
            destination_baseline,
        );
        let destination_port_rare = destination_port_rare(
            context,
            network_collection_complete,
            network_evidence,
            destination_port_baseline,
        );
        let network_destination_rarity = network_destination_rarity(
            context,
            network_collection_complete,
            network_evidence,
            destination_baseline,
        );
        let process_path_rarity =
            process_path_rarity(identity, executable_evidence, executable_path_baseline);
        let process_lifetime = process_lifetime(identity.process, lifetime_evidence);
        let [position_independent, stack_requested, runtime_stack, relro] =
            executable_hardening(identity.process, executable_evidence);
        let [
            anonymous_memory,
            writable_executable_memory,
            writable_to_executable,
            memfd_mapping,
            deleted_file_mapping,
        ] = executable_memory_features(identity.process, memory_evidence);
        let [access_flag, access_mechanism] =
            cross_process_access_features(identity.process, access_evidence);
        let [fatal_fault, protection_fault] =
            process_fault_features(identity.process, fault_evidence);
        let memfd_main_executable =
            memfd_executable_feature(identity.process, memfd_executable_evidence);
        let deleted_main_executable =
            deleted_executable_feature(identity.process, deleted_executable_evidence);

        let mut vector = ProcessFeatureVector {
            schema_version: FEATURE_SCHEMA_VERSION,
            process: context.requested_process,
            values: vec![
                feature(ProcessFeatureName::ParentIsWebserver, parent_web),
                feature(ProcessFeatureName::AncestorIsWebserver, ancestor_web),
                feature(ProcessFeatureName::SpawnedByShell, parent_shell),
                feature(ProcessFeatureName::ProcessTreeDepth, depth),
                feature(ProcessFeatureName::FilesWritten, files_written),
                feature(ProcessFeatureName::CreatedSystemdUnit, created_systemd_unit),
                feature(ProcessFeatureName::ModifiedCron, modified_cron),
                feature(
                    ProcessFeatureName::ModifiedAuthorizedKeys,
                    modified_authorized_keys,
                ),
                feature(ProcessFeatureName::PrivilegeChangeFlag, privilege_change),
                feature(
                    ProcessFeatureName::PrivilegeMediatorFlag,
                    privilege_mediator,
                ),
                feature(ProcessFeatureName::BecameRootFlag, became_root),
                feature(
                    ProcessFeatureName::PrivilegeOperationWithoutTtyFlag,
                    without_tty,
                ),
                feature(
                    ProcessFeatureName::ExternalNetworkConnection,
                    external_network,
                ),
                feature(
                    ProcessFeatureName::ParentChildSeenBefore,
                    parent_child_seen_before,
                ),
                feature(ProcessFeatureName::ParentChildRarity, parent_child_rarity),
                feature(ProcessFeatureName::ExecutableInTmp, executable_in_tmp),
                feature(
                    ProcessFeatureName::ExecutableInDevShm,
                    executable_in_dev_shm,
                ),
                feature(
                    ProcessFeatureName::DestinationSeenBefore,
                    destination_seen_before,
                ),
                feature(
                    ProcessFeatureName::DestinationPortRare,
                    destination_port_rare,
                ),
                feature(
                    ProcessFeatureName::NetworkDestinationRarity,
                    network_destination_rarity,
                ),
                feature(ProcessFeatureName::ProcessPathRarity, process_path_rarity),
                feature(ProcessFeatureName::ProcessLifetimeMs, process_lifetime),
                feature(
                    ProcessFeatureName::ExecutablePositionIndependent,
                    position_independent,
                ),
                feature(
                    ProcessFeatureName::ExecutableStackRequested,
                    stack_requested,
                ),
                feature(ProcessFeatureName::RuntimeExecutableStack, runtime_stack),
                feature(ProcessFeatureName::ExecutableRelro, relro),
                feature(
                    ProcessFeatureName::AnonymousExecutableMemory,
                    anonymous_memory,
                ),
                feature(
                    ProcessFeatureName::WritableAndExecutableMemory,
                    writable_executable_memory,
                ),
                feature(
                    ProcessFeatureName::WritableToExecutableTransition,
                    writable_to_executable,
                ),
                feature(ProcessFeatureName::MemfdExecutableMapping, memfd_mapping),
                feature(
                    ProcessFeatureName::DeletedFileExecutableMapping,
                    deleted_file_mapping,
                ),
                feature(ProcessFeatureName::CrossProcessAccessFlag, access_flag),
                feature(
                    ProcessFeatureName::CrossProcessAccessMechanism,
                    access_mechanism,
                ),
                feature(ProcessFeatureName::SelectedFatalProcessFault, fatal_fault),
                feature(ProcessFeatureName::ControlProtectionFault, protection_fault),
                feature(
                    ProcessFeatureName::MemfdMainExecutable,
                    memfd_main_executable,
                ),
                feature(
                    ProcessFeatureName::DeletedFileMainExecutable,
                    deleted_main_executable,
                ),
            ],
        };
        let family_count = exploit_chain_evidence_family_count(&vector.values);
        vector.values.push(feature(
            ProcessFeatureName::ExploitChainEvidenceFamilyCount,
            family_count,
        ));
        vector.values.push(feature(
            ProcessFeatureName::UncommonUserFlag,
            uncommon_execution_user(identity, execution_user_baseline),
        ));
        vector.values.push(feature(
            ProcessFeatureName::PrivilegeTargetUserRarity,
            privilege_target_user_rarity(
                identity.process,
                privilege_target_evidence,
                privilege_target_user_baseline,
            ),
        ));
        vector.values.push(feature(
            ProcessFeatureName::RetainedExecutedChildren,
            retained_executed_children(identity.process, executed_children_evidence),
        ));
        cap_feature_evidence_references(&mut vector.values);
        vector
            .validate()
            .map_err(FeatureExtractionError::InvalidVector)?;
        Ok(vector)
    }
}

fn feature(name: ProcessFeatureName, derived: DerivedFeature) -> FeatureValue {
    FeatureValue {
        name,
        observation: derived.observation,
        evidence: derived.evidence,
    }
}

struct DerivedFeature {
    observation: FeatureObservation,
    evidence: Vec<FeatureEvidence>,
}

/// Preserve one reference for ordinary features and every category's reference
/// for the aggregate, then allocate remaining space in feature order.
fn cap_feature_evidence_references(values: &mut [FeatureValue]) {
    let required = |value: &FeatureValue| {
        if matches!(
            value.name,
            ProcessFeatureName::ExploitChainEvidenceFamilyCount
                | ProcessFeatureName::RetainedExecutedChildren
        ) {
            value.evidence.len()
        } else {
            usize::from(!value.evidence.is_empty())
        }
    };
    let reserved: usize = values.iter().map(required).sum();
    let mut extra = MAX_FEATURE_VECTOR_EVIDENCE_REFERENCES.saturating_sub(reserved);
    for value in values {
        let minimum = required(value);
        let take = value.evidence.len().saturating_sub(minimum).min(extra);
        value.evidence.truncate(minimum + take);
        extra -= take;
    }
}

fn valid_executed_children_value(value: &FeatureValue, parent: ProcessIdentity) -> bool {
    match value.observation {
        FeatureObservation::Unavailable { .. } => value.evidence.is_empty(),
        FeatureObservation::Count { value: 0 } => value.evidence == [FeatureEvidence::Process { process: parent }],
        FeatureObservation::Count { value: count } => {
            count <= 16 && value.evidence.len() == count as usize
                && value.evidence.iter().enumerate().all(|(i, source)| {
                    matches!(source, FeatureEvidence::Event { event_id } if event_id.starts_with("exec:") && valid_event_id(event_id))
                        && !value.evidence[..i].contains(source)
                })
        }
        _ => false,
    }
}

fn retained_executed_children(
    process: ProcessIdentity,
    evidence: Option<&ProcessExecutedChildrenEvidence>,
) -> DerivedFeature {
    let Some(evidence) =
        evidence.filter(|source| source.process == process && exact_process_identity(process))
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if evidence.truncated || evidence.children.len() > MAX_FEATURE_EVIDENCE_REFERENCES {
        return unavailable(FeatureUnavailableReason::EvidenceTruncated);
    }
    let mut sources = Vec::new();
    let mut identities = Vec::new();
    for child in &evidence.children {
        if !exact_process_identity(child.process)
            || child.process.pid == process.pid
            || child.parent != process
            || child.process.start_time_monotonic_ns < process.start_time_monotonic_ns
            || child
                .process
                .start_time_monotonic_ns
                .is_none_or(|start| child.source_monotonic_ns < start)
            || !child.event_id.starts_with("exec:")
            || !valid_event_id(&child.event_id)
            || identities.contains(&child.process)
        {
            return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
        }
        let source = FeatureEvidence::Event {
            event_id: child.event_id.clone(),
        };
        if sources.contains(&source) {
            return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
        }
        identities.push(child.process);
        sources.push(source);
    }
    let count = sources.len() as u64;
    if sources.is_empty() {
        sources.push(FeatureEvidence::Process { process });
    }
    known_count(count, sources)
}

/// Operational categories, not statistically independent signals. Derive from
/// existing validated positive flags only: no extra source cache or capture.
fn exploit_chain_evidence_family_count(values: &[FeatureValue]) -> DerivedFeature {
    use ProcessFeatureName as Name;
    let families: &[(&[Name], &[&str])] = &[
        (
            &[
                Name::AnonymousExecutableMemory,
                Name::WritableAndExecutableMemory,
                Name::WritableToExecutableTransition,
                Name::MemfdExecutableMapping,
                Name::DeletedFileExecutableMapping,
            ],
            &["memory:"],
        ),
        (&[Name::CrossProcessAccessFlag], &["process_access:"]),
        (
            &[
                Name::SelectedFatalProcessFault,
                Name::ControlProtectionFault,
            ],
            &["fault:"],
        ),
        (
            &[Name::MemfdMainExecutable, Name::DeletedFileMainExecutable],
            &["exec:", "image:"],
        ),
    ];
    let mut evidence = Vec::with_capacity(families.len());
    for (names, prefixes) in families {
        let representative = values
            .iter()
            .filter(|value| {
                names.contains(&value.name)
                    && value.observation == FeatureObservation::Binary { value: true }
            })
            .flat_map(|value| &value.evidence)
            .filter_map(|source| match source {
                FeatureEvidence::Event { event_id }
                    if valid_event_id(event_id)
                        && prefixes.iter().any(|prefix| event_id.starts_with(prefix)) =>
                {
                    Some(event_id)
                }
                _ => None,
            })
            .min();
        if let Some(event_id) = representative {
            evidence.push(FeatureEvidence::Event {
                event_id: event_id.clone(),
            });
        }
    }
    if evidence.is_empty() {
        unavailable(FeatureUnavailableReason::NoQualifyingEvidence)
    } else {
        known_count(u64::try_from(evidence.len()).unwrap_or(4), evidence)
    }
}

fn uncommon_execution_user(
    identity: &ContextProcessIdentity,
    baseline: Option<ExecutionUserBaselineMatch<'_>>,
) -> DerivedFeature {
    let Some(user) = identity.execution_user.as_ref() else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if user.user_id.is_empty() || !exact_process_identity(identity.process) {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let Some(baseline) = baseline else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    let frequency = baseline.frequency;
    if baseline.process != identity.process
        || baseline.user_id != user.user_id
        || frequency.dimension_observations == 0
        || frequency.observations > frequency.dimension_observations
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let uncommon = match frequency.class {
        HostBaselineFrequencyClass::Common if frequency.observations > 0 => false,
        HostBaselineFrequencyClass::Rare if frequency.observations > 0 => true,
        HostBaselineFrequencyClass::PreviouslyUnseen if frequency.observations == 0 => true,
        _ => return unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    };
    known_binary(
        uncommon,
        vec![FeatureEvidence::Process {
            process: identity.process,
        }],
    )
}

fn privilege_target_user_rarity(
    process: ProcessIdentity,
    evidence: Option<&ProcessPrivilegeTargetEvidence>,
    baseline: Option<PrivilegeTargetUserBaselineMatch<'_>>,
) -> DerivedFeature {
    let Some(source) = evidence else {
        return unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    };
    if !exact_process_identity(process)
        || source.process != process
        || !valid_event_id(&source.event_id)
        || !source.event_id.starts_with("privilege:")
        || source.target_user_id.is_empty()
        || source.source_monotonic_ns < source.exec_source_monotonic_ns
        || process
            .start_time_monotonic_ns
            .is_none_or(|start| source.exec_source_monotonic_ns < start)
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let Some(baseline) = baseline else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    if baseline.event_id != source.event_id
        || baseline.target_user_id != source.target_user_id
        || !matches!(
            (baseline.frequency.class, baseline.frequency.observations),
            (HostBaselineFrequencyClass::PreviouslyUnseen, 0)
                | (
                    HostBaselineFrequencyClass::Rare | HostBaselineFrequencyClass::Common,
                    1..
                )
        )
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    normalized_rarity(
        known_binary(
            true,
            vec![FeatureEvidence::Event {
                event_id: source.event_id.clone(),
            }],
        ),
        baseline.frequency,
    )
}

fn known_binary(value: bool, evidence: Vec<FeatureEvidence>) -> DerivedFeature {
    DerivedFeature {
        observation: FeatureObservation::Binary { value },
        evidence,
    }
}

fn known_count(value: u64, evidence: Vec<FeatureEvidence>) -> DerivedFeature {
    DerivedFeature {
        observation: FeatureObservation::Count { value },
        evidence,
    }
}

fn unavailable(reason: FeatureUnavailableReason) -> DerivedFeature {
    DerivedFeature {
        observation: FeatureObservation::Unavailable { reason },
        evidence: Vec::new(),
    }
}

fn unavailable_vector(
    process: ProcessIdentity,
    reason: FeatureUnavailableReason,
) -> ProcessFeatureVector {
    ProcessFeatureVector {
        schema_version: FEATURE_SCHEMA_VERSION,
        process,
        values: ProcessFeatureName::ordered()
            .iter()
            .copied()
            .map(|name| feature(name, unavailable(reason)))
            .collect(),
    }
}

fn availability_reason(availability: ProcessContextAvailability) -> FeatureUnavailableReason {
    match availability {
        ProcessContextAvailability::ProcessNotObserved => {
            FeatureUnavailableReason::ProcessNotObserved
        }
        ProcessContextAvailability::GenerationMismatch => {
            FeatureUnavailableReason::GenerationMismatch
        }
        ProcessContextAvailability::GenerationUnavailable => {
            FeatureUnavailableReason::GenerationUnavailable
        }
        ProcessContextAvailability::Available => FeatureUnavailableReason::EvidenceUnavailable,
    }
}

fn external_network_connection(
    context: &ProcessSignalContext,
    collection_complete: bool,
    evidence: &[ProcessNetworkEvidence],
) -> DerivedFeature {
    if evidence.len() != context.connections.len()
        || evidence
            .iter()
            .zip(&context.connections)
            .any(|(source, connection)| source.connection != *connection)
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }

    let mut successful = Vec::new();
    let mut outcome_unknown = false;
    for source in evidence {
        let connection = source.connection;
        if connection.direction != NetworkDirection::Outbound
            || !non_loopback_unicast(connection.destination.address)
        {
            continue;
        }
        match connection.outcome {
            NetworkConnectionOutcome::Succeeded => {
                if successful.len() < MAX_FEATURE_EVIDENCE_REFERENCES {
                    successful.push(FeatureEvidence::Event {
                        event_id: source.event_id.clone(),
                    });
                }
            }
            NetworkConnectionOutcome::Unknown => outcome_unknown = true,
            NetworkConnectionOutcome::Failed => {}
        }
    }

    if !successful.is_empty() {
        known_binary(true, successful)
    } else if context.connections_truncated {
        unavailable(FeatureUnavailableReason::EvidenceTruncated)
    } else if outcome_unknown || !collection_complete {
        unavailable(FeatureUnavailableReason::EvidenceUnavailable)
    } else {
        known_binary(false, Vec::new())
    }
}

/// Selects the latest retained successful outbound connection for an exact subject.
///
/// Uses kernel monotonic time, not delivery order or wall-clock time. Missing
/// timestamps, equal-time ambiguity, duplicate IDs, truncation, mismatched
/// references, or incomplete collection cannot establish a latest connection.
/// Loopback addresses are valid history keys; no success means no candidate.
pub fn latest_destination_connection_for_features<'a>(
    context: &ProcessSignalContext,
    collection_complete: bool,
    evidence: &'a [ProcessNetworkEvidence],
) -> Option<&'a ProcessNetworkEvidence> {
    if context.availability != ProcessContextAvailability::Available
        || !exact_process_identity(context.requested_process)
        || context.identity.as_ref()?.process != context.requested_process
        || !collection_complete
        || context.connections_truncated
        || evidence.len() != context.connections.len()
        || evidence
            .iter()
            .zip(&context.connections)
            .any(|(source, connection)| source.connection != *connection)
    {
        return None;
    }
    let mut latest: Option<&ProcessNetworkEvidence> = None;
    let mut ambiguous = false;
    for (index, source) in evidence.iter().enumerate() {
        if !valid_event_id(&source.event_id)
            || evidence[..index]
                .iter()
                .any(|prior| prior.event_id == source.event_id)
        {
            return None;
        }
        let connection = source.connection;
        if connection.direction != NetworkDirection::Outbound
            || connection.outcome != NetworkConnectionOutcome::Succeeded
        {
            continue;
        }
        let timestamp = connection.timestamp.source_monotonic_ns?;
        if timestamp < context.requested_process.start_time_monotonic_ns? {
            return None;
        }
        if let Some(prior) = latest {
            let previous = prior.connection.timestamp.source_monotonic_ns?;
            if timestamp == previous {
                ambiguous = true;
                continue;
            }
            if timestamp < previous {
                continue;
            }
        }
        latest = Some(source);
        ambiguous = false;
    }
    if ambiguous { None } else { latest }
}

fn destination_seen_before(
    context: &ProcessSignalContext,
    collection_complete: bool,
    evidence: &[ProcessNetworkEvidence],
    baseline: Option<DestinationBaselineMatch<'_>>,
) -> DerivedFeature {
    if context.connections_truncated {
        return unavailable(FeatureUnavailableReason::EvidenceTruncated);
    }
    if collection_complete && context.connections.is_empty() && evidence.is_empty() {
        return unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    }
    let Some(source) =
        latest_destination_connection_for_features(context, collection_complete, evidence)
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    let Some(baseline) = baseline else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    let frequency = baseline.frequency;
    if baseline.event_id != source.event_id
        || baseline.destination != source.connection.destination
        || frequency.dimension_observations == 0
        || frequency.observations > frequency.dimension_observations
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let seen = match frequency.class {
        HostBaselineFrequencyClass::PreviouslyUnseen if frequency.observations == 0 => false,
        HostBaselineFrequencyClass::Rare | HostBaselineFrequencyClass::Common
            if frequency.observations > 0 =>
        {
            true
        }
        _ => return unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    };
    known_binary(
        seen,
        vec![FeatureEvidence::Event {
            event_id: source.event_id.clone(),
        }],
    )
}

fn network_destination_rarity(
    context: &ProcessSignalContext,
    collection_complete: bool,
    evidence: &[ProcessNetworkEvidence],
    baseline: Option<DestinationBaselineMatch<'_>>,
) -> DerivedFeature {
    let derived = destination_seen_before(context, collection_complete, evidence, baseline);
    let Some(baseline) = baseline else {
        return derived;
    };
    normalized_rarity(derived, baseline.frequency)
}

fn destination_port_rare(
    context: &ProcessSignalContext,
    collection_complete: bool,
    evidence: &[ProcessNetworkEvidence],
    baseline: Option<DestinationPortBaselineMatch<'_>>,
) -> DerivedFeature {
    if context.connections_truncated {
        return unavailable(FeatureUnavailableReason::EvidenceTruncated);
    }
    if collection_complete && context.connections.is_empty() && evidence.is_empty() {
        return unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    }
    let Some(source) =
        latest_destination_connection_for_features(context, collection_complete, evidence)
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    let Some(baseline) = baseline else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    if baseline.protocol != source.connection.protocol {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let derived = destination_seen_before(
        context,
        collection_complete,
        evidence,
        Some(DestinationBaselineMatch {
            event_id: baseline.event_id,
            destination: baseline.destination,
            frequency: baseline.frequency,
        }),
    );
    normalized_rarity(derived, baseline.frequency)
}

fn parent_child_seen_before(
    context: &ProcessSignalContext,
    identity: &ContextProcessIdentity,
    baseline: Option<ParentChildBaselineMatch<'_>>,
) -> DerivedFeature {
    let Some(parent_identity) = identity.parent else {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    };
    let Some(parent) = context.ancestry.first() else {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    };
    if parent.process != parent_identity {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    }
    let (Some(parent_command), Some(child_command)) =
        (parent.command.as_deref(), identity.command.as_deref())
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if parent_command.is_empty()
        || child_command.is_empty()
        || !exact_process_identity(parent.process)
        || !exact_process_identity(identity.process)
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let Some(baseline) = baseline else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    if baseline.parent_command != parent_command || baseline.child_command != child_command {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let seen = match baseline.frequency.class {
        HostBaselineFrequencyClass::Common | HostBaselineFrequencyClass::Rare
            if baseline.frequency.observations > 0 =>
        {
            true
        }
        HostBaselineFrequencyClass::PreviouslyUnseen if baseline.frequency.observations == 0 => {
            false
        }
        _ => return unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    };
    known_binary(
        seen,
        vec![
            FeatureEvidence::Process {
                process: parent.process,
            },
            FeatureEvidence::Process {
                process: identity.process,
            },
        ],
    )
}

fn parent_child_rarity(
    context: &ProcessSignalContext,
    identity: &ContextProcessIdentity,
    baseline: Option<ParentChildBaselineMatch<'_>>,
) -> DerivedFeature {
    let derived = parent_child_seen_before(context, identity, baseline);
    let Some(baseline) = baseline else {
        return derived;
    };
    normalized_rarity(derived, baseline.frequency)
}

fn normalized_rarity(
    mut derived: DerivedFeature,
    frequency: HostBaselineFrequencyAssessment,
) -> DerivedFeature {
    if matches!(derived.observation, FeatureObservation::Unavailable { .. }) {
        return derived;
    }
    if frequency.dimension_observations == 0
        || frequency.observations > frequency.dimension_observations
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let expected = u128::from(frequency.dimension_observations - frequency.observations)
        * u128::from(NORMALIZED_FEATURE_SCALE)
        / u128::from(frequency.dimension_observations);
    let Some(value_basis_points) = frequency.rarity_basis_points else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if u128::from(value_basis_points) != expected {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    derived.observation = FeatureObservation::NormalizedContinuous { value_basis_points };
    derived
}

/// Returns an exact UTF-8 path supported by existing sealed path-history keys.
///
/// Call with the image captured under the same graph read as process context.
/// The graph is responsible for matching the image to the latest execution.
/// This function does no filesystem lookup, normalization, or lossy conversion.
pub fn executable_path_for_features(
    process: ProcessIdentity,
    evidence: Option<&ProcessExecutableEvidence>,
) -> Option<&str> {
    let evidence = evidence?;
    if !exact_process_identity(process)
        || evidence.process != process
        || !valid_event_id(&evidence.event_id)
        || evidence.path.validate().is_err()
    {
        return None;
    }
    let FilePath::UnixBytes {
        kind: FilePathKind::Absolute,
        value,
    } = &evidence.path
    else {
        return None;
    };
    if value[1..]
        .split(|byte| *byte == b'/')
        .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

fn deleted_executable_feature(
    process: ProcessIdentity,
    evidence: Option<&ProcessExecutableEvidence>,
) -> DerivedFeature {
    if evidence.is_none() {
        return unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    }
    match evidence {
        Some(evidence)
            if exact_process_identity(process)
                && evidence.process == process
                && valid_event_id(&evidence.event_id)
                && evidence.event_id.starts_with("image:")
                && evidence.path.validate().is_ok()
                && evidence.path.kind() == FilePathKind::Absolute
                && evidence.backing
                    == Some(darkaegis_events::ExecutableImageBacking::DeletedFile) =>
        {
            known_binary(
                true,
                vec![FeatureEvidence::Event {
                    event_id: evidence.event_id.clone(),
                }],
            )
        }
        _ => unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    }
}

fn memfd_executable_feature(
    process: ProcessIdentity,
    evidence: Option<&ProcessMemfdExecutableEvidence>,
) -> DerivedFeature {
    if evidence.is_none() {
        return unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    }
    match evidence {
        Some(evidence)
            if exact_process_identity(process)
                && evidence.process == process
                && valid_event_id(&evidence.event_id)
                && process
                    .start_time_monotonic_ns
                    .is_some_and(|start| evidence.source_monotonic_ns >= start) =>
        {
            known_binary(
                true,
                vec![FeatureEvidence::Event {
                    event_id: evidence.event_id.clone(),
                }],
            )
        }
        _ => unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    }
}

fn process_fault_features(
    process: ProcessIdentity,
    evidence: Option<&ProcessFaultFeatureEvidence>,
) -> [DerivedFeature; 2] {
    let Some(evidence) =
        evidence.filter(|e| exact_process_identity(process) && e.process == process)
    else {
        return std::array::from_fn(|_| {
            unavailable(if evidence.is_none() {
                FeatureUnavailableReason::NoQualifyingEvidence
            } else {
                FeatureUnavailableReason::EvidenceUnavailable
            })
        });
    };
    [
        &evidence.selected_fatal_fault,
        &evidence.control_protection_fault,
    ]
    .map(|slot| {
        let Some(source) = slot.as_ref().filter(|source| {
            valid_event_id(&source.event_id)
                && process
                    .start_time_monotonic_ns
                    .is_some_and(|start| source.source_monotonic_ns >= start)
        }) else {
            return unavailable(if slot.is_none() {
                FeatureUnavailableReason::NoQualifyingEvidence
            } else {
                FeatureUnavailableReason::EvidenceUnavailable
            });
        };
        known_binary(
            true,
            vec![FeatureEvidence::Event {
                event_id: source.event_id.clone(),
            }],
        )
    })
}

fn cross_process_access_features(
    process: ProcessIdentity,
    source: Option<&ProcessAccessFeatureEvidence>,
) -> [DerivedFeature; 2] {
    let Some(source) = source.filter(|source| {
        exact_process_identity(process)
            && source.process == process
            && valid_event_id(&source.event_id)
            && process
                .start_time_monotonic_ns
                .is_some_and(|start| source.source_monotonic_ns >= start)
    }) else {
        return std::array::from_fn(|_| {
            unavailable(if source.is_none() {
                FeatureUnavailableReason::NoQualifyingEvidence
            } else {
                FeatureUnavailableReason::EvidenceUnavailable
            })
        });
    };
    let evidence = vec![FeatureEvidence::Event {
        event_id: source.event_id.clone(),
    }];
    let mechanism = match source.mechanism {
        Some(mechanism) => DerivedFeature {
            observation: FeatureObservation::Categorical {
                value: match mechanism {
                    ProcessAccessFeatureMechanism::Ptrace => "ptrace",
                    ProcessAccessFeatureMechanism::ProcessVmWritev => "process_vm_writev",
                    ProcessAccessFeatureMechanism::ProcMem => "proc_mem",
                }
                .to_owned(),
            },
            evidence: evidence.clone(),
        },
        None => unavailable(FeatureUnavailableReason::EvidenceUnavailable),
    };
    [known_binary(true, evidence), mechanism]
}

fn executable_memory_features(
    process: ProcessIdentity,
    evidence: Option<&ProcessMemoryFeatureEvidence>,
) -> [DerivedFeature; 5] {
    let missing = || unavailable(FeatureUnavailableReason::NoQualifyingEvidence);
    let Some(evidence) =
        evidence.filter(|e| exact_process_identity(process) && e.process == process)
    else {
        return std::array::from_fn(|_| {
            unavailable(if evidence.is_none() {
                FeatureUnavailableReason::NoQualifyingEvidence
            } else {
                FeatureUnavailableReason::EvidenceUnavailable
            })
        });
    };
    [
        &evidence.anonymous_executable,
        &evidence.writable_executable,
        &evidence.writable_to_executable,
        &evidence.memfd_executable_mapping,
        &evidence.deleted_file_executable_mapping,
    ]
    .map(|source| match source {
        Some(source)
            if valid_event_id(&source.event_id)
                && process
                    .start_time_monotonic_ns
                    .is_some_and(|start| source.source_monotonic_ns >= start) =>
        {
            known_binary(
                true,
                vec![FeatureEvidence::Event {
                    event_id: source.event_id.clone(),
                }],
            )
        }
        Some(_) => unavailable(FeatureUnavailableReason::EvidenceUnavailable),
        None => missing(),
    })
}

fn executable_hardening(
    process: ProcessIdentity,
    image: Option<&ProcessExecutableEvidence>,
) -> [DerivedFeature; 4] {
    let missing = || unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    let Some(image) = image.filter(|image| {
        exact_process_identity(process)
            && image.process == process
            && valid_event_id(&image.event_id)
            && image.path.validate().is_ok()
    }) else {
        return std::array::from_fn(|_| missing());
    };
    let Some(posture) = image.hardening else {
        return std::array::from_fn(|_| missing());
    };
    let evidence = vec![FeatureEvidence::Event {
        event_id: image.event_id.clone(),
    }];
    let stack_policy = match posture.stack_policy {
        ElfStackPolicy::Executable => known_binary(true, evidence.clone()),
        ElfStackPolicy::NonExecutable => known_binary(false, evidence.clone()),
        ElfStackPolicy::Unspecified => missing(),
    };
    let runtime_stack = match posture.runtime_stack {
        RuntimeStackState::Executable => known_binary(true, evidence.clone()),
        RuntimeStackState::NonExecutable => known_binary(false, evidence.clone()),
        RuntimeStackState::Unavailable => missing(),
    };
    [
        known_binary(posture.position_independent, evidence.clone()),
        stack_policy,
        runtime_stack,
        DerivedFeature {
            observation: FeatureObservation::Categorical {
                value: posture.relro.to_string(),
            },
            evidence,
        },
    ]
}

fn process_lifetime(
    process: ProcessIdentity,
    evidence: Option<&ProcessLifetimeEvidence>,
) -> DerivedFeature {
    let Some(evidence) = evidence else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if !exact_process_identity(process)
        || process != evidence.process
        || !valid_event_id(&evidence.exit_event_id)
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let Some(elapsed) = process
        .start_time_monotonic_ns
        .and_then(|start| evidence.exit_source_monotonic_ns.checked_sub(start))
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    DerivedFeature {
        observation: FeatureObservation::Count {
            value: elapsed / 1_000_000,
        },
        evidence: vec![FeatureEvidence::Event {
            event_id: evidence.exit_event_id.clone(),
        }],
    }
}

fn process_path_rarity(
    identity: &ContextProcessIdentity,
    evidence: Option<&ProcessExecutableEvidence>,
    baseline: Option<ExecutablePathBaselineMatch<'_>>,
) -> DerivedFeature {
    if executable_path_for_features(identity.process, evidence).is_none() {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let (Some(evidence), Some(baseline)) = (evidence, baseline) else {
        return unavailable(FeatureUnavailableReason::BaselineUnavailable);
    };
    let frequency = baseline.frequency;
    if baseline.event_id != evidence.event_id
        || baseline.path != &evidence.path
        || !matches!(
            (frequency.class, frequency.observations),
            (HostBaselineFrequencyClass::PreviouslyUnseen, 0)
                | (
                    HostBaselineFrequencyClass::Rare | HostBaselineFrequencyClass::Common,
                    1..
                )
        )
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    normalized_rarity(
        known_binary(
            frequency.observations > 0,
            vec![FeatureEvidence::Event {
                event_id: evidence.event_id.clone(),
            }],
        ),
        frequency,
    )
}

fn executable_location(
    identity: &ContextProcessIdentity,
    evidence: Option<&ProcessExecutableEvidence>,
    roots: &[&[u8]],
) -> DerivedFeature {
    let Some(evidence) = evidence else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    if evidence.process != identity.process
        || evidence.process.start_time_monotonic_ns.is_none()
        || evidence.path.validate().is_err()
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let FilePath::UnixBytes {
        kind: FilePathKind::Absolute,
        value,
    } = &evidence.path
    else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    // Pinned paths are already resolved. Never normalize ambiguous synthetic
    // dot components into a plausible positive or negative observation.
    if value[1..]
        .split(|byte| *byte == b'/')
        .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    let matches = roots.iter().any(|root| {
        value
            .strip_prefix(*root)
            .is_some_and(|suffix| suffix.starts_with(b"/") && suffix.len() > 1)
    });
    known_binary(
        matches,
        vec![FeatureEvidence::Event {
            event_id: evidence.event_id.clone(),
        }],
    )
}

fn non_loopback_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_multicast()
                && address != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
            || !address.is_loopback() && !address.is_unspecified() && !address.is_multicast(),
            |mapped| non_loopback_unicast(IpAddr::V4(mapped)),
        ),
    }
}

fn direct_parent_binary(
    context: &ProcessSignalContext,
    identity: &ContextProcessIdentity,
    predicate: fn(&str) -> bool,
) -> DerivedFeature {
    let Some(parent) = identity.parent else {
        return if context.ancestry_termination == AncestryTermination::Root {
            known_binary(false, Vec::new())
        } else {
            unavailable(FeatureUnavailableReason::AncestryIncomplete)
        };
    };
    let Some(retained) = context.ancestry.first() else {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    };
    if retained.process != parent {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    }
    let Some(command) = retained.command.as_deref() else {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    };
    known_binary(
        predicate(command),
        vec![FeatureEvidence::Process {
            process: retained.process,
        }],
    )
}

fn ancestor_binary(context: &ProcessSignalContext, predicate: fn(&str) -> bool) -> DerivedFeature {
    let mut matching_evidence = Vec::new();
    let mut inspected_evidence = Vec::new();
    let mut command_missing = false;
    for ancestor in &context.ancestry {
        let Some(command) = ancestor.command.as_deref() else {
            command_missing = true;
            continue;
        };
        if inspected_evidence.len() < MAX_FEATURE_EVIDENCE_REFERENCES {
            inspected_evidence.push(FeatureEvidence::Process {
                process: ancestor.process,
            });
        }
        if predicate(command) && matching_evidence.len() < MAX_FEATURE_EVIDENCE_REFERENCES {
            matching_evidence.push(FeatureEvidence::Process {
                process: ancestor.process,
            });
        }
    }
    if !matching_evidence.is_empty() {
        return known_binary(true, matching_evidence);
    }
    if command_missing {
        return unavailable(FeatureUnavailableReason::EvidenceUnavailable);
    }
    if context.ancestry_termination == AncestryTermination::Root {
        known_binary(false, inspected_evidence)
    } else {
        unavailable(FeatureUnavailableReason::AncestryIncomplete)
    }
}

fn exact_depth(context: &ProcessSignalContext) -> DerivedFeature {
    if context.ancestry_termination != AncestryTermination::Root {
        return unavailable(FeatureUnavailableReason::AncestryIncomplete);
    }
    known_count(
        u64::try_from(context.ancestry.len()).unwrap_or(u64::MAX),
        context
            .ancestry
            .iter()
            .take(MAX_FEATURE_EVIDENCE_REFERENCES)
            .map(|ancestor| FeatureEvidence::Process {
                process: ancestor.process,
            })
            .collect(),
    )
}

fn files_written(
    context: &ProcessSignalContext,
    filesystem_collection_active: bool,
) -> DerivedFeature {
    if context.file_activities_truncated || !filesystem_collection_active {
        return unavailable(if context.file_activities_truncated {
            FeatureUnavailableReason::EvidenceTruncated
        } else {
            FeatureUnavailableReason::EvidenceUnavailable
        });
    }
    let mut distinct_paths = Vec::new();
    let mut evidence = Vec::new();
    for activity in &context.file_activities {
        if !matches!(
            activity.operation,
            FileOperation::Created | FileOperation::ContentModified
        ) {
            continue;
        }
        if !distinct_paths.contains(&&activity.path) {
            distinct_paths.push(&activity.path);
        }
        evidence.push(FeatureEvidence::Event {
            event_id: activity.event_id.clone(),
        });
    }
    known_count(
        u64::try_from(distinct_paths.len()).unwrap_or(u64::MAX),
        evidence,
    )
}

fn persistence_file_write(
    context: &ProcessSignalContext,
    filesystem_collection_active: bool,
    path_matches: fn(&[u8]) -> bool,
) -> DerivedFeature {
    let matching = context.file_activities.iter().filter(|activity| {
        matches!(activity.operation, FileOperation::Created | FileOperation::ContentModified)
            && activity.object_type == FileObjectType::RegularFile
            && matches!(&activity.path, FilePath::UnixBytes { kind: FilePathKind::Absolute, value } if path_matches(value))
    });
    persistence_matches(context, filesystem_collection_active, matching)
}

fn persistence_file_activity(
    context: &ProcessSignalContext,
    filesystem_collection_active: bool,
    operation: FileOperation,
    path_matches: fn(&[u8]) -> bool,
) -> DerivedFeature {
    let matching = context.file_activities.iter().filter(|activity| {
        activity.operation == operation
            && activity.object_type == FileObjectType::RegularFile
            && matches!(&activity.path, FilePath::UnixBytes { kind: FilePathKind::Absolute, value } if path_matches(value))
    });
    persistence_matches(context, filesystem_collection_active, matching)
}

fn persistence_matches<'a>(
    context: &ProcessSignalContext,
    filesystem_collection_active: bool,
    matching: impl Iterator<Item = &'a darkaegis_behavior::ProcessFileActivity>,
) -> DerivedFeature {
    let evidence = matching
        .take(MAX_FEATURE_EVIDENCE_REFERENCES)
        .map(|activity| FeatureEvidence::Event {
            event_id: activity.event_id.clone(),
        })
        .collect::<Vec<_>>();
    if !evidence.is_empty() {
        known_binary(true, evidence)
    } else if context.file_activities_truncated {
        unavailable(FeatureUnavailableReason::EvidenceTruncated)
    } else if !filesystem_collection_active {
        unavailable(FeatureUnavailableReason::EvidenceUnavailable)
    } else {
        known_binary(false, Vec::new())
    }
}

fn privilege_change(context: &ProcessSignalContext) -> DerivedFeature {
    let matching = context
        .privilege_activities
        .iter()
        .filter(|activity| {
            activity.event_kind == PrivilegeEventKind::CredentialTransition
                && activity.outcome == PrivilegeOutcome::Succeeded
        })
        .collect::<Vec<_>>();
    if !matching.is_empty() {
        return known_binary(true, privilege_evidence(&matching));
    }
    if context.privilege_activities_truncated {
        unavailable(FeatureUnavailableReason::EvidenceTruncated)
    } else {
        known_binary(false, all_privilege_evidence(context))
    }
}

fn became_root(context: &ProcessSignalContext) -> DerivedFeature {
    let matching = context
        .privilege_activities
        .iter()
        .filter(|activity| activity_became_root(activity))
        .collect::<Vec<_>>();
    if !matching.is_empty() {
        return known_binary(true, privilege_evidence(&matching));
    }
    if context.privilege_activities_truncated {
        unavailable(FeatureUnavailableReason::EvidenceTruncated)
    } else {
        known_binary(false, all_privilege_evidence(context))
    }
}

fn activity_became_root(activity: &ProcessPrivilegeActivity) -> bool {
    if activity.event_kind != PrivilegeEventKind::CredentialTransition
        || activity.outcome != PrivilegeOutcome::Succeeded
    {
        return false;
    }
    let Some(target) = activity.target_identity.as_ref() else {
        return false;
    };
    let requesting_authority = activity
        .requesting_identity
        .effective_user_id
        .as_deref()
        .unwrap_or(&activity.requesting_identity.user_id);
    let target_authority = target
        .effective_user_id
        .as_deref()
        .unwrap_or(&target.user_id);
    requesting_authority != "0" && target_authority == "0"
}

fn privilege_without_tty(context: &ProcessSignalContext) -> DerivedFeature {
    let matching = context
        .privilege_activities
        .iter()
        .filter(|activity| activity.tty_present == Some(false))
        .collect::<Vec<_>>();
    if !matching.is_empty() {
        return known_binary(true, privilege_evidence(&matching));
    }
    if context.privilege_activities_truncated {
        return unavailable(FeatureUnavailableReason::EvidenceTruncated);
    }
    if context
        .privilege_activities
        .iter()
        .any(|activity| activity.tty_present.is_none())
    {
        unavailable(FeatureUnavailableReason::EvidenceUnavailable)
    } else {
        known_binary(false, all_privilege_evidence(context))
    }
}

fn privilege_evidence(activities: &[&ProcessPrivilegeActivity]) -> Vec<FeatureEvidence> {
    activities
        .iter()
        .take(MAX_FEATURE_EVIDENCE_REFERENCES)
        .map(|activity| FeatureEvidence::Event {
            event_id: activity.event_id.clone(),
        })
        .collect()
}

fn all_privilege_evidence(context: &ProcessSignalContext) -> Vec<FeatureEvidence> {
    context
        .privilege_activities
        .iter()
        .take(MAX_FEATURE_EVIDENCE_REFERENCES)
        .map(|activity| FeatureEvidence::Event {
            event_id: activity.event_id.clone(),
        })
        .collect()
}

fn is_web_server_command(command: &str) -> bool {
    matches!(command, "nginx" | "apache2" | "httpd")
}

fn is_shell_command(command: &str) -> bool {
    matches!(command, "sh" | "bash" | "dash")
}

/// Structural vector validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeatureValidationError {
    /// Aggregate disagrees with its prior positive source features.
    InconsistentEvidenceFamilyCount,
    /// Combined source references exceeded the IPC-safe vector budget.
    VectorEvidenceLimitExceeded,
    /// Vector schema does not match this build.
    UnsupportedSchemaVersion {
        /// Version found in the vector.
        observed: u32,
    },
    /// The vector subject is not an exact process generation.
    InvalidProcessIdentity,
    /// Vector has too few or too many values.
    WrongFeatureCount {
        /// Number found in the vector.
        observed: usize,
        /// Number required by the schema.
        expected: usize,
    },
    /// A feature appeared outside its fixed schema position.
    WrongFeatureOrder {
        /// Feature required at this position.
        expected: ProcessFeatureName,
        /// Feature found at this position.
        observed: ProcessFeatureName,
    },
    /// A known value does not match its feature's declared primitive type.
    WrongValueType {
        /// Feature containing the mismatch.
        feature: ProcessFeatureName,
    },
    /// A categorical label is outside the schema's closed vocabulary.
    InvalidCategory {
        /// Feature containing an unknown or malformed label.
        feature: ProcessFeatureName,
    },
    /// A count is outside the schema's inclusive range.
    CountOutOfRange {
        /// Feature containing the invalid count.
        feature: ProcessFeatureName,
    },
    /// A normalized fixed-point value is outside the declared closed range.
    NormalizedValueOutOfRange {
        /// Feature containing the invalid normalized value.
        feature: ProcessFeatureName,
    },
    /// Missing values incorrectly claim supporting evidence.
    UnavailableHasEvidence {
        /// Feature containing the invalid evidence.
        feature: ProcessFeatureName,
    },
    /// One feature exceeded the independent evidence-reference bound.
    EvidenceLimitExceeded {
        /// Feature exceeding the bound.
        feature: ProcessFeatureName,
    },
    /// One source reference is not a bounded canonical identifier.
    InvalidEvidence {
        /// Feature containing the invalid reference.
        feature: ProcessFeatureName,
    },
}

impl Display for FeatureValidationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InconsistentEvidenceFamilyCount => {
                formatter.write_str("evidence-family count disagrees with its source features")
            }
            Self::VectorEvidenceLimitExceeded => {
                formatter.write_str("feature vector exceeds its total evidence budget")
            }
            Self::UnsupportedSchemaVersion { observed } => {
                write!(formatter, "unsupported feature schema version {observed}")
            }
            Self::InvalidProcessIdentity => {
                formatter.write_str("feature vector process identity is not exact")
            }
            Self::WrongFeatureCount { observed, expected } => write!(
                formatter,
                "feature vector has {observed} values; schema requires {expected}"
            ),
            Self::WrongFeatureOrder { expected, observed } => write!(
                formatter,
                "feature order mismatch: expected {expected}, observed {observed}"
            ),
            Self::WrongValueType { feature } => {
                write!(formatter, "feature {feature} has the wrong value type")
            }
            Self::InvalidCategory { feature } => {
                write!(formatter, "feature {feature} has an invalid category")
            }
            Self::CountOutOfRange { feature } => {
                write!(formatter, "feature {feature} is outside its declared range")
            }
            Self::NormalizedValueOutOfRange { feature } => {
                write!(
                    formatter,
                    "normalized feature {feature} is outside its declared range"
                )
            }
            Self::UnavailableHasEvidence { feature } => write!(
                formatter,
                "unavailable feature {feature} must not claim source evidence"
            ),
            Self::EvidenceLimitExceeded { feature } => {
                write!(formatter, "feature {feature} exceeds its evidence bound")
            }
            Self::InvalidEvidence { feature } => {
                write!(formatter, "feature {feature} has invalid source evidence")
            }
        }
    }
}

impl Error for FeatureValidationError {}

/// Failure caused by malformed supposedly available source context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeatureExtractionError {
    /// Available context omitted subject identity.
    MissingSubjectIdentity,
    /// Available subject identity did not match the requested generation.
    SubjectIdentityMismatch,
    /// Extractor produced a structurally invalid vector.
    InvalidVector(FeatureValidationError),
}

impl Display for FeatureExtractionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSubjectIdentity => {
                formatter.write_str("available process context omitted subject identity")
            }
            Self::SubjectIdentityMismatch => {
                formatter.write_str("available process context identity does not match the request")
            }
            Self::InvalidVector(error) => write!(formatter, "invalid extracted vector: {error}"),
        }
    }
}

impl Error for FeatureExtractionError {}
