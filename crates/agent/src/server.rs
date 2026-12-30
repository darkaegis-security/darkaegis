//! Bounded local-control server and graceful Unix signal handling.

mod indicators;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as sync_mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use darkaegis_behavior::{
    DEFAULT_MAX_PROCESS_TREE_NODES, DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS,
    HOST_BASELINE_STATE_SCHEMA_VERSION, HostBaseline, HostBaselineAssessment,
    HostBaselineDimension, HostBaselineInputDisposition, HostBaselineInspection,
    HostBaselineMaturity, HostBaselinePhase, HostBaselineState, HostFileBaselineAssessment,
    HostNetworkBaselineAssessment, MAX_HOST_BASELINE_INSPECTION_ENTRIES,
    MAX_PROCESS_TREE_PAGE_NODES, ProcessContextAvailability, ProcessGraph, ProcessGraphError,
    SecuritySignalContext,
};
use darkaegis_common::VERSION;
use darkaegis_common::config::{
    FilesystemTelemetryConfig, HostBaselineConfig, LoadedConfig, NetworkTelemetryConfig,
    SignalContextTelemetryConfig,
};
use darkaegis_detection::{
    DEFAULT_DOWNLOAD_TO_EXECUTE_CAPACITY, DEFAULT_DOWNLOAD_TO_EXECUTE_WINDOW,
    DEFAULT_EXECUTABLE_MEMORY_FAULT_CAPACITY, DEFAULT_EXECUTABLE_MEMORY_FAULT_WINDOW,
    DetectionContext, DetectionCorrelator, DetectionEngine, DetectionFinding,
    ParentExecutionEvidence,
};
use darkaegis_events::{
    ALERT_SCHEMA_VERSION, AlertSeverity, BEHAVIOR_TAXONOMY_VERSION, BehaviorCategory, Event,
    FileOperation, NetworkDirection, ProcessExecEvent, ProcessIdentity, RISK_SCORE_MODEL_VERSION,
};
use darkaegis_features::{
    DestinationBaselineMatch, DestinationPortBaselineMatch, ExecutablePathBaselineMatch,
    ExecutionUserBaselineMatch, ParentChildBaselineMatch, PrivilegeTargetUserBaselineMatch,
    ProcessFeatureExtractor, ProcessFeatureSupplement, executable_path_for_features,
    latest_destination_connection_for_features,
};
use darkaegis_protocol::{
    AgentState, AlertDetailResponse, AlertSummariesPageResponse, CanonicalExecCoverageScope,
    CanonicalExecCoverageStatus, CanonicalExecPublisher, CurrentExecStatus, DetectionStatus,
    ErrorResponse, EventResponse, EventStreamLaggedResponse, EventStreamStartedResponse,
    FilesystemCaptureCapabilities, FilesystemCaptureStatus, FilesystemTelemetryStatus,
    GraphJournalContinuityStatus, GraphOrderedJournalStatus, GraphOrderedWorkStatus,
    HostBaselineAssessmentResponse, HostBaselineInspectionResponse, HostBaselineMaintenanceAction,
    HostBaselineMaintenanceResponse, HostBaselineMaintenanceStatus, HostBaselineResetResponse,
    HostBaselineStatus, HostFileBaselineAssessmentResponse, HostNetworkBaselineAssessmentResponse,
    MAX_ALERT_QUERY_ID_BYTES, MAX_ALERT_SOURCE_EVENT_ID_BYTES, MAX_ALERT_SUMMARY_PAGE_SIZE,
    MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES, MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES,
    MAX_HOST_BASELINE_MAINTENANCE_PATHS, MAX_HOST_BASELINE_MAINTENANCE_SECONDS, MAX_RECENT_ALERTS,
    MIN_HOST_BASELINE_MAINTENANCE_SECONDS, NetworkCaptureCapabilities, NetworkCaptureStatus,
    NetworkEnrichmentStatus, NetworkTelemetryStatus, PROTOCOL_VERSION, ProcessArgumentsDetail,
    ProcessArgumentsStatus, ProcessFeaturesResponse, ProcessTreePageResponse, ProcessTreeResponse,
    RecentAlertsResponse, Request, Response, SignalContextCapabilities, SignalContextCaptureStatus,
    SignalContextResponse, SignalContextTelemetryStatus, StatusResponse, StoredAlertPageResponse,
};
use darkaegis_storage::{load_protected_json, store_protected_json};
use darkaegis_telemetry::linux::{
    CurrentExecEvent, ExecArgumentHealth, ExecArgumentObservation, ExecSourceCollectorHealth,
    ExecSourceOwner, ExecSourceOwnerGate, ExecSourceReadiness, ExecSourceRoute,
    ExecutableImageInspectionTiming, FilesystemCollectorHealth, GraphExecCoverageRecord,
    GraphExecExitRecord, GraphExecHealth, GraphOrderedLifecycleRecord, InputAccessCollectorHealth,
    LinuxContextProcessEventSource, LinuxCurrentExecSource, LinuxExecArgumentSource,
    LinuxExecutableCreationSource, LinuxFilesystemCapturePolicy, LinuxFilesystemEventSource,
    LinuxGraphExecSource, LinuxInputAccessSource, LinuxMemoryEventSource, LinuxNetworkAttachment,
    LinuxNetworkCapturePolicy, LinuxNetworkEventSource, LinuxPrivilegeEventSource,
    LinuxProcessEventSource, LinuxResolvedExecEventSource, LinuxSignalContextSources,
    LinuxTelemetrySources, LinuxTemporaryExecutionSource, MemoryKernelHealth, NetworkKernelHealth,
    NormalizedContextProcessEvent, NormalizedMemoryEvent, NormalizedPrivilegeEvent,
    NormalizedProcessEvent, OrderedExecCommitJournal, OrderedExecWorkGate, OrderedWorkTransition,
    PrivilegeCollectorHealth, ProcessFaultCollectorHealth, ResolvedExecEvent, ResolvedExecHealth,
    ResolvedExecJoin, TemporaryExecutionCollectorHealth,
    assess_graph_record_current_with_bridge_health, assess_missing_fork_record_current_with_health,
    inspect_linux_executable_image_with_control_flow,
    inspect_linux_executable_image_with_control_flow_timing,
    resolve_linux_executable_path_for_policy,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tracing::{debug, error, info, warn};

use crate::alerts::{
    ALERT_DETAIL_CAPACITY, AlertDetailLookup, AlertEmitter, RECENT_ALERT_CAPACITY,
};
use crate::authorization::ControlAuthorization;
use crate::prevention::ProtectionController;
use crate::resolved_exec_observer::{ObserveOutcome, ResolvedExecObserverBinder};

const MAX_CONCURRENT_CLIENTS: usize = 32;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const NETWORK_KERNEL_HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const FILESYSTEM_HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MEMORY_KERNEL_HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const RESOLVED_EXEC_HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MEMORY_CONTEXT_REORDER_GRACE: Duration = Duration::from_millis(100);
const MEMORY_CONTEXT_REORDER_FLUSH_INTERVAL: Duration = Duration::from_millis(25);
const MEMORY_CONTEXT_REORDER_CAPACITY: usize = 1_024;
const GRAPH_ORDERED_WORK_CAPACITY: usize = 4_096;
const HOST_BASELINE_STATE_FIXED_OVERHEAD_BYTES: usize = 64 * 1_024;
const HOST_BASELINE_STATE_ENTRY_OVERHEAD_BYTES: usize = 128;

#[path = "persistence_lifecycle.rs"]
mod persistence_lifecycle;

#[path = "workload.rs"]
mod workload;

#[derive(Clone, Copy, Default)]
struct FilesystemAttributionDetails {
    close: [u64; 3],
    creations: [u64; 3],
    temporary: FilesystemCollectorHealth,
}
impl FilesystemAttributionDetails {
    fn apply(&self, filesystem: &mut FilesystemTelemetryStatus) {
        filesystem.kernel_queue_overflows = filesystem
            .kernel_queue_overflows
            .saturating_add(self.temporary.kernel_queue_overflows);
        filesystem.path_resolution_losses = filesystem
            .path_resolution_losses
            .saturating_add(self.temporary.path_resolution_losses);
        filesystem.attribution_losses = filesystem
            .attribution_losses
            .saturating_add(self.temporary.attribution_losses);
        filesystem.events_filtered = filesystem
            .events_filtered
            .saturating_add(self.temporary.events_filtered);
        let temporary = attribution_causes(self.temporary);
        let causes = std::array::from_fn(|i| {
            self.close[i]
                .saturating_add(self.creations[i])
                .saturating_add(temporary[i])
        });
        filesystem.attribution_losses = filesystem
            .attribution_losses
            .max(causes.iter().copied().fold(0u64, u64::saturating_add));
        filesystem.attribution_loss_causes =
            attribution_description(filesystem.attribution_losses, causes);
    }
}
fn attribution_causes(health: FilesystemCollectorHealth) -> [u64; 3] {
    [
        health.attribution_missing_pid,
        health.attribution_missing_pidfd,
        health.attribution_generation_unavailable,
    ]
}
fn attribution_description(
    total: u64,
    causes: [u64; 3],
) -> darkaegis_protocol::FilesystemAttributionLosses {
    darkaegis_protocol::FilesystemAttributionLosses {
        missing_pid: causes[0],
        missing_pidfd: causes[1],
        generation_unavailable: causes[2],
        unclassified: total.saturating_sub(causes.iter().copied().fold(0u64, u64::saturating_add)),
    }
}

struct RuntimeStatus {
    file_write: Arc<crate::file_write::Guard>,
    file_actor_source: Option<
        Arc<darkaegis_telemetry::linux::notification_identity::LinuxNotificationIdentitySource>,
    >,
    file_actor_error: Option<String>,
    file_actor_configured: bool,
    network_isolation: Arc<darkaegis_response::network_isolation::NetworkIsolator>,
    indicators: indicators::Index,
    event_history: crate::event_history::History,
    boot_session_id: String,
    task_birth_health: Option<darkaegis_telemetry::linux::task_birth_source::TaskBirthHealthReader>,
    workload: Arc<workload::catalog::WorkloadCatalog>,
    process_responder: Arc<darkaegis_response::process::ProcessResponder>,
    protection: Arc<ProtectionController>,
    started_at: Instant,
    config_source: String,
    config_file_sha256: Option<String>,
    telemetry_modules: Vec<String>,
    required_sources: Vec<darkaegis_events::MonitoringSource>,
    canonical_exec_coverage: CanonicalExecCoverageStatus,
    alerts: AlertEmitter,
    detection: DetectionEngine,
    detection_correlation: Option<Mutex<DetectionCorrelator>>,
    host_baseline: Option<Mutex<HostBaselineRuntime>>,
    host_baseline_persistence_write: Mutex<()>,
    download_to_execute_active: bool,
    root_real_uid_transition_active: bool,
    effective_root_transition_active: bool,
    executable_memory_fault_active: bool,
    executable_memory_fault_image_context_active: bool,
    executable_memory_fault_process_access_context_active: bool,
    executable_memory_fault_network_context_active: bool,
    executable_memory_fault_privilege_context_active: bool,
    executable_memory_fault_persistence_context_active: bool,
    authorization: ControlAuthorization,
    ipc_requests_denied: AtomicU64,
    event_sender: Option<broadcast::Sender<EventStreamRecord>>,
    process_events_normalized: AtomicU64,
    process_exit_events_normalized: AtomicU64,
    process_events_dropped: AtomicU64,
    generation_unavailable_execs_observed: AtomicU64,
    process_graph: Option<RwLock<ProcessGraph>>,
    process_arguments: Mutex<ProcessArgumentCache>,
    process_arguments_active: AtomicBool,
    process_arguments_observed: AtomicU64,
    process_arguments_health: Mutex<ExecArgumentHealth>,
    process_arguments_decode_failures: AtomicU64,
    exit_telemetry_available: bool,
    network: NetworkTelemetryStatus,
    network_collector_active: AtomicBool,
    network_inbound_events_normalized: AtomicU64,
    network_outbound_events_normalized: AtomicU64,
    network_kernel_events_dropped: AtomicU64,
    network_kernel_correlation_failures: AtomicU64,
    network_queue_events_dropped: AtomicU64,
    filesystem: FilesystemTelemetryStatus,
    input_access_health: Mutex<darkaegis_protocol::InputAccessTelemetryStatus>,
    identity_context: crate::identity_context::Runtime,
    authentication: crate::authentication::Runtime,
    interpreter_health: Mutex<darkaegis_protocol::InterpreterEvidenceStatus>,
    interpreter_runtime: Mutex<Option<crate::interpreter_evidence::Runtime>>,
    persistence_health: Mutex<darkaegis_protocol::PersistenceEvidenceStatus>,
    persistence_process_capacity: usize,
    persistence_runtime: Mutex<Option<crate::persistence_evidence::Runtime>>,
    filesystem_collector_active: AtomicBool,
    stopped_file_workers: AtomicU64,
    filesystem_events_normalized: AtomicU64,
    filesystem_kernel_queue_overflows: AtomicU64,
    filesystem_path_resolution_losses: AtomicU64,
    filesystem_attribution_losses: AtomicU64,
    filesystem_attribution_details: Mutex<FilesystemAttributionDetails>,
    filesystem_events_filtered: AtomicU64,
    filesystem_creation_kernel_queue_overflows: AtomicU64,
    filesystem_creation_path_resolution_losses: AtomicU64,
    filesystem_creation_attribution_losses: AtomicU64,
    filesystem_creation_events_filtered: AtomicU64,
    filesystem_queue_events_dropped: AtomicU64,
    filesystem_temporary_execution_process_events_dropped: AtomicU64,
    filesystem_temporary_execution_unconfirmed_candidates: AtomicU64,
    filesystem_temporary_execution_correlation_losses: AtomicU64,
    signal_context: SignalContextTelemetryStatus,
    executable_digests: AtomicU64,
    signal_context_collector_active: AtomicBool,
    signal_context_process_faults_normalized: AtomicU64,
    signal_context_contexts_published: AtomicU64,
    signal_context_privilege_events_normalized: AtomicU64,
    signal_context_memory_events_normalized: AtomicU64,
    signal_context_executable_image_active: AtomicBool,
    signal_context_executable_image_candidates_observed: AtomicU64,
    signal_context_executable_images_normalized: AtomicU64,
    signal_context_executable_image_enrichment_failures: AtomicU64,
    signal_context_executable_image_queue_events_dropped: AtomicU64,
    signal_context_process_access_events_normalized: AtomicU64,
    signal_context_kernel_events_dropped: AtomicU64,
    signal_context_attribution_losses: AtomicU64,
    signal_context_signal_correlation_losses: AtomicU64,
    signal_context_events_filtered: AtomicU64,
    signal_context_privilege_events_dropped: AtomicU64,
    signal_context_privilege_correlation_failures: AtomicU64,
    signal_context_privilege_attribution_losses: AtomicU64,
    signal_context_memory_events_dropped: AtomicU64,
    signal_context_memory_correlation_failures: AtomicU64,
    current_exec: CurrentExecStatus,
    current_exec_active: AtomicBool,
    current_exec_events_observed: AtomicU64,
    current_exec_current_matches: AtomicU64,
    current_exec_stale_or_missing: AtomicU64,
    current_exec_health: Mutex<ExecSourceCollectorHealth>,
    graph_bridge_active: AtomicBool,
    graph_bridge_events_observed: AtomicU64,
    graph_bridge_current_matches: AtomicU64,
    graph_bridge_stale_or_missing: AtomicU64,
    graph_bridge_inspection_refusals: AtomicU64,
    graph_bridge_candidates_normalized: AtomicU64,
    graph_bridge_candidate_refusals: AtomicU64,
    graph_missing_fork_events_observed: AtomicU64,
    graph_missing_fork_candidates_normalized: AtomicU64,
    graph_missing_fork_kernel_observed: AtomicU64,
    graph_ordered_lifecycle_exits_observed: AtomicU64,
    graph_ordered_work: Mutex<GraphOrderedWorkStatus>,
    graph_ordered_journal: Mutex<GraphOrderedJournalStatus>,
    graph_bridge_health: Mutex<GraphExecHealth>,
}

/// Sensitive argv never enters canonical events, alerts, the journal, or the
/// optional SQLite store. Only exact-generation local queries can read this
/// finite, agent-lifetime cache while the opted-in source remains healthy.
struct ProcessArgumentCache {
    boot_session_id: String,
    executions: VecDeque<ArgumentExecWitness>,
    capacity: usize,
    records: VecDeque<ExecArgumentObservation>,
}
struct ArgumentExecWitness {
    process: darkaegis_events::ProcessIdentity,
    task_start_ns: u64,
    self_exec_id: u64,
    timestamp_ns: u64,
}

impl ProcessArgumentCache {
    fn new(capacity: usize, boot_session_id: String) -> Self {
        Self {
            boot_session_id,
            executions: VecDeque::with_capacity(capacity.min(16_384)),
            capacity,
            records: VecDeque::with_capacity(capacity.min(16_384)),
        }
    }

    fn observe_exec(&mut self, exec: &darkaegis_events::ProcessExecEvent) {
        if self.capacity == 0
            || exec.host.boot_session_id != self.boot_session_id
            || exec.process.generation_domain.is_legacy()
        {
            return;
        }
        let Some(darkaegis_events::ProcessPlatformMetadata::Linux(metadata)) = &exec.platform
        else {
            return;
        };
        let (Some(proof), Some(timestamp_ns)) = (
            metadata.kernel_exec_proof,
            exec.timestamp.source_monotonic_ns,
        ) else {
            return;
        };
        if exec.process.start_time_monotonic_ns != Some(proof.task_start_monotonic_ns)
            || proof.self_exec_id == 0
        {
            return;
        }
        if self.executions.len() >= self.capacity {
            self.executions.pop_front();
        }
        self.executions.push_back(ArgumentExecWitness {
            process: exec.process,
            task_start_ns: proof.task_start_monotonic_ns,
            self_exec_id: proof.self_exec_id,
            timestamp_ns,
        });
    }

    fn insert(&mut self, record: ExecArgumentObservation) {
        if self.capacity == 0 {
            return;
        }
        if self.records.len() >= self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(record);
    }

    fn for_alert(&self, alert: &darkaegis_events::SecurityAlert) -> Option<ProcessArgumentsDetail> {
        let generation = alert.process.start_time_monotonic_ns?;
        self.for_source(
            alert.process.pid,
            generation,
            alert.process.generation_domain,
            &alert.event_id,
        )
    }

    fn for_source(
        &self,
        pid: u32,
        generation: u64,
        generation_domain: darkaegis_events::ProcessGenerationDomain,
        source_event_id: &str,
    ) -> Option<ProcessArgumentsDetail> {
        let mut parts = source_event_id.split(':');
        let family = parts.next()?;
        if !matches!(
            family,
            "privilege" | "fault" | "memory" | "exec" | "process_access" | "image"
        ) {
            return None;
        }
        if parts.next()? != self.boot_session_id {
            return None;
        }
        let source_time = parts.next()?.parse::<u64>().ok()?;
        if !generation_domain.is_legacy() {
            let witness = self
                .executions
                .iter()
                .filter(|w| {
                    w.process.pid == pid
                        && w.process.generation_domain == generation_domain
                        && w.process.start_time_monotonic_ns == Some(generation)
                        && w.timestamp_ns <= source_time
                })
                .max_by_key(|w| w.timestamp_ns)?;
            // The argument observer may run after the canonical exec hook. Use
            // the exact exec epoch, never a clock tolerance or the prior argv.
            if self.records.iter().any(|r| {
                r.pid == pid
                    && r.generation_domain == generation_domain
                    && r.graph_start_canonical_ns == generation
                    && r.timestamp_ns <= source_time
                    && r.self_exec_id > witness.self_exec_id
            }) {
                return None;
            }
            let record = self.records.iter().find(|r| {
                r.pid == pid
                    && r.generation_domain == generation_domain
                    && r.graph_start_canonical_ns == generation
                    && r.task_start_ns == witness.task_start_ns
                    && r.self_exec_id == witness.self_exec_id
            })?;
            return Some(ProcessArgumentsDetail {
                exec_timestamp_monotonic_ns: witness.timestamp_ns,
                self_exec_id: record.self_exec_id,
                arguments: record.arguments.clone(),
                truncated: record.truncated,
            });
        }
        self.records
            .iter()
            .filter(|record| {
                record.pid == pid
                    && record.generation_domain == generation_domain
                    && record.graph_start_canonical_ns == generation
                    && record.timestamp_ns <= source_time
            })
            .max_by_key(|record| record.timestamp_ns)
            .map(|record| ProcessArgumentsDetail {
                exec_timestamp_monotonic_ns: record.timestamp_ns,
                self_exec_id: record.self_exec_id,
                arguments: record.arguments.clone(),
                truncated: record.truncated,
            })
    }
}

#[derive(Clone, Debug)]
enum EventStreamRecord {
    Event(Box<Event>),
    SignalContext(Box<SecuritySignalContext>),
    HostBaselineAssessment(Box<HostBaselineAssessment>),
    HostNetworkBaselineAssessment(Box<HostNetworkBaselineAssessment>),
    HostFileBaselineAssessment(Box<HostFileBaselineAssessment>),
}

struct HostBaselineRuntime {
    baseline: HostBaseline,
    auto_seal: bool,
    excluded_process_commands: HashSet<String>,
    excluded_executable_paths: HashSet<Vec<u8>>,
    assessments_published: u64,
    persistence: Option<HostBaselinePersistence>,
    state_generation: u64,
    persisted_generation: u64,
    checkpoints_written: u64,
    checkpoint_failures: u64,
    maintenance: Option<HostBaselineMaintenanceWindow>,
}

struct HostBaselineMaintenanceWindow {
    expires_at: Instant,
    executable_paths: HashSet<Vec<u8>>,
}

struct HostBaselinePersistence {
    path: PathBuf,
    maximum_bytes: usize,
    owner_uid: u32,
    loaded: bool,
    checkpoint_interval: Duration,
}

struct HostBaselineCheckpoint {
    path: PathBuf,
    state: HostBaselineState,
    maximum_bytes: usize,
    owner_uid: u32,
    generation: u64,
}

impl HostBaselineRuntime {
    fn configured_with_activity(
        config: &HostBaselineConfig,
        owner_uid: u32,
        network_activity_enabled: bool,
        file_activity_enabled: bool,
    ) -> Result<Self, String> {
        let maximum_bytes = host_baseline_state_maximum_bytes(config);
        let (mut baseline, persistence, state_generation) = match &config.state_path {
            Some(path) => {
                let state =
                    load_protected_json::<HostBaselineState>(path, maximum_bytes, owner_uid)
                        .map_err(|error| {
                            format!(
                                "failed to load host-baseline state {}: {error}",
                                path.display()
                            )
                        })?;
                let loaded = state.is_some();
                let state_requires_upgrade = state.as_ref().is_some_and(|state| {
                    state.schema_version() != HOST_BASELINE_STATE_SCHEMA_VERSION
                        || state.network_activity_enabled() != network_activity_enabled
                        || state.file_activity_enabled() != file_activity_enabled
                        || state.executable_path_history_enabled() != config.executable_path_history
                });
                let baseline = match state {
                    Some(state) => HostBaseline::from_state_with_activity(
                        state,
                        config.max_entries_per_dimension,
                        config.max_key_bytes,
                        config.minimum_learning_observations,
                        config.minimum_process_commands,
                        config.common_observation_threshold,
                        config.decay_half_life_seconds,
                        network_activity_enabled,
                        file_activity_enabled,
                    )
                    .map_err(|error| {
                        format!(
                            "refusing invalid host-baseline state {}: {error}",
                            path.display()
                        )
                    })?,
                    None => configured_empty_host_baseline(
                        config,
                        network_activity_enabled,
                        file_activity_enabled,
                    ),
                };
                (
                    baseline,
                    Some(HostBaselinePersistence {
                        path: path.clone(),
                        maximum_bytes,
                        owner_uid,
                        loaded,
                        checkpoint_interval: Duration::from_secs(
                            config.checkpoint_interval_seconds,
                        ),
                    }),
                    u64::from(!loaded || state_requires_upgrade),
                )
            }
            None => (
                configured_empty_host_baseline(
                    config,
                    network_activity_enabled,
                    file_activity_enabled,
                ),
                None,
                0,
            ),
        };
        baseline
            .configure_executable_path_history(config.executable_path_history)
            .map_err(|error| error.to_string())?;
        let mut runtime = Self {
            baseline,
            auto_seal: config.auto_seal,
            excluded_process_commands: config.excluded_process_commands.iter().cloned().collect(),
            excluded_executable_paths: config
                .excluded_executable_paths
                .iter()
                .map(|path| path.as_bytes().to_vec())
                .collect(),
            assessments_published: 0,
            persistence,
            state_generation,
            persisted_generation: 0,
            checkpoints_written: 0,
            checkpoint_failures: 0,
            maintenance: None,
        };
        if let Some(checkpoint) = runtime.checkpoint() {
            write_host_baseline_checkpoint(&checkpoint)?;
            runtime.record_checkpoint_success(checkpoint.generation);
        }
        Ok(runtime)
    }

    fn assess(
        &mut self,
        event: &ProcessExecEvent,
        parent_command: Option<&str>,
        immediate_high_risk: bool,
        resolved_executable_path: Option<&[u8]>,
    ) -> HostBaselineAssessment {
        self.expire_maintenance_window();
        let before = self.baseline.snapshot();
        let maintenance_approved = self.maintenance.as_ref().is_some_and(|maintenance| {
            resolved_executable_path.is_some_and(|path| maintenance.executable_paths.contains(path))
        });
        let administratively_excluded = self
            .excluded_process_commands
            .contains(&event.executable.command)
            || resolved_executable_path
                .is_some_and(|path| self.excluded_executable_paths.contains(path));
        let disposition = if immediate_high_risk {
            if maintenance_approved {
                HostBaselineInputDisposition::MaintenanceHighRisk
            } else {
                HostBaselineInputDisposition::HighRisk
            }
        } else if administratively_excluded {
            if maintenance_approved {
                HostBaselineInputDisposition::MaintenanceAdministrativelyExcluded
            } else {
                HostBaselineInputDisposition::AdministrativelyExcluded
            }
        } else if maintenance_approved {
            HostBaselineInputDisposition::MaintenanceApproved
        } else {
            HostBaselineInputDisposition::Eligible
        };
        let resolved_executable_path =
            resolved_executable_path.and_then(|path| str::from_utf8(path).ok());
        let mut assessment = self.baseline.observe_execution_with_resolved_path(
            event,
            parent_command,
            disposition,
            resolved_executable_path,
        );
        if self.auto_seal
            && assessment.baseline.phase == HostBaselinePhase::Learning
            && assessment.baseline.maturity == HostBaselineMaturity::Ready
            && self.baseline.seal()
        {
            assessment.baseline = self.baseline.snapshot();
        }
        self.assessments_published = self.assessments_published.saturating_add(1);
        if assessment.baseline != before {
            self.mark_dirty();
        }
        assessment
    }

    fn assess_network(
        &mut self,
        event: &darkaegis_events::NetworkConnectEvent,
        process_command: Option<&str>,
    ) -> Option<HostNetworkBaselineAssessment> {
        let before = self.baseline.snapshot();
        let assessment = self.baseline.observe_network(event, process_command)?;
        self.assessments_published = self.assessments_published.saturating_add(1);
        if assessment.baseline != before {
            self.mark_dirty();
        }
        Some(assessment)
    }

    fn assess_file_activity(
        &mut self,
        event: &darkaegis_events::FileActivityEvent,
        process_command: Option<&str>,
        immediate_high_risk: bool,
    ) -> Option<HostFileBaselineAssessment> {
        // Read evidence must not become a write-novelty assessment or baseline
        // persistence churn. Script/input policy is a separate later slice.
        if event.operation == FileOperation::Accessed {
            return None;
        }
        let before = self.baseline.snapshot();
        let administratively_excluded =
            process_command.is_some_and(|command| self.excluded_process_commands.contains(command));
        let disposition = if immediate_high_risk {
            HostBaselineInputDisposition::HighRisk
        } else if administratively_excluded {
            HostBaselineInputDisposition::AdministrativelyExcluded
        } else {
            HostBaselineInputDisposition::Eligible
        };
        let assessment =
            self.baseline
                .observe_file_activity(event, process_command, disposition)?;
        self.assessments_published = self.assessments_published.saturating_add(1);
        if assessment.baseline != before {
            self.mark_dirty();
        }
        Some(assessment)
    }

    fn status(&self) -> HostBaselineStatus {
        HostBaselineStatus {
            available: true,
            active: true,
            auto_seal: self.auto_seal,
            executable_path_history_enabled: self.baseline.executable_path_history_enabled(),
            persistence_active: self.persistence.is_some(),
            persistence_loaded: self
                .persistence
                .as_ref()
                .is_some_and(|persistence| persistence.loaded),
            persistence_dirty: self.persistence.is_some()
                && self.state_generation != self.persisted_generation,
            checkpoint_interval_seconds: self
                .persistence
                .as_ref()
                .map(|persistence| persistence.checkpoint_interval.as_secs()),
            checkpoints_written: self.checkpoints_written,
            checkpoint_failures: self.checkpoint_failures,
            assessments_published: self.assessments_published,
            excluded_process_commands: self.excluded_process_commands.len(),
            excluded_executable_paths: self.excluded_executable_paths.len(),
            maintenance: self.maintenance_status(),
            snapshot: Some(self.baseline.snapshot()),
        }
    }

    fn inspect(
        &self,
        dimension: HostBaselineDimension,
        offset: usize,
        limit: usize,
    ) -> HostBaselineInspection {
        self.baseline.inspect(dimension, offset, limit)
    }

    fn reset(&mut self) -> HostBaselineResetResponse {
        let before = self.baseline.snapshot();
        self.maintenance = None;
        self.baseline.reset();
        self.mark_dirty();
        HostBaselineResetResponse {
            protocol_version: PROTOCOL_VERSION,
            before,
            after: self.baseline.snapshot(),
        }
    }

    fn requires_executable_path(&self) -> bool {
        self.baseline.executable_path_history_enabled()
            || !self.excluded_executable_paths.is_empty()
            || self
                .maintenance
                .as_ref()
                .is_some_and(|maintenance| maintenance.expires_at > Instant::now())
    }

    fn start_maintenance(
        &mut self,
        duration_seconds: u32,
        executable_paths: HashSet<Vec<u8>>,
    ) -> Result<HostBaselineMaintenanceResponse, ErrorResponse> {
        self.expire_maintenance_window();
        if self.baseline.snapshot().phase != HostBaselinePhase::Monitoring {
            return Err(ErrorResponse {
                code: "baseline_not_monitoring".to_owned(),
                message: "baseline maintenance admission requires a sealed monitoring baseline"
                    .to_owned(),
            });
        }
        if self.maintenance.is_some() {
            return Err(ErrorResponse {
                code: "maintenance_window_active".to_owned(),
                message: "a baseline maintenance window is already active".to_owned(),
            });
        }
        if executable_paths
            .iter()
            .any(|path| self.excluded_executable_paths.contains(path))
        {
            return Err(ErrorResponse {
                code: "maintenance_path_excluded".to_owned(),
                message: "a requested maintenance path is excluded by baseline policy".to_owned(),
            });
        }
        self.maintenance = Some(HostBaselineMaintenanceWindow {
            expires_at: Instant::now() + Duration::from_secs(u64::from(duration_seconds)),
            executable_paths,
        });
        Ok(HostBaselineMaintenanceResponse {
            protocol_version: PROTOCOL_VERSION,
            action: HostBaselineMaintenanceAction::Started,
            maintenance: self.maintenance_status(),
        })
    }

    fn stop_maintenance(&mut self) -> Result<HostBaselineMaintenanceResponse, ErrorResponse> {
        self.expire_maintenance_window();
        if self.maintenance.take().is_none() {
            return Err(ErrorResponse {
                code: "maintenance_window_inactive".to_owned(),
                message: "no baseline maintenance window is active".to_owned(),
            });
        }
        Ok(HostBaselineMaintenanceResponse {
            protocol_version: PROTOCOL_VERSION,
            action: HostBaselineMaintenanceAction::Stopped,
            maintenance: self.maintenance_status(),
        })
    }

    fn expire_maintenance_window(&mut self) {
        if self
            .maintenance
            .as_ref()
            .is_some_and(|maintenance| maintenance.expires_at <= Instant::now())
        {
            self.maintenance = None;
        }
    }

    fn maintenance_status(&self) -> HostBaselineMaintenanceStatus {
        let now = Instant::now();
        let maintenance = self
            .maintenance
            .as_ref()
            .filter(|maintenance| maintenance.expires_at > now);
        let snapshot = self.baseline.snapshot();
        HostBaselineMaintenanceStatus {
            active: maintenance.is_some(),
            remaining_seconds: maintenance.map(|maintenance| {
                let remaining = maintenance.expires_at.saturating_duration_since(now);
                u64::try_from(remaining.as_nanos().div_ceil(1_000_000_000)).unwrap_or(u64::MAX)
            }),
            allowed_executable_paths: maintenance
                .map_or(0, |maintenance| maintenance.executable_paths.len()),
            admitted_observations: snapshot.maintenance_admissions,
            capacity_rejections: snapshot.maintenance_capacity_rejections,
        }
    }

    fn mark_dirty(&mut self) {
        if self.persistence.is_some() {
            self.state_generation = self.state_generation.saturating_add(1);
        }
    }

    fn checkpoint(&self) -> Option<HostBaselineCheckpoint> {
        let persistence = self.persistence.as_ref()?;
        (self.state_generation != self.persisted_generation).then(|| HostBaselineCheckpoint {
            path: persistence.path.clone(),
            state: self.baseline.state(),
            maximum_bytes: persistence.maximum_bytes,
            owner_uid: persistence.owner_uid,
            generation: self.state_generation,
        })
    }

    fn record_checkpoint_success(&mut self, generation: u64) {
        self.persisted_generation = self.persisted_generation.max(generation);
        self.checkpoints_written = self.checkpoints_written.saturating_add(1);
    }

    fn record_checkpoint_failure(&mut self) {
        self.checkpoint_failures = self.checkpoint_failures.saturating_add(1);
    }

    fn checkpoint_interval(&self) -> Option<Duration> {
        self.persistence
            .as_ref()
            .map(|persistence| persistence.checkpoint_interval)
    }
}

fn configured_empty_host_baseline(
    config: &HostBaselineConfig,
    network_activity_enabled: bool,
    file_activity_enabled: bool,
) -> HostBaseline {
    HostBaseline::with_activity_and_decay(
        config.max_entries_per_dimension,
        config.max_key_bytes,
        config.minimum_learning_observations,
        config.minimum_process_commands,
        config.common_observation_threshold,
        config.decay_half_life_seconds,
        network_activity_enabled,
        file_activity_enabled,
    )
}

fn validate_maintenance_request(
    duration_seconds: u32,
    executable_paths: Vec<String>,
) -> Result<HashSet<Vec<u8>>, ErrorResponse> {
    if !(MIN_HOST_BASELINE_MAINTENANCE_SECONDS..=MAX_HOST_BASELINE_MAINTENANCE_SECONDS)
        .contains(&duration_seconds)
    {
        return Err(ErrorResponse {
            code: "invalid_maintenance_duration".to_owned(),
            message: format!(
                "baseline maintenance duration must be between {MIN_HOST_BASELINE_MAINTENANCE_SECONDS} and {MAX_HOST_BASELINE_MAINTENANCE_SECONDS} seconds"
            ),
        });
    }
    if executable_paths.is_empty() || executable_paths.len() > MAX_HOST_BASELINE_MAINTENANCE_PATHS {
        return Err(ErrorResponse {
            code: "invalid_maintenance_paths".to_owned(),
            message: format!(
                "baseline maintenance requires between 1 and {MAX_HOST_BASELINE_MAINTENANCE_PATHS} exact executable paths"
            ),
        });
    }

    let mut validated = HashSet::with_capacity(executable_paths.len());
    let mut total_bytes = 0usize;
    for path in executable_paths {
        let bytes = path.as_bytes();
        let parsed = Path::new(&path);
        if bytes.is_empty()
            || bytes.len() > MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES
            || !parsed.is_absolute()
            || parsed
                .components()
                .any(|component| component == std::path::Component::ParentDir)
            || path.chars().any(char::is_control)
        {
            return Err(ErrorResponse {
                code: "invalid_maintenance_path".to_owned(),
                message: format!(
                    "each maintenance executable path must be absolute, contain no '..' or control characters, and use at most {MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES} bytes"
                ),
            });
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES {
            return Err(ErrorResponse {
                code: "invalid_maintenance_paths".to_owned(),
                message: format!(
                    "maintenance executable paths cannot exceed {MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES} total bytes"
                ),
            });
        }
        if !validated.insert(bytes.to_vec()) {
            return Err(ErrorResponse {
                code: "invalid_maintenance_paths".to_owned(),
                message: "maintenance executable paths cannot contain duplicates".to_owned(),
            });
        }
    }
    Ok(validated)
}

fn host_baseline_state_maximum_bytes(config: &HostBaselineConfig) -> usize {
    config
        .max_key_bytes
        .saturating_mul(2)
        .saturating_add(
            config
                .max_entries_per_dimension
                .saturating_mul(8)
                .saturating_mul(HOST_BASELINE_STATE_ENTRY_OVERHEAD_BYTES),
        )
        .saturating_add(HOST_BASELINE_STATE_FIXED_OVERHEAD_BYTES)
}

fn write_host_baseline_checkpoint(checkpoint: &HostBaselineCheckpoint) -> Result<(), String> {
    store_protected_json(
        &checkpoint.path,
        &checkpoint.state,
        checkpoint.maximum_bytes,
        checkpoint.owner_uid,
    )
    .map(|_encoded_bytes| ())
    .map_err(|error| {
        format!(
            "failed to persist host-baseline state {}: {error}",
            checkpoint.path.display()
        )
    })
}

async fn checkpoint_host_baseline(status: Arc<RuntimeStatus>) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || status.persist_host_baseline_checkpoint())
        .await
        .map_err(|error| format!("host-baseline checkpoint task failed: {error}"))?
}

async fn checkpoint_alert_history(status: Arc<RuntimeStatus>) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || status.alerts.persist_checkpoint())
        .await
        .map_err(|error| format!("alert-history checkpoint task failed: {error}"))?
}

async fn run_alert_history_checkpoints(
    status: Arc<RuntimeStatus>,
    checkpoint_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut checkpoint_timer = interval(checkpoint_interval);
    checkpoint_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    checkpoint_timer.tick().await;
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = checkpoint_timer.tick() => {
                match checkpoint_alert_history(Arc::clone(&status)).await {
                    Ok(true) => debug!(event = "alert_history_checkpoint", "protected alert summaries checkpointed"),
                    Ok(false) => {}
                    Err(error) => error!(
                        event = "alert_history_checkpoint_failed",
                        error = %error,
                        "alert history remains dirty after checkpoint failure"
                    ),
                }
            }
        }
    }
}

async fn run_host_baseline_checkpoints(
    status: Arc<RuntimeStatus>,
    checkpoint_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut checkpoint_timer = interval(checkpoint_interval);
    checkpoint_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    checkpoint_timer.tick().await;
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = checkpoint_timer.tick() => {
                match checkpoint_host_baseline(Arc::clone(&status)).await {
                    Ok(true) => debug!(event = "host_baseline_checkpoint", "host baseline checkpoint completed"),
                    Ok(false) => {}
                    Err(error) => error!(
                        event = "host_baseline_checkpoint_failed",
                        error = %error,
                        "host baseline remains dirty after checkpoint failure"
                    ),
                }
            }
        }
    }
}

enum MemoryPoll {
    Event(Box<NormalizedMemoryEvent>),
    Health(MemoryKernelHealth),
}

struct PendingMemoryContext {
    event: Event,
    received_at: Instant,
}

struct ExecutableImageInspection {
    pid: u32,
    result: Result<Event, String>,
    timing: Option<ExecutableImageInspectionTiming>,
}

fn add_counter_delta(counter: &AtomicU64, current: u64, previous: u64) {
    let delta = current.saturating_sub(previous);
    if delta != 0 {
        let _previous = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(delta))
        });
    }
}

fn memory_event_has_generation(event: &Event) -> bool {
    matches!(
        event,
        Event::MemoryActivity(event) if event.process.start_time_monotonic_ns.is_some()
    ) || matches!(
        event,
        Event::ProcessAccess(event)
            if event.actor.start_time_monotonic_ns.is_some()
                && event.target.start_time_monotonic_ns.is_some()
    )
}

fn flush_pending_memory_contexts(
    status: &RuntimeStatus,
    pending: &mut VecDeque<PendingMemoryContext>,
    force: bool,
) -> Result<(), String> {
    loop {
        let Some(candidate) = pending.front() else {
            return Ok(());
        };
        let ready = force
            || !memory_event_has_generation(&candidate.event)
            || candidate.received_at.elapsed() >= MEMORY_CONTEXT_REORDER_GRACE
            || status.memory_context_is_exact(&candidate.event)?;
        if !ready {
            return Ok(());
        }
        let Some(candidate) = pending.pop_front() else {
            return Ok(());
        };
        status.publish_memory_context_event(candidate.event)?;
    }
}

impl RuntimeStatus {
    fn process_arguments_status(&self) -> ProcessArgumentsStatus {
        let active = self.process_arguments_active.load(Ordering::Relaxed);
        let (retained, cache_capacity) = self.process_arguments.lock().map_or((0, None), |cache| {
            (
                cache.records.len(),
                (cache.capacity != 0).then_some(cache.capacity),
            )
        });
        let health = self
            .process_arguments_health
            .lock()
            .map_or(ExecArgumentHealth::default(), |health| *health);
        ProcessArgumentsStatus {
            active,
            observed: self.process_arguments_observed.load(Ordering::Relaxed),
            retained,
            cache_capacity,
            read_failures: health.read_failures,
            ring_drops: health.ring_drops,
            graph_skips: health.graph_skips,
            decode_failures: self
                .process_arguments_decode_failures
                .load(Ordering::Relaxed),
        }
    }

    fn argument_detail_for_alert(
        &self,
        alert: &darkaegis_events::SecurityAlert,
    ) -> Option<ProcessArgumentsDetail> {
        if !self.process_arguments_active.load(Ordering::Relaxed) {
            return None;
        }
        if self.process_events_dropped.load(Ordering::Relaxed) != 0
            || self.task_birth_health.as_ref().is_some_and(|h| {
                h.counters().map_or(true, |c| {
                    !darkaegis_telemetry::linux::task_birth_source::lifecycle_source_clean(c)
                })
            })
        {
            return None;
        }
        self.process_arguments.lock().ok()?.for_alert(alert)
    }

    fn stop_process_arguments(&self, health: Option<ExecArgumentHealth>, decode_failure: bool) {
        self.process_arguments_active
            .store(false, Ordering::Relaxed);
        if let Some(health) = health {
            if let Ok(mut current) = self.process_arguments_health.lock() {
                current.read_failures = current.read_failures.max(health.read_failures);
                current.ring_drops = current.ring_drops.max(health.ring_drops);
                current.graph_skips = current.graph_skips.max(health.graph_skips);
            }
        }
        if decode_failure {
            self.process_arguments_decode_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut cache) = self.process_arguments.lock() {
            cache.records.clear();
            cache.executions.clear();
        }
    }

    fn snapshot(&self) -> StatusResponse {
        let alert_counts = self.alerts.counts();
        let mut current_exec = self.current_exec.clone();
        current_exec.collector_active = self.current_exec_active.load(Ordering::Relaxed);
        current_exec.events_observed = self.current_exec_events_observed.load(Ordering::Relaxed);
        current_exec.current_matches = self.current_exec_current_matches.load(Ordering::Relaxed);
        current_exec.stale_or_missing = self.current_exec_stale_or_missing.load(Ordering::Relaxed);
        if let Ok(health) = self.current_exec_health.lock() {
            current_exec.read_failures = health.read_failures;
            current_exec.update_failures = health.update_failures;
            current_exec.ring_drops = health.ring_drops;
            current_exec.exit_read_failures = health.exit_read_failures;
            current_exec.exit_delete_failures = health.exit_delete_failures;
            current_exec.source_healthy = current_exec.collector_active && health.is_clean();
        } else {
            current_exec.collector_active = false;
        }
        current_exec.graph_bridge_active = self.graph_bridge_active.load(Ordering::Relaxed);
        current_exec.graph_bridge_events_observed =
            self.graph_bridge_events_observed.load(Ordering::Relaxed);
        current_exec.graph_bridge_current_matches =
            self.graph_bridge_current_matches.load(Ordering::Relaxed);
        current_exec.graph_bridge_stale_or_missing =
            self.graph_bridge_stale_or_missing.load(Ordering::Relaxed);
        current_exec.graph_bridge_inspection_refusals = self
            .graph_bridge_inspection_refusals
            .load(Ordering::Relaxed);
        current_exec.graph_bridge_candidates_normalized = self
            .graph_bridge_candidates_normalized
            .load(Ordering::Relaxed);
        current_exec.graph_bridge_candidate_refusals =
            self.graph_bridge_candidate_refusals.load(Ordering::Relaxed);
        current_exec.graph_missing_fork_observer_active =
            current_exec.graph_missing_fork_observer_active && current_exec.graph_bridge_active;
        current_exec.graph_missing_fork_events_observed = self
            .graph_missing_fork_events_observed
            .load(Ordering::Relaxed);
        current_exec.graph_missing_fork_candidates_normalized = self
            .graph_missing_fork_candidates_normalized
            .load(Ordering::Relaxed);
        current_exec.graph_missing_fork_kernel_observed = self
            .graph_missing_fork_kernel_observed
            .load(Ordering::Relaxed);
        current_exec.graph_ordered_lifecycle_observer_active = current_exec
            .graph_ordered_lifecycle_observer_active
            && current_exec.graph_bridge_active;
        current_exec.graph_ordered_lifecycle_exits_observed = self
            .graph_ordered_lifecycle_exits_observed
            .load(Ordering::Relaxed);
        if let Ok(work) = self.graph_ordered_work.lock() {
            current_exec.graph_ordered_work = work.clone();
            current_exec.graph_ordered_work.active &=
                current_exec.graph_bridge_active && current_exec.collector_active;
        } else {
            current_exec.graph_ordered_work.active = false;
        }
        if let Ok(journal) = self.graph_ordered_journal.lock() {
            current_exec.graph_ordered_journal = journal.clone();
        } else {
            current_exec.graph_ordered_journal.active = false;
        }
        if let Ok(health) = self.graph_bridge_health.lock() {
            current_exec.graph_bridge_source_read_failures = health.source_read_failures;
            current_exec.graph_bridge_ring_drops = health.ring_drops;
            current_exec.graph_bridge_graph_refusals = health.graph_refusals;
            current_exec.graph_bridge_source_healthy =
                current_exec.graph_bridge_active && health.source_clean();
        } else {
            current_exec.graph_bridge_active = false;
        }
        current_exec.graph_ordered_work.active &=
            current_exec.source_healthy && current_exec.graph_bridge_source_healthy;
        let mut network = self.network.clone();
        network.collector_active = self.network_collector_active.load(Ordering::Relaxed);
        network.inbound_events_normalized = self
            .network_inbound_events_normalized
            .load(Ordering::Relaxed);
        network.outbound_events_normalized = self
            .network_outbound_events_normalized
            .load(Ordering::Relaxed);
        network.events_normalized = network
            .inbound_events_normalized
            .saturating_add(network.outbound_events_normalized);
        network.kernel_events_dropped = self.network_kernel_events_dropped.load(Ordering::Relaxed);
        network.kernel_correlation_failures = self
            .network_kernel_correlation_failures
            .load(Ordering::Relaxed);
        network.queue_events_dropped = self.network_queue_events_dropped.load(Ordering::Relaxed);
        let mut filesystem = self.filesystem.clone();
        let mut interrupted_sources = Vec::new();
        let stopped = self.stopped_file_workers.load(Ordering::Relaxed);
        if stopped != 0 {
            interrupted_sources.push(darkaegis_events::MonitoringSource::Filesystem);
            clear_stopped_file_scopes(&mut filesystem.effective_capture, stopped);
        }
        filesystem.input_access = match self.input_access_health.lock() {
            Ok(health) => health.clone(),
            Err(_) => {
                let mut health = filesystem.input_access.clone();
                health.active = false;
                health.last_error = Some("input_access_health_unavailable".into());
                health
            }
        };
        filesystem.collector_active = self.filesystem_collector_active.load(Ordering::Relaxed)
            || filesystem.input_access.active;
        filesystem.events_normalized = self.filesystem_events_normalized.load(Ordering::Relaxed);
        filesystem.kernel_queue_overflows = self
            .filesystem_kernel_queue_overflows
            .load(Ordering::Relaxed)
            .saturating_add(
                self.filesystem_creation_kernel_queue_overflows
                    .load(Ordering::Relaxed),
            );
        filesystem.path_resolution_losses = self
            .filesystem_path_resolution_losses
            .load(Ordering::Relaxed)
            .saturating_add(
                self.filesystem_creation_path_resolution_losses
                    .load(Ordering::Relaxed),
            );
        filesystem.attribution_losses = self
            .filesystem_attribution_losses
            .load(Ordering::Relaxed)
            .saturating_add(
                self.filesystem_creation_attribution_losses
                    .load(Ordering::Relaxed),
            );
        filesystem.events_filtered = self
            .filesystem_events_filtered
            .load(Ordering::Relaxed)
            .saturating_add(
                self.filesystem_creation_events_filtered
                    .load(Ordering::Relaxed),
            );
        self.filesystem_attribution_details
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .apply(&mut filesystem);
        filesystem.queue_events_dropped =
            self.filesystem_queue_events_dropped.load(Ordering::Relaxed);
        filesystem.temporary_execution_process_events_dropped = self
            .filesystem_temporary_execution_process_events_dropped
            .load(Ordering::Relaxed);
        filesystem.temporary_execution_unconfirmed_candidates = self
            .filesystem_temporary_execution_unconfirmed_candidates
            .load(Ordering::Relaxed);
        filesystem.temporary_execution_correlation_losses = self
            .filesystem_temporary_execution_correlation_losses
            .load(Ordering::Relaxed);
        let mut signal_context = self.signal_context.clone();
        signal_context.collector_active =
            self.signal_context_collector_active.load(Ordering::Relaxed);
        signal_context.process_faults_normalized = self
            .signal_context_process_faults_normalized
            .load(Ordering::Relaxed);
        signal_context.contexts_published = self
            .signal_context_contexts_published
            .load(Ordering::Relaxed);
        signal_context.privilege_events_normalized = self
            .signal_context_privilege_events_normalized
            .load(Ordering::Relaxed);
        signal_context.memory_events_normalized = self
            .signal_context_memory_events_normalized
            .load(Ordering::Relaxed);
        if signal_context.effective_capture.executable_images
            && !self
                .signal_context_executable_image_active
                .load(Ordering::Relaxed)
        {
            interrupted_sources.push(darkaegis_events::MonitoringSource::SignalContext);
            signal_context.effective_capture.executable_images = false;
        }
        signal_context.executable_digests = self.executable_digests.load(Ordering::Relaxed);
        signal_context.digest_omissions = self.digest_omissions();
        signal_context.executable_image_candidates_observed = self
            .signal_context_executable_image_candidates_observed
            .load(Ordering::Relaxed);
        signal_context.executable_images_normalized = self
            .signal_context_executable_images_normalized
            .load(Ordering::Relaxed);
        signal_context.process_access_events_normalized = self
            .signal_context_process_access_events_normalized
            .load(Ordering::Relaxed);
        signal_context.executable_image_enrichment_failures = self
            .signal_context_executable_image_enrichment_failures
            .load(Ordering::Relaxed);
        signal_context.executable_image_queue_events_dropped = self
            .signal_context_executable_image_queue_events_dropped
            .load(Ordering::Relaxed);
        signal_context.kernel_events_dropped = self
            .signal_context_kernel_events_dropped
            .load(Ordering::Relaxed);
        signal_context.attribution_losses = self
            .signal_context_attribution_losses
            .load(Ordering::Relaxed);
        signal_context.signal_correlation_losses = self
            .signal_context_signal_correlation_losses
            .load(Ordering::Relaxed);
        signal_context.events_filtered =
            self.signal_context_events_filtered.load(Ordering::Relaxed);
        signal_context.privilege_events_dropped = self
            .signal_context_privilege_events_dropped
            .load(Ordering::Relaxed);
        signal_context.privilege_correlation_failures = self
            .signal_context_privilege_correlation_failures
            .load(Ordering::Relaxed);
        signal_context.privilege_attribution_losses = self
            .signal_context_privilege_attribution_losses
            .load(Ordering::Relaxed);
        signal_context.memory_events_dropped = self
            .signal_context_memory_events_dropped
            .load(Ordering::Relaxed);
        signal_context.memory_correlation_failures = self
            .signal_context_memory_correlation_failures
            .load(Ordering::Relaxed);
        let mut detection = DetectionStatus {
            alert_schema_version: ALERT_SCHEMA_VERSION,
            behavior_taxonomy_version: BEHAVIOR_TAXONOMY_VERSION,
            behavior_categories: vec![
                BehaviorCategory::Execution,
                BehaviorCategory::ExploitationAndMemoryAbuse,
                BehaviorCategory::Persistence,
                BehaviorCategory::PrivilegeEscalation,
                BehaviorCategory::Impact,
            ],
            risk_scoring_available: true,
            risk_score_model_version: RISK_SCORE_MODEL_VERSION,
            download_to_execute_available: true,
            download_to_execute_active: self.download_to_execute_active
                && filesystem.effective_capture.temporary_execution,
            root_real_uid_transition_available: true,
            root_real_uid_transition_active: self.root_real_uid_transition_active,
            effective_root_transition_available: true,
            effective_root_transition_active: self.effective_root_transition_active,
            executable_memory_fault_available: true,
            executable_memory_fault_active: self.executable_memory_fault_active,
            executable_memory_fault_image_context_active: self
                .executable_memory_fault_image_context_active,
            executable_memory_fault_process_access_context_active: self
                .executable_memory_fault_process_access_context_active,
            executable_memory_fault_network_context_active: self
                .executable_memory_fault_network_context_active,
            executable_memory_fault_privilege_context_active: self
                .executable_memory_fault_privilege_context_active,
            executable_memory_fault_persistence_context_active: self
                .executable_memory_fault_persistence_context_active,
            ..DetectionStatus::default()
        };
        if detection.download_to_execute_active {
            detection.download_to_execute_window_seconds =
                Some(DEFAULT_DOWNLOAD_TO_EXECUTE_WINDOW.as_secs());
            detection.download_to_execute_capacity = Some(DEFAULT_DOWNLOAD_TO_EXECUTE_CAPACITY);
        }
        if self.executable_memory_fault_active {
            detection.executable_memory_fault_window_seconds =
                Some(DEFAULT_EXECUTABLE_MEMORY_FAULT_WINDOW.as_secs());
            detection.executable_memory_fault_capacity =
                Some(DEFAULT_EXECUTABLE_MEMORY_FAULT_CAPACITY);
        }
        if let Some(correlation) = &self.detection_correlation {
            let health = match correlation.lock() {
                Ok(correlation) => correlation.health(),
                Err(poisoned) => poisoned.into_inner().health(),
            };
            detection.tracked_downloaders = health.tracked_downloaders;
            detection.pending_downloads = health.pending_downloads;
            detection.expired_candidates = health.expired_candidates;
            detection.correlation_losses = health.correlation_losses;
            detection.tracked_executable_memory_precursors =
                health.tracked_executable_memory_precursors;
            detection.tracked_recent_fatal_faults = health.tracked_recent_fatal_faults;
            detection.expired_executable_memory_precursors =
                health.expired_executable_memory_precursors;
            detection.expired_recent_fatal_faults = health.expired_recent_fatal_faults;
            detection.executable_memory_fault_correlation_losses =
                health.executable_memory_fault_correlation_losses;
            detection.tracked_executable_image_postures = health.tracked_executable_image_postures;
            detection.expired_executable_image_postures = health.expired_executable_image_postures;
            detection.executable_image_posture_correlation_losses =
                health.executable_image_posture_correlation_losses;
            detection.tracked_process_access_contexts = health.tracked_process_access_contexts;
            detection.expired_process_access_contexts = health.expired_process_access_contexts;
            detection.process_access_context_correlation_losses =
                health.process_access_context_correlation_losses;
            detection.tracked_network_contexts = health.tracked_network_contexts;
            detection.expired_network_contexts = health.expired_network_contexts;
            detection.network_context_correlation_losses =
                health.network_context_correlation_losses;
            detection.tracked_privilege_contexts = health.tracked_privilege_contexts;
            detection.expired_privilege_contexts = health.expired_privilege_contexts;
            detection.privilege_context_correlation_losses =
                health.privilege_context_correlation_losses;
            detection.tracked_persistence_contexts = health.tracked_persistence_contexts;
            detection.expired_persistence_contexts = health.expired_persistence_contexts;
            detection.persistence_context_correlation_losses =
                health.persistence_context_correlation_losses;
        }
        let baseline = self.host_baseline.as_ref().map_or_else(
            || HostBaselineStatus {
                available: true,
                ..HostBaselineStatus::default()
            },
            |baseline| {
                baseline.lock().map_or_else(
                    |_| HostBaselineStatus {
                        available: true,
                        active: true,
                        ..HostBaselineStatus::default()
                    },
                    |baseline| baseline.status(),
                )
            },
        );
        let mut canonical_exec_coverage = self.canonical_exec_coverage.clone();
        if current_exec.graph_missing_fork_observer_active {
            canonical_exec_coverage.missing_fork_observations =
                Some(current_exec.graph_missing_fork_events_observed);
        }
        if canonical_exec_coverage.publisher == CanonicalExecPublisher::ProcessCollector {
            canonical_exec_coverage.generation_unavailable_execs_observed = Some(
                self.generation_unavailable_execs_observed
                    .load(Ordering::Relaxed),
            );
        }
        StatusResponse {
            file_actor: Some({
                let (selected, c) =
                    darkaegis_linux_fanotify::notification_identity::notification_identity_counters(
                    );
                let kernel_counters = self
                    .file_actor_source
                    .as_ref()
                    .and_then(|source| source.counters().ok());
                let configured = self.file_actor_configured;
                darkaegis_protocol::FileActorSourceStatus {
                    configured,
                    active: selected && kernel_counters.is_some(),
                    read_requests: c[0],
                    verified_reads: c[1],
                    refused_reads: c[2],
                    recovered_events: c[3],
                    last_error: if self.file_actor_source.is_some() && kernel_counters.is_none() {
                        Some("file_actor_health_unavailable".into())
                    } else {
                        self.file_actor_error.clone()
                    },
                    kernel_counters,
                }
            }),
            persistence_evidence: persistence_lifecycle::snapshot(&self.persistence_health),
            identity_context: {
                let mut state = self.identity_context.status();
                state.authentication = self.authentication.status();
                state
            },
            interpreter_evidence: self
                .interpreter_health
                .lock()
                .map(|s| s.clone())
                .unwrap_or_else(|poisoned| {
                    let mut health = poisoned.into_inner().clone();
                    health.active = false;
                    health.last_error = Some("interpreter_health_unavailable".into());
                    health
                }),
            event_history: self.event_history.status(),
            process_identity: {
                let kernel_counters = self
                    .task_birth_health
                    .as_ref()
                    .and_then(|r| r.counters().ok());
                let exact = self.task_birth_health.is_some();
                darkaegis_protocol::ProcessIdentitySourceStatus {
                    exact_enabled: exact,
                    generation_domain: if exact {
                        darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
                    } else {
                        darkaegis_events::ProcessGenerationDomain::Legacy
                    },
                    healthy: !exact
                        || kernel_counters.is_some_and(
                            darkaegis_telemetry::linux::task_birth_source::lifecycle_source_clean,
                        ),
                    kernel_counters,
                    reader_counters: darkaegis_linux_fanotify::process_birth_read_counters(),
                }
            },
            protocol_version: PROTOCOL_VERSION,
            agent_version: VERSION.to_owned(),
            state: AgentState::Running,
            pid: std::process::id(),
            uptime_seconds: self.started_at.elapsed().as_secs(),
            config_source: self.config_source.clone(),
            config_file_sha256: self.config_file_sha256.clone(),
            telemetry_modules: self.telemetry_modules.clone(),
            required_sources: self.required_sources.clone(),
            interrupted_sources,
            local_alerts_emitted: alert_counts.emitted,
            local_alerts_suppressed: alert_counts.suppressed,
            alert_rate_limit: self.alerts.rate_limit_status(),
            alert_history: self.alerts.history_status(),
            local_alert_store: self.alerts.local_store_status(),
            ipc_requests_denied: self.ipc_requests_denied.load(Ordering::Relaxed),
            process_events_normalized: self.process_events_normalized.load(Ordering::Relaxed),
            process_exit_events_normalized: self
                .process_exit_events_normalized
                .load(Ordering::Relaxed),
            process_events_dropped: self.process_events_dropped.load(Ordering::Relaxed),
            event_stream_subscribers: self
                .event_sender
                .as_ref()
                .map_or(0, broadcast::Sender::receiver_count),
            detection,
            baseline,
            network,
            filesystem,
            signal_context,
            current_exec,
            canonical_exec_coverage,
            process_arguments: self.process_arguments_status(),
        }
    }

    fn update_current_exec_health(&self, health: ExecSourceCollectorHealth) {
        if let Ok(mut retained) = self.current_exec_health.lock() {
            retained.read_failures = retained.read_failures.max(health.read_failures);
            retained.update_failures = retained.update_failures.max(health.update_failures);
            retained.ring_drops = retained.ring_drops.max(health.ring_drops);
            retained.exit_read_failures =
                retained.exit_read_failures.max(health.exit_read_failures);
            retained.exit_delete_failures = retained
                .exit_delete_failures
                .max(health.exit_delete_failures);
        } else {
            self.current_exec_active.store(false, Ordering::Relaxed);
        }
    }

    fn record_current_exec(&self, is_current: bool, health: ExecSourceCollectorHealth) {
        self.update_current_exec_health(health);
        self.current_exec_events_observed
            .fetch_add(1, Ordering::Relaxed);
        if is_current {
            self.current_exec_current_matches
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.current_exec_stale_or_missing
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn update_graph_bridge_health(&self, health: GraphExecHealth) {
        if let Ok(mut retained) = self.graph_bridge_health.lock() {
            retained.source_read_failures = retained
                .source_read_failures
                .max(health.source_read_failures);
            retained.ring_drops = retained.ring_drops.max(health.ring_drops);
            retained.graph_refusals = retained.graph_refusals.max(health.graph_refusals);
        } else {
            self.graph_bridge_active.store(false, Ordering::Relaxed);
        }
    }

    fn record_graph_ordered_work(&self, gate: &OrderedExecWorkGate) {
        if let Ok(mut status) = self.graph_ordered_work.lock() {
            let counters = gate.counters();
            status.active = !gate.failed();
            status.active_tasks = gate.active_tasks();
            status.retained_boundaries = gate.retained_boundaries();
            status.execs = counters.execs;
            status.exits = counters.exits;
            status.superseded = counters.superseded;
            status.retired = counters.retired;
            status.untracked_exits = counters.untracked_exits;
            status.eligible_completions = counters.eligible_completions;
            status.refused_completions = counters.refused_completions;
            status.failures = counters.failures;
            status.replay_refusals = counters.replay_refusals;
            status.boundary_capacity_failures = counters.boundary_capacity_failures;
            status.stop_reason = gate.stop_reason().map(str::to_owned);
        }
    }

    fn record_denied_request(&self) -> u64 {
        let previous = self
            .ipc_requests_denied
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            })
            .unwrap_or_else(|value| value);
        previous.saturating_add(1)
    }

    fn observe_detection_correlations(&self, event: &Event) -> Result<(), String> {
        let Some(correlation) = &self.detection_correlation else {
            return Ok(());
        };
        let findings = correlation
            .lock()
            .map_err(|_| "detection correlation lock was poisoned".to_owned())?
            .observe(event, Instant::now());
        for finding in findings {
            self.emit_local_finding(finding);
        }
        Ok(())
    }

    fn emit_local_finding(&self, finding: DetectionFinding) {
        self.emit_local_finding_with_context(finding, None);
    }

    fn emit_local_finding_with_context(
        &self,
        finding: DetectionFinding,
        context: Option<darkaegis_events::AlertFileContext>,
    ) {
        let rule_id = finding.rule_id;
        match self
            .alerts
            .emit_detection_with_file_context(finding, context)
        {
            Ok(_) => {}
            Err(error) => error!(
                event = "detection_alert_emit_failed",
                rule_id,
                error = %error,
                "deterministic detection matched but its local alert could not be emitted"
            ),
        }
    }

    fn publish_process_event(
        &self,
        event: Event,
        kernel_dropped_events: u64,
    ) -> Result<(), String> {
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized process event: {error}"))?;
        self.observe_interpreter_canonical(&event);
        let persistence_anchor = if matches!(&event, Event::ProcessExec(_) | Event::ProcessExit(_))
            && self.persistence_runtime.lock().is_ok_and(|r| r.is_some())
        {
            let mut anchor = event.clone();
            if let Event::ProcessExec(exec) = &mut anchor {
                exec.executable.arguments = None;
            }
            Some(anchor)
        } else {
            None
        };
        self.workload.observe(&event);
        let _previous = self
            .process_events_dropped
            .fetch_max(kernel_dropped_events, Ordering::Relaxed);
        let is_exit = matches!(&event, Event::ProcessExit(_));
        let generation_unavailable_exec = matches!(
            &event,
            Event::ProcessExec(exec) if exec.process.start_time_monotonic_ns.is_none()
        );
        let mut parent_execution = None;
        if let Some(graph) = &self.process_graph {
            let mut graph = graph
                .write()
                .map_err(|_| "process graph lock was poisoned".to_owned())?;
            graph.observe(&event);
            if let Event::ProcessExec(process_event) = &event {
                parent_execution = graph.exact_parent_execution(process_event.process);
            }
        }
        let detection_context = DetectionContext {
            process_executable: None,
            parent_execution: parent_execution
                .as_ref()
                .map(|parent| ParentExecutionEvidence {
                    process: parent.process,
                    event_id: &parent.event_id,
                    command: &parent.command,
                }),
        };
        let findings = self.detection.evaluate(&event, detection_context);
        let immediate_high_risk = findings.iter().any(|finding| {
            matches!(
                finding.severity,
                AlertSeverity::High | AlertSeverity::Critical
            )
        });
        for finding in findings {
            self.emit_local_finding(finding);
        }
        let baseline_assessment = match (&self.host_baseline, &event) {
            (Some(baseline), Event::ProcessExec(process_event)) => {
                let parent_command = parent_execution
                    .as_ref()
                    .map(|parent| parent.command.as_str());
                let mut baseline = baseline
                    .lock()
                    .map_err(|_| "host baseline lock was poisoned".to_owned())?;
                let resolved_executable_path = baseline
                    .requires_executable_path()
                    .then(|| resolve_linux_executable_path_for_policy(process_event))
                    .flatten();
                Some(baseline.assess(
                    process_event,
                    parent_command,
                    immediate_high_risk,
                    resolved_executable_path.as_deref(),
                ))
            }
            _ => None,
        };
        self.observe_detection_correlations(&event)?;
        let _previous = self.process_events_normalized.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        if generation_unavailable_exec {
            let _previous = self.generation_unavailable_execs_observed.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |value| Some(value.saturating_add(1)),
            );
        }
        if is_exit {
            let _previous = self.process_exit_events_normalized.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |value| Some(value.saturating_add(1)),
            );
        }
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            // A live stream is best-effort. With no subscribers, or after a
            // subscriber disconnects, the normalized event continues through
            // the daemon without turning that local condition into a failure.
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            if let Some(assessment) = baseline_assessment {
                let _send_result = sender.send(EventStreamRecord::HostBaselineAssessment(
                    Box::new(assessment),
                ));
            }
        }
        if let Some(anchor) = persistence_anchor {
            self.observe_persistence_canonical(&anchor);
        }
        Ok(())
    }

    fn publish_network_event(&self, event: Event) -> Result<(), String> {
        if matches!(event, Event::NetworkFlow(_)) {
            event
                .validate()
                .map_err(|error| format!("refusing invalid normalized TCP flow event: {error}"))?;
            self.identity_context.observe(&event);
            self.event_history.observe(&event);
            if let Some(sender) = &self.event_sender {
                let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            }
            return Ok(());
        }
        let network_event = match &event {
            Event::NetworkConnect(event) => event,
            _ => return Err("network collector returned a non-network event".to_owned()),
        };
        let direction = network_event.direction;
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized network event: {error}"))?;
        self.workload.observe(&event);
        let mut process_command = None;
        if let Some(graph) = &self.process_graph {
            let mut graph = graph
                .write()
                .map_err(|_| "process graph lock was poisoned".to_owned())?;
            graph.observe(&event);
            process_command = graph
                .exact_process_execution(network_event.process)
                .map(|execution| execution.command);
        }
        let baseline_assessment = self
            .host_baseline
            .as_ref()
            .map(|baseline| {
                baseline
                    .lock()
                    .map_err(|_| "host baseline lock was poisoned".to_owned())
                    .map(|mut baseline| {
                        baseline.assess_network(network_event, process_command.as_deref())
                    })
            })
            .transpose()?
            .flatten();
        self.observe_detection_correlations(&event)?;
        let direction_counter = match direction {
            NetworkDirection::Inbound => &self.network_inbound_events_normalized,
            NetworkDirection::Outbound => &self.network_outbound_events_normalized,
        };
        let _previous =
            direction_counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            if let Some(assessment) = baseline_assessment {
                let _send_result = sender.send(EventStreamRecord::HostNetworkBaselineAssessment(
                    Box::new(assessment),
                ));
            }
        }
        Ok(())
    }

    fn update_network_kernel_health(&self, health: NetworkKernelHealth) {
        let _previous = self
            .network_kernel_events_dropped
            .fetch_max(health.events_dropped, Ordering::Relaxed);
        let _previous = self
            .network_kernel_correlation_failures
            .fetch_max(health.correlation_failures, Ordering::Relaxed);
    }

    fn publish_filesystem_event(&self, event: Event) -> Result<(), String> {
        let file_event = match &event {
            Event::FileActivity(event) => event,
            _ => return Err("filesystem collector returned a non-filesystem event".to_owned()),
        };
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized filesystem event: {error}"))?;
        self.workload.observe(&event);
        let mut process_command = None;
        let mut file_context = None;
        let mut findings = self.detection.evaluate(&event, DetectionContext::default());
        if let Some(graph) = &self.process_graph {
            let mut graph = graph
                .write()
                .map_err(|_| "process graph lock was poisoned".to_owned())?;
            graph.observe(&event);
            process_command = graph
                .exact_process_execution(file_event.process)
                .map(|execution| execution.command);
            if !findings.is_empty() {
                file_context = Some(graph.file_alert_context(file_event));
            }
        }
        if !findings.is_empty() && file_context.is_none() {
            file_context = Some(darkaegis_events::AlertFileContext::from_notification(
                file_event,
            ));
        }
        for finding in &mut findings {
            if finding.process_executable.is_none() {
                finding.process_executable = file_context
                    .as_ref()
                    .and_then(|c| c.observed_execution.as_ref())
                    .map(|e| e.command.clone());
            }
        }
        let immediate_high_risk = findings.iter().any(|finding| {
            matches!(
                finding.severity,
                AlertSeverity::High | AlertSeverity::Critical
            )
        });
        for finding in findings {
            self.emit_local_finding_with_context(finding, file_context.clone());
        }
        let baseline_assessment = self
            .host_baseline
            .as_ref()
            .map(|baseline| {
                baseline
                    .lock()
                    .map_err(|_| "host baseline lock was poisoned".to_owned())
                    .map(|mut baseline| {
                        baseline.assess_file_activity(
                            file_event,
                            process_command.as_deref(),
                            immediate_high_risk,
                        )
                    })
            })
            .transpose()?
            .flatten();
        self.observe_detection_correlations(&event)?;
        let _previous = self.filesystem_events_normalized.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            if let Some(assessment) = baseline_assessment {
                let _send_result = sender.send(EventStreamRecord::HostFileBaselineAssessment(
                    Box::new(assessment),
                ));
            }
        }
        Ok(())
    }

    fn update_filesystem_health(&self, health: FilesystemCollectorHealth) {
        let mut details = self
            .filesystem_attribution_details
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (target, value) in details.close.iter_mut().zip(attribution_causes(health)) {
            *target = (*target).max(value);
        }
        drop(details);
        let _previous = self
            .filesystem_kernel_queue_overflows
            .fetch_max(health.kernel_queue_overflows, Ordering::Relaxed);
        let _previous = self
            .filesystem_path_resolution_losses
            .fetch_max(health.path_resolution_losses, Ordering::Relaxed);
        let _previous = self
            .filesystem_attribution_losses
            .fetch_max(health.attribution_losses, Ordering::Relaxed);
        let _previous = self
            .filesystem_events_filtered
            .fetch_max(health.events_filtered, Ordering::Relaxed);
    }

    fn update_input_access_health(&self, h: InputAccessCollectorHealth) {
        if let Ok(mut s) = self.input_access_health.lock() {
            s.events_normalized = h.events_normalized;
            s.events_coalesced = h.events_coalesced;
            s.coalescing_evictions = h.coalescing_evictions;
            s.kernel_queue_overflows = h.kernel_queue_overflows;
            s.path_resolution_losses = h.path_resolution_losses;
            s.attribution_losses = h.attribution_losses;
            s.events_filtered = h.events_filtered;
            s.attribution_loss_causes =
                attribution_description(h.attribution_losses, h.attribution_causes);
        }
    }
    fn publish_identity_context(&self, event: Event) -> Result<(), String> {
        let Event::IdentityContext(context) = &event else {
            return Err("unrelated identity record".into());
        };
        event.validate().map_err(|e| e.to_string())?;
        self.identity_context.retain(context)?;
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _ = sender.send(EventStreamRecord::Event(Box::new(event)));
        }
        Ok(())
    }
    fn publish_persistence_event(&self, event: Event) -> Result<(), String> {
        let Event::FileMutation(mutation) = &event else {
            return Err("unrelated mutation record".into());
        };
        event.validate().map_err(|e| e.to_string())?;
        let context = if let Some(graph) = &self.process_graph {
            graph
                .read()
                .map_err(|_| "process graph lock was poisoned")?
                .rename_alert_context(mutation)
        } else {
            darkaegis_events::AlertFileContext::from_completed_rename(mutation)
        };
        let findings = self.detection.evaluate(
            &event,
            DetectionContext {
                process_executable: context
                    .as_ref()
                    .and_then(|c| c.observed_execution.as_ref())
                    .map(|e| e.command.as_str()),
                ..Default::default()
            },
        );
        for finding in findings {
            self.emit_local_finding_with_context(finding, context.clone());
        }
        self.workload.observe(&event);
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _ = sender.send(EventStreamRecord::Event(Box::new(event)));
        }
        if let Ok(mut h) = self.persistence_health.lock() {
            h.events_normalized = h.events_normalized.saturating_add(1);
        }
        Ok(())
    }
    fn observe_persistence_canonical(&self, event: &Event) {
        if !matches!(event, Event::ProcessExec(_) | Event::ProcessExit(_)) {
            return;
        }
        let result = {
            let Ok(mut lock) = self.persistence_runtime.lock() else {
                return;
            };
            let Some(runtime) = lock.as_mut() else {
                return;
            };
            runtime.canonical(event)
        };
        match result {
            Ok(events) => {
                for event in events {
                    if let Err(reason) = self.publish_persistence_event(event) {
                        self.stop_persistence_source("persistence_publication_stopped");
                        warn!(event="persistence_publication_stopped",%reason);
                        break;
                    }
                }
            }
            Err(reason) => {
                self.stop_persistence_source("persistence_binding_stopped");
                warn!(event="persistence_binding_stopped",%reason);
            }
        }
    }
    fn publish_persistence_candidate(
        &self,
        delivery: persistence_lifecycle::Delivery,
    ) -> Result<(), String> {
        let events = {
            let mut lock = self
                .persistence_runtime
                .lock()
                .map_err(|_| "persistence binding lock")?;
            lock.as_mut()
                .ok_or("persistence runtime unavailable")?
                .candidate_generation(delivery.candidate, delivery.generation)?
        };
        for event in events {
            self.publish_persistence_event(event)?;
        }
        Ok(())
    }
    fn refresh_persistence_health(&self) -> Result<(), String> {
        let (events, pending, unbound, retained, current) = {
            let mut lock = self
                .persistence_runtime
                .lock()
                .map_err(|_| "persistence runtime lock")?;
            let Some(runtime) = lock.as_mut() else {
                return Ok(());
            };
            (
                runtime.maintain()?,
                runtime.pending(),
                runtime.unbound,
                runtime.retained(),
                runtime.guard_current(),
            )
        };
        for event in events {
            self.publish_persistence_event(event)?;
        }
        if let Ok(mut h) = self.persistence_health.lock() {
            h.pending_bindings = pending;
            h.unbound_events = unbound;
            h.retained_proofs = retained;
            h.active &= current.is_ok();
        }
        current
    }
    fn stop_persistence_source(&self, code: &str) {
        let events = self
            .persistence_runtime
            .lock()
            .ok()
            .and_then(|mut r| r.as_mut().map(|r| r.stop().unwrap_or_default()))
            .unwrap_or_default();
        for event in events {
            if let Err(reason) = self.publish_persistence_event(event) {
                warn!(event="persistence_retention_gap",%reason);
            }
        }
        let _ = self.refresh_persistence_health();
        if let Ok(mut h) = self.persistence_health.lock() {
            if h.configured {
                if !h.failure_latched {
                    h.source_failures = h.source_failures.saturating_add(1);
                    h.last_gap = Some(code.into());
                    h.last_error = Some(code.into());
                }
                h.active = false;
                h.waiting_for_scope = false;
                h.failure_latched = true;
                h.retained_proofs = 0;
            }
        }
    }
    fn publish_interpreter_event(&self, event: Event) -> Result<(), String> {
        if !matches!(&event, Event::InterpreterActivity(_)) {
            return Err("unrelated interpreter record".into());
        }
        event.validate().map_err(|e| e.to_string())?;
        // Input alone grants no authority; the scoped workload policy needs a later confirmed write.
        self.workload.observe(&event);
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        self.indicators.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _ = sender.send(EventStreamRecord::Event(Box::new(event)));
        }
        if let Ok(mut health) = self.interpreter_health.lock() {
            health.events_normalized = health.events_normalized.saturating_add(1);
        }
        Ok(())
    }
    fn observe_interpreter_canonical(&self, event: &Event) {
        let result = {
            let Ok(mut lock) = self.interpreter_runtime.lock() else {
                return;
            };
            let Some(runtime) = lock.as_mut() else {
                return;
            };
            runtime.canonical(event)
        };
        match result {
            Ok(events) => {
                for event in events {
                    if let Err(reason) = self.publish_interpreter_event(event) {
                        self.stop_interpreter_source();
                        warn!(event="interpreter_binding_stopped",%reason);
                        break;
                    }
                }
            }
            Err(reason) => {
                self.stop_interpreter_source();
                warn!(event="interpreter_binding_stopped",%reason);
            }
        }
    }
    fn publish_interpreter_candidate(
        &self,
        candidate: darkaegis_telemetry::linux::interpreter_evidence::InterpreterCandidate,
    ) -> Result<(), String> {
        let event = {
            let mut lock = self
                .interpreter_runtime
                .lock()
                .map_err(|_| "interpreter binding lock")?;
            lock.as_mut()
                .ok_or("interpreter binding unavailable")?
                .candidate(candidate)?
        };
        if let Some(event) = event {
            self.publish_interpreter_event(event)?;
        }
        Ok(())
    }
    fn stop_interpreter_source(&self) {
        if let Ok(mut runtime) = self.interpreter_runtime.lock() {
            if let Some(runtime) = runtime.as_mut() {
                runtime.failed = true;
            }
        }
        if let Ok(mut health) = self.interpreter_health.lock() {
            health.active = false;
            health.last_error = Some("interpreter_source_stopped".into());
            health.source_failures = health.source_failures.saturating_add(1);
        }
    }
    fn note_interpreter_source_error(&self, reason: &str) {
        let Some(kind) = reason
            .strip_prefix("interpreter_runtime_changed:")
            .filter(|kind| matches!(*kind, "shell" | "python"))
        else {
            return;
        };
        if let Ok(mut health) = self.interpreter_health.lock() {
            for check in &mut health.runtime_checks {
                if check.kind == kind {
                    check.verified = false;
                    check.error = Some("runtime_image_changed".into());
                    check.observed_sha256 = None;
                }
            }
        }
    }
    fn update_interpreter_health(
        &self,
        h: darkaegis_telemetry::linux::interpreter_evidence::InterpreterCollectorHealth,
    ) -> Result<(), String> {
        let expired = {
            let mut runtime = self
                .interpreter_runtime
                .lock()
                .map_err(|_| "interpreter runtime lock")?;
            let runtime = runtime.as_mut().ok_or("interpreter runtime unavailable")?;
            if runtime.failed {
                return Err("interpreter binding stopped".into());
            }
            runtime.maintain();
            runtime.expired
        };
        if let Ok(mut s) = self.interpreter_health.lock() {
            s.active_processes = h.active_processes;
            s.unqualified_inputs = h.unqualified_inputs;
            s.unavailable_paths = h.unavailable_paths;
            s.source_failures = h.source_failures;
            s.ring_drops = h.ring_drops;
            s.coalesced_reads = h.coalesced_reads;
            s.binding_refusals = expired;
            if expired > 0 {
                s.last_error = Some("interpreter_binding_gap".into());
            }
        }
        Ok(())
    }

    fn update_filesystem_creation_health(
        &self,
        health: FilesystemCollectorHealth,
        previous: &mut FilesystemCollectorHealth,
    ) {
        add_counter_delta(
            &self.filesystem_creation_kernel_queue_overflows,
            health.kernel_queue_overflows,
            previous.kernel_queue_overflows,
        );
        add_counter_delta(
            &self.filesystem_creation_path_resolution_losses,
            health.path_resolution_losses,
            previous.path_resolution_losses,
        );
        add_counter_delta(
            &self.filesystem_creation_attribution_losses,
            health.attribution_losses,
            previous.attribution_losses,
        );
        add_counter_delta(
            &self.filesystem_creation_events_filtered,
            health.events_filtered,
            previous.events_filtered,
        );
        let mut details = self
            .filesystem_attribution_details
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for ((target, current), prior) in details
            .creations
            .iter_mut()
            .zip(attribution_causes(health))
            .zip(attribution_causes(*previous))
        {
            *target = target.saturating_add(current.saturating_sub(prior));
        }
        *previous = health;
    }

    fn update_temporary_execution_health(&self, health: TemporaryExecutionCollectorHealth) {
        self.filesystem_attribution_details
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .temporary = health.filesystem;
        let _previous = self
            .process_events_dropped
            .fetch_max(health.process_events_dropped, Ordering::Relaxed);
        let _previous = self
            .filesystem_temporary_execution_process_events_dropped
            .fetch_max(health.process_events_dropped, Ordering::Relaxed);
        let _previous = self
            .filesystem_temporary_execution_unconfirmed_candidates
            .fetch_max(health.unconfirmed_candidates, Ordering::Relaxed);
        let _previous = self
            .filesystem_temporary_execution_correlation_losses
            .fetch_max(health.correlation_losses, Ordering::Relaxed);
    }

    fn publish_context_process_event(
        &self,
        event: Event,
        health: ProcessFaultCollectorHealth,
    ) -> Result<(), String> {
        self.update_signal_context_health(health);
        if !matches!(&event, Event::ProcessFault(_)) {
            return self.publish_process_event(event, health.kernel_dropped_events);
        }
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized process-fault event: {error}"))?;
        for finding in self.detection.evaluate(&event, DetectionContext::default()) {
            self.emit_local_finding(finding);
        }
        self.observe_detection_correlations(&event)?;
        let graph = self
            .process_graph
            .as_ref()
            .ok_or_else(|| "process graph is unavailable for signal context".to_owned())?
            .write()
            .map_err(|_| "process graph lock was poisoned".to_owned())?;
        let context = {
            let mut graph = graph;
            graph.observe(&event);
            graph
                .contextualize_signal(&event, DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS)
                .ok_or_else(|| "process-fault event did not produce signal context".to_owned())?
        };
        let _previous = self.signal_context_process_faults_normalized.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        let _previous = self.signal_context_contexts_published.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            let _send_result = sender.send(EventStreamRecord::SignalContext(Box::new(context)));
        }
        Ok(())
    }

    fn update_signal_context_health(&self, health: ProcessFaultCollectorHealth) {
        let _previous = self
            .signal_context_kernel_events_dropped
            .fetch_max(health.kernel_dropped_events, Ordering::Relaxed);
        let _previous = self
            .signal_context_attribution_losses
            .fetch_max(health.attribution_losses, Ordering::Relaxed);
        let _previous = self
            .signal_context_signal_correlation_losses
            .fetch_max(health.signal_correlation_losses, Ordering::Relaxed);
        let _previous = self
            .signal_context_events_filtered
            .fetch_max(health.events_filtered, Ordering::Relaxed);
        let _previous = self
            .process_events_dropped
            .fetch_max(health.kernel_dropped_events, Ordering::Relaxed);
    }

    fn publish_memory_context_event(&self, event: Event) -> Result<(), String> {
        let is_memory = matches!(&event, Event::MemoryActivity(_));
        let is_process_access = matches!(&event, Event::ProcessAccess(_));
        if !is_memory && !is_process_access {
            return Err("memory-context collector returned an unsupported event".to_owned());
        }
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized context event: {error}"))?;
        self.observe_detection_correlations(&event)?;
        let graph = self
            .process_graph
            .as_ref()
            .ok_or_else(|| "process graph is unavailable for memory context".to_owned())?;
        let context = {
            let mut graph = graph
                .write()
                .map_err(|_| "process graph lock was poisoned".to_owned())?;
            graph.observe(&event);
            graph
                .contextualize_signal(&event, DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS)
                .ok_or_else(|| "memory/access event did not produce signal context".to_owned())?
        };
        let counter = if is_process_access {
            &self.signal_context_process_access_events_normalized
        } else {
            &self.signal_context_memory_events_normalized
        };
        self.workload.observe(&event);
        let _previous = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1))
        });
        let _previous = self.signal_context_contexts_published.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            // The canonical signal and its exact snapshot are one ordered pair
            // in the broadcast stream; no other publisher runs between sends.
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            let _send_result = sender.send(EventStreamRecord::SignalContext(Box::new(context)));
        }
        Ok(())
    }

    fn memory_context_is_exact(&self, event: &Event) -> Result<bool, String> {
        let context = self
            .process_graph
            .as_ref()
            .ok_or_else(|| "process graph is unavailable for memory context".to_owned())?
            .read()
            .map_err(|_| "process graph lock was poisoned".to_owned())?
            .contextualize_signal(event, DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS)
            .ok_or_else(|| "memory event did not produce signal context".to_owned())?;
        Ok(
            context.subject.availability == ProcessContextAvailability::Available
                && context.target.as_ref().is_none_or(|target| {
                    target.availability == ProcessContextAvailability::Available
                }),
        )
    }

    fn update_memory_health(&self, health: MemoryKernelHealth) {
        let _previous = self
            .signal_context_memory_events_dropped
            .fetch_max(health.events_dropped, Ordering::Relaxed);
        let _previous = self
            .signal_context_memory_correlation_failures
            .fetch_max(health.correlation_failures, Ordering::Relaxed);
    }

    fn record_executable_image_candidate(&self) {
        let _previous = self
            .signal_context_executable_image_candidates_observed
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
    }

    fn record_executable_image_enrichment_failure(&self) {
        let _previous = self
            .signal_context_executable_image_enrichment_failures
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
    }

    fn record_executable_image_queue_drop(&self) {
        let _previous = self
            .signal_context_executable_image_queue_events_dropped
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
    }

    fn publish_executable_image_context_event(&self, event: Event) -> Result<(), String> {
        if !matches!(&event, Event::ExecutableImage(_)) {
            return Err("executable-image inspector returned a non-image event".to_owned());
        }
        event
            .validate()
            .map_err(|error| format!("refusing invalid executable-image event: {error}"))?;
        self.workload.observe(&event);
        self.observe_detection_correlations(&event)?;
        let mut graph = self
            .process_graph
            .as_ref()
            .ok_or_else(|| "process graph is unavailable for image context".to_owned())?
            .write()
            .map_err(|_| "process graph lock was poisoned".to_owned())?;
        graph.observe(&event);
        let context = graph
            .contextualize_signal(&event, DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS)
            .ok_or_else(|| "executable-image event did not produce signal context".to_owned())?;
        drop(graph);
        if event.digest_evidence().is_some() {
            self.executable_digests.fetch_add(1, Ordering::Relaxed);
            self.indicators.observe(&event);
        }
        let _previous = self
            .signal_context_executable_images_normalized
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
        let _previous = self.signal_context_contexts_published.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
            let _send_result = sender.send(EventStreamRecord::SignalContext(Box::new(context)));
        }
        Ok(())
    }

    fn publish_privilege_event(
        &self,
        event: Event,
        health: PrivilegeCollectorHealth,
    ) -> Result<(), String> {
        self.update_privilege_health(health);
        let Event::PrivilegeChange(privilege_event) = &event else {
            return Err("privilege collector returned a non-privilege event".to_owned());
        };
        let process = privilege_event.process;
        event
            .validate()
            .map_err(|error| format!("refusing invalid normalized privilege event: {error}"))?;
        let mut process_execution = None;
        if let Some(graph) = &self.process_graph {
            let mut graph = graph
                .write()
                .map_err(|_| "process graph lock was poisoned".to_owned())?;
            graph.observe(&event);
            process_execution = privilege_event
                .timestamp
                .source_monotonic_ns
                .and_then(|source| graph.exact_process_execution_before(process, source));
        }
        if self.root_real_uid_transition_active || self.effective_root_transition_active {
            let detection_context = DetectionContext {
                process_executable: process_execution
                    .as_ref()
                    .map(|execution| execution.command.as_str()),
                parent_execution: None,
            };
            for finding in self.detection.evaluate(&event, detection_context) {
                self.emit_local_finding(finding);
            }
        }
        self.observe_detection_correlations(&event)?;

        let _previous = self
            .signal_context_privilege_events_normalized
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            });
        self.identity_context.observe(&event);
        self.event_history.observe(&event);
        if let Some(sender) = &self.event_sender {
            let _send_result = sender.send(EventStreamRecord::Event(Box::new(event)));
        }
        Ok(())
    }

    fn update_privilege_health(&self, health: PrivilegeCollectorHealth) {
        let _previous = self
            .signal_context_privilege_events_dropped
            .fetch_max(health.events_dropped, Ordering::Relaxed);
        let _previous = self
            .signal_context_privilege_correlation_failures
            .fetch_max(health.correlation_failures, Ordering::Relaxed);
        let _previous = self
            .signal_context_privilege_attribution_losses
            .fetch_max(health.attribution_losses, Ordering::Relaxed);
    }

    fn subscribe_events(&self) -> Option<broadcast::Receiver<EventStreamRecord>> {
        self.event_sender.as_ref().map(broadcast::Sender::subscribe)
    }

    fn inspect_host_baseline(
        &self,
        dimension: HostBaselineDimension,
        offset: u32,
        limit: u16,
    ) -> Result<HostBaselineInspectionResponse, ErrorResponse> {
        let limit = usize::from(limit);
        if limit == 0 || limit > MAX_HOST_BASELINE_INSPECTION_ENTRIES {
            return Err(ErrorResponse {
                code: "invalid_baseline_page".to_owned(),
                message: format!(
                    "baseline inspection limit must be between 1 and {MAX_HOST_BASELINE_INSPECTION_ENTRIES}"
                ),
            });
        }
        let Some(runtime) = &self.host_baseline else {
            return Err(ErrorResponse {
                code: "baseline_inactive".to_owned(),
                message: "host baseline is not active".to_owned(),
            });
        };
        let runtime = runtime.lock().map_err(|_| ErrorResponse {
            code: "internal_error".to_owned(),
            message: "host baseline is unavailable".to_owned(),
        })?;
        Ok(HostBaselineInspectionResponse {
            protocol_version: PROTOCOL_VERSION,
            inspection: runtime.inspect(dimension, offset as usize, limit),
        })
    }

    fn reset_host_baseline(&self) -> Result<HostBaselineResetResponse, ErrorResponse> {
        let Some(runtime) = &self.host_baseline else {
            return Err(ErrorResponse {
                code: "baseline_inactive".to_owned(),
                message: "host baseline is not active".to_owned(),
            });
        };
        let _persistence_guard =
            self.host_baseline_persistence_write
                .lock()
                .map_err(|_| ErrorResponse {
                    code: "internal_error".to_owned(),
                    message: "host baseline persistence is unavailable".to_owned(),
                })?;
        let mut runtime = runtime.lock().map_err(|_| ErrorResponse {
            code: "internal_error".to_owned(),
            message: "host baseline is unavailable".to_owned(),
        })?;
        let previous_baseline = runtime.baseline.clone();
        let previous_generation = runtime.state_generation;
        let previous_persisted_generation = runtime.persisted_generation;
        let response = runtime.reset();
        if let Some(checkpoint) = runtime.checkpoint() {
            match write_host_baseline_checkpoint(&checkpoint) {
                Ok(()) => runtime.record_checkpoint_success(checkpoint.generation),
                Err(error) => {
                    runtime.baseline = previous_baseline;
                    runtime.state_generation = previous_generation;
                    runtime.persisted_generation = previous_persisted_generation;
                    runtime.record_checkpoint_failure();
                    return Err(ErrorResponse {
                        code: "baseline_persistence_failed".to_owned(),
                        message: error,
                    });
                }
            }
        }
        Ok(response)
    }

    fn start_host_baseline_maintenance(
        &self,
        duration_seconds: u32,
        executable_paths: Vec<String>,
    ) -> Result<HostBaselineMaintenanceResponse, ErrorResponse> {
        let executable_paths = validate_maintenance_request(duration_seconds, executable_paths)?;
        let Some(runtime) = &self.host_baseline else {
            return Err(ErrorResponse {
                code: "baseline_inactive".to_owned(),
                message: "host baseline is not active".to_owned(),
            });
        };
        runtime
            .lock()
            .map_err(|_| ErrorResponse {
                code: "internal_error".to_owned(),
                message: "host baseline is unavailable".to_owned(),
            })?
            .start_maintenance(duration_seconds, executable_paths)
    }

    fn stop_host_baseline_maintenance(
        &self,
    ) -> Result<HostBaselineMaintenanceResponse, ErrorResponse> {
        let Some(runtime) = &self.host_baseline else {
            return Err(ErrorResponse {
                code: "baseline_inactive".to_owned(),
                message: "host baseline is not active".to_owned(),
            });
        };
        runtime
            .lock()
            .map_err(|_| ErrorResponse {
                code: "internal_error".to_owned(),
                message: "host baseline is unavailable".to_owned(),
            })?
            .stop_maintenance()
    }

    fn host_baseline_checkpoint_interval(&self) -> Option<Duration> {
        let runtime = self.host_baseline.as_ref()?;
        match runtime.lock() {
            Ok(runtime) => runtime.checkpoint_interval(),
            Err(poisoned) => poisoned.into_inner().checkpoint_interval(),
        }
    }

    fn persist_host_baseline_checkpoint(&self) -> Result<bool, String> {
        let Some(runtime) = &self.host_baseline else {
            return Ok(false);
        };
        let _persistence_guard = self
            .host_baseline_persistence_write
            .lock()
            .map_err(|_| "host baseline persistence lock was poisoned".to_owned())?;
        let checkpoint = runtime
            .lock()
            .map_err(|_| "host baseline lock was poisoned".to_owned())?
            .checkpoint();
        let Some(checkpoint) = checkpoint else {
            return Ok(false);
        };
        match write_host_baseline_checkpoint(&checkpoint) {
            Ok(()) => {
                runtime
                    .lock()
                    .map_err(|_| "host baseline lock was poisoned".to_owned())?
                    .record_checkpoint_success(checkpoint.generation);
                Ok(true)
            }
            Err(error) => {
                if let Ok(mut runtime) = runtime.lock() {
                    runtime.record_checkpoint_failure();
                }
                Err(error)
            }
        }
    }

    fn process_tree(
        &self,
        requested_pid: Option<u32>,
    ) -> Result<ProcessTreeResponse, ErrorResponse> {
        let Some(graph) = &self.process_graph else {
            return Err(ErrorResponse {
                code: "telemetry_disabled".to_owned(),
                message: "event telemetry is not enabled".to_owned(),
            });
        };
        let graph = graph.read().map_err(|_| ErrorResponse {
            code: "internal_error".to_owned(),
            message: "process graph is unavailable".to_owned(),
        })?;
        let retired = self
            .interpreter_runtime
            .lock()
            .ok()
            .and_then(|r| {
                r.as_ref().map(|r| {
                    requested_pid
                        .map(|pid| r.recent_pid(pid))
                        .unwrap_or_else(|| r.recent(None))
                })
            })
            .unwrap_or_default();
        let mutations = self
            .persistence_runtime
            .lock()
            .ok()
            .and_then(|r| {
                r.as_ref().map(|r| {
                    requested_pid
                        .map(|pid| r.recent_pid(pid))
                        .unwrap_or_else(|| r.recent(None))
                })
            })
            .unwrap_or_default();
        let node_limit = if retired.is_empty() && mutations.is_empty() {
            DEFAULT_MAX_PROCESS_TREE_NODES
        } else {
            darkaegis_protocol::INTERPRETER_TREE_NODE_LIMIT
        };
        let snapshot = match graph.snapshot(requested_pid, node_limit) {
            Ok(snapshot) => snapshot,
            Err(ProcessGraphError::ProcessNotObserved(_))
                if !retired.is_empty() || !mutations.is_empty() =>
            {
                darkaegis_behavior::ProcessGraphSnapshot {
                    retained_nodes: graph.len(),
                    max_retained_nodes: darkaegis_behavior::DEFAULT_MAX_PROCESS_GRAPH_NODES,
                    returned_nodes: 0,
                    truncated: false,
                    roots: vec![],
                }
            }
            Err(error) => return Err(process_query_error(error)),
        };
        let interpreter_activities = self
            .interpreter_runtime
            .lock()
            .ok()
            .and_then(|r| {
                r.as_ref().map(|r| {
                    if requested_pid.is_some() {
                        snapshot
                            .roots
                            .first()
                            .map(|n| {
                                r.recent(Some(ProcessIdentity {
                                    pid: n.pid,
                                    start_time_monotonic_ns: n.start_time_monotonic_ns,
                                    generation_domain: n.generation_domain,
                                }))
                            })
                            .unwrap_or(retired)
                    } else {
                        r.recent(None)
                    }
                })
            })
            .unwrap_or_default();
        let file_mutations = self
            .persistence_runtime
            .lock()
            .ok()
            .and_then(|r| {
                r.as_ref().map(|r| {
                    if requested_pid.is_some() {
                        snapshot
                            .roots
                            .first()
                            .map(|n| {
                                r.recent(Some(ProcessIdentity {
                                    pid: n.pid,
                                    start_time_monotonic_ns: n.start_time_monotonic_ns,
                                    generation_domain: n.generation_domain,
                                }))
                            })
                            .unwrap_or(mutations)
                    } else {
                        r.recent(None)
                    }
                })
            })
            .unwrap_or_default();
        let mut result = ProcessTreeResponse {
            file_mutations,
            interpreter_activities,
            boot_session_id: self.boot_session_id.clone(),
            protocol_version: PROTOCOL_VERSION,
            requested_pid,
            exit_telemetry_available: self.exit_telemetry_available,
            graph: snapshot,
        };
        while serde_json::to_vec(&result).is_ok_and(|bytes| bytes.len() > 60_000) {
            if result.file_mutations.pop().is_none()
                && result.interpreter_activities.pop().is_none()
            {
                break;
            }
        }
        Ok(result)
    }

    fn process_tree_page(
        &self,
        requested_pid: Option<u32>,
        offset: u32,
        limit: u16,
    ) -> Result<ProcessTreePageResponse, ErrorResponse> {
        let limit = usize::from(limit);
        if limit == 0 || limit > MAX_PROCESS_TREE_PAGE_NODES {
            return Err(ErrorResponse {
                code: "invalid_process_tree_page".to_owned(),
                message: format!(
                    "process-tree page limit must be between 1 and {MAX_PROCESS_TREE_PAGE_NODES}"
                ),
            });
        }
        let offset = usize::try_from(offset).map_err(|_| ErrorResponse {
            code: "invalid_process_tree_page".to_owned(),
            message: "process-tree page offset is outside the supported range".to_owned(),
        })?;
        let Some(graph) = &self.process_graph else {
            return Err(ErrorResponse {
                code: "telemetry_disabled".to_owned(),
                message: "event telemetry is not enabled".to_owned(),
            });
        };
        let graph = graph.read().map_err(|_| ErrorResponse {
            code: "internal_error".to_owned(),
            message: "process graph is unavailable".to_owned(),
        })?;
        let page = graph
            .page(requested_pid, offset, limit)
            .map_err(process_query_error)?;
        Ok(ProcessTreePageResponse {
            boot_session_id: self.boot_session_id.clone(),
            protocol_version: PROTOCOL_VERSION,
            requested_pid,
            exit_telemetry_available: self.exit_telemetry_available,
            page,
        })
    }

    fn process_features(
        &self,
        requested_pid: u32,
    ) -> Result<ProcessFeaturesResponse, ErrorResponse> {
        let Some(graph) = &self.process_graph else {
            return Err(ErrorResponse {
                code: "telemetry_disabled".to_owned(),
                message: "event telemetry is not enabled".to_owned(),
            });
        };
        let graph = graph.read().map_err(|_| ErrorResponse {
            code: "internal_error".to_owned(),
            message: "process graph is unavailable".to_owned(),
        })?;
        let context = graph
            .contextualize_retained_process_with_network_evidence(
                requested_pid,
                DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS,
            )
            .map_err(process_query_error)?;
        let (context, network_evidence) = context;
        let executable_evidence = graph.executable_evidence_for_features(context.requested_process);
        let lifetime_evidence = graph.lifetime_evidence_for_features(context.requested_process);
        let executed_children_evidence = if self.process_events_dropped.load(Ordering::Relaxed) == 0
        {
            graph.executed_children_for_features(context.requested_process, 16)
        } else {
            None
        };
        let memory_evidence = if self.signal_context_collector_active.load(Ordering::Relaxed)
            && self.signal_context.effective_capture.memory_activity
        {
            graph.memory_evidence_for_features(context.requested_process)
        } else {
            None
        };
        let access_evidence = if self.signal_context_collector_active.load(Ordering::Relaxed)
            && self.signal_context.effective_capture.process_access
        {
            graph.access_evidence_for_features(context.requested_process)
        } else {
            None
        };
        let fault_evidence = if self.signal_context_collector_active.load(Ordering::Relaxed)
            && self.signal_context.effective_capture.process_faults
        {
            graph.fault_evidence_for_features(context.requested_process)
        } else {
            None
        };
        let memfd_executable_evidence =
            if self.signal_context_collector_active.load(Ordering::Relaxed)
                && self.signal_context.effective_capture.memory_activity
            {
                graph.memfd_executable_evidence_for_features(context.requested_process)
            } else {
                None
            };
        let privilege_target_evidence =
            if self.signal_context_collector_active.load(Ordering::Relaxed)
                && self.signal_context.effective_capture.privilege_changes
            {
                // All feature evidence comes from the same graph read as the subject.
                // This query never falls back to current procfs credentials.
                graph.privilege_target_evidence_for_features(context.requested_process)
            } else {
                None
            };
        drop(graph);
        let network_collection_complete = self.network_collector_active.load(Ordering::Relaxed)
            && self.network.effective_capture.outbound
            && self.network.effective_capture.tcp
            && self.network.effective_capture.udp
            && self.network_kernel_events_dropped.load(Ordering::Relaxed) == 0
            && self
                .network_kernel_correlation_failures
                .load(Ordering::Relaxed)
                == 0
            && self.network_queue_events_dropped.load(Ordering::Relaxed) == 0;
        let (
            parent_child_baseline,
            destination_baseline,
            destination_port_baseline,
            executable_path_baseline,
            execution_user_baseline,
            privilege_target_user_baseline,
        ) = if let (Some(runtime), Some(identity)) =
            (&self.host_baseline, context.identity.as_ref())
        {
            let runtime = runtime.lock().map_err(|_| ErrorResponse {
                code: "internal_error".to_owned(),
                message: "host baseline is unavailable".to_owned(),
            })?;
            let exact_parent = identity.parent.and_then(|parent_identity| {
                context
                    .ancestry
                    .first()
                    .filter(|parent| parent.process == parent_identity)
            });
            let parent_child = if let (Some(parent), Some(child_command)) =
                (exact_parent, identity.command.as_deref())
            {
                if let Some(parent_command) = parent.command.as_deref() {
                    runtime
                        .baseline
                        .parent_child_frequency_for_features(parent_command, child_command)
                        .map(|frequency| ParentChildBaselineMatch {
                            parent_command,
                            child_command,
                            frequency,
                        })
                } else {
                    None
                }
            } else {
                None
            };
            let source = latest_destination_connection_for_features(
                &context,
                network_collection_complete,
                &network_evidence,
            );
            let destination = source.and_then(|source| {
                runtime
                    .baseline
                    .destination_ip_frequency_for_features(source.connection.destination)
                    .map(|frequency| DestinationBaselineMatch {
                        event_id: &source.event_id,
                        destination: source.connection.destination,
                        frequency,
                    })
            });
            let port = source.and_then(|source| {
                runtime
                    .baseline
                    .destination_port_frequency_for_features(
                        source.connection.protocol,
                        source.connection.destination.port,
                    )
                    .map(|frequency| DestinationPortBaselineMatch {
                        event_id: &source.event_id,
                        destination: source.connection.destination,
                        protocol: source.connection.protocol,
                        frequency,
                    })
            });
            let path = executable_path_for_features(
                context.requested_process,
                executable_evidence.as_ref(),
            )
            .and_then(|path| {
                runtime
                    .baseline
                    .executable_path_frequency_for_features(path)
            })
            .and_then(|frequency| {
                executable_evidence
                    .as_ref()
                    .map(|image| ExecutablePathBaselineMatch {
                        event_id: &image.event_id,
                        path: &image.path,
                        frequency,
                    })
            });
            let user = identity.execution_user.as_ref().and_then(|user| {
                runtime
                    .baseline
                    .execution_user_frequency_for_features(&user.user_id)
                    .map(|frequency| ExecutionUserBaselineMatch {
                        process: identity.process,
                        user_id: &user.user_id,
                        frequency,
                    })
            });
            let privilege_target = privilege_target_evidence.as_ref().and_then(|source| {
                runtime
                    .baseline
                    .execution_user_frequency_for_features(&source.target_user_id)
                    .map(|frequency| PrivilegeTargetUserBaselineMatch {
                        event_id: &source.event_id,
                        target_user_id: &source.target_user_id,
                        frequency,
                    })
            });
            (
                parent_child,
                destination,
                port,
                path,
                user,
                privilege_target,
            )
        } else {
            (None, None, None, None, None, None)
        };
        let vector = ProcessFeatureExtractor
            .extract_with_supplement(
                &context,
                self.filesystem_collector_active.load(Ordering::Relaxed),
                network_collection_complete,
                &network_evidence,
                ProcessFeatureSupplement {
                    parent_child_baseline,
                    executable_evidence: executable_evidence.as_ref(),
                    destination_baseline,
                    destination_port_baseline,
                    executable_path_baseline,
                    execution_user_baseline,
                    privilege_target_evidence: privilege_target_evidence.as_ref(),
                    privilege_target_user_baseline,
                    executed_children_evidence: executed_children_evidence.as_ref(),
                    lifetime_evidence: lifetime_evidence.as_ref(),
                    memory_evidence: memory_evidence.as_ref(),
                    access_evidence: access_evidence.as_ref(),
                    fault_evidence: fault_evidence.as_ref(),
                    memfd_executable_evidence: memfd_executable_evidence.as_ref(),
                    deleted_executable_evidence: executable_evidence.as_ref().filter(|_| {
                        self.signal_context_collector_active.load(Ordering::Relaxed)
                            && self
                                .signal_context_executable_image_active
                                .load(Ordering::Relaxed)
                            && self.signal_context.effective_capture.executable_images
                    }),
                },
            )
            .map_err(|error| ErrorResponse {
                code: "feature_extraction_failed".to_owned(),
                message: error.to_string(),
            })?;
        vector.validate().map_err(|error| ErrorResponse {
            code: "feature_validation_failed".to_owned(),
            message: error.to_string(),
        })?;
        Ok(ProcessFeaturesResponse {
            boot_session_id: self.boot_session_id.clone(),
            protocol_version: PROTOCOL_VERSION,
            requested_pid,
            vector,
        })
    }
}

fn process_query_error(error: ProcessGraphError) -> ErrorResponse {
    match error {
        ProcessGraphError::ProcessNotObserved(pid) => ErrorResponse {
            code: "process_not_observed".to_owned(),
            message: format!("process {pid} has not been observed since agent startup"),
        },
        ProcessGraphError::ProcessGenerationUnavailable(pid) => ErrorResponse {
            code: "process_generation_unavailable".to_owned(),
            message: format!("process {pid} has no retained exact generation"),
        },
    }
}

/// Removes only the socket created by this process, even if its path is replaced.
///
/// Device and inode checks prevent shutdown cleanup from unlinking an unrelated
/// file that appeared at the configured path while the daemon was running.
struct SocketGuard {
    path: PathBuf,
    device: u64,
    inode: u64,
    owner_uid: u32,
    armed: bool,
}

struct TelemetryRuntime {
    identity_context: tokio::sync::mpsc::Receiver<Event>,
    interpreter: Option<darkaegis_telemetry::linux::interpreter_evidence::InterpreterCollector>,
    persistence: persistence_lifecycle::Prepared,
    persistence_queue_capacity: usize,
    current_exec: Option<LinuxCurrentExecSource>,
    resolved_exec_observer: Option<LinuxResolvedExecEventSource>,
    process_arguments: Option<LinuxExecArgumentSource>,
    graph_bridge: Option<LinuxGraphExecSource>,
    graph_missing_fork_observer: bool,
    graph_ordered_lifecycle_observer: bool,
    graph_ordered_exit_boundary_capacity: usize,
    graph_ordered_journal_observer: bool,
    graph_ordered_journal_path: PathBuf,
    graph_ordered_journal_batch_records: usize,
    graph_ordered_journal_queue_capacity: usize,
    process: Option<LinuxProcessEventSource>,
    context_process: Option<LinuxContextProcessEventSource>,
    privilege: Option<LinuxPrivilegeEventSource>,
    memory: Option<LinuxMemoryEventSource>,
    executable_images: bool,
    executable_image_queue_capacity: usize,
    network: Option<LinuxNetworkEventSource>,
    network_queue_capacity: usize,
    filesystem: Option<LinuxFilesystemEventSource>,
    input_access: Option<LinuxInputAccessSource>,
    service_unit_creations: Vec<LinuxExecutableCreationSource>,
    temporary_execution: Option<LinuxTemporaryExecutionSource>,
    temporary_execution_successes: Option<broadcast::Sender<(Event, u64)>>,
    filesystem_queue_capacity: usize,
}

enum GraphBridgeInput {
    Exec(GraphExecCoverageRecord),
    Exit(GraphExecExitRecord),
}

impl SocketGuard {
    fn new(path: PathBuf) -> Result<Self, String> {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("failed to inspect new socket {}: {error}", path.display()))?;

        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            owner_uid: metadata.uid(),
            armed: true,
        })
    }

    const fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if !self.armed {
            return Ok(());
        }

        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.armed = false;
                return Ok(());
            }
            Err(error) => {
                return Err(format!(
                    "failed to inspect control socket {} during cleanup: {error}",
                    self.path.display()
                ));
            }
        };

        if !metadata.file_type().is_socket()
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
        {
            return Err(format!(
                "refusing to remove replaced control socket path {}",
                self.path.display()
            ));
        }

        fs::remove_file(&self.path).map_err(|error| {
            format!(
                "failed to remove control socket {}: {error}",
                self.path.display()
            )
        })?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        // Error reporting is handled by explicit cleanup on the normal path. This
        // fallback exists only for partial startup and unwinding paths.
        let _cleanup_result = self.cleanup();
    }
}

pub(crate) async fn run(loaded: LoadedConfig) -> Result<(), String> {
    // Select once before any normalizer, workload anchor or response target
    // can read a generation. A configured-source failure aborts startup; it
    // cannot change the meaning of identities by falling back to procfs.
    let identity_config = &loaded.config.telemetry.process_identity;
    let mut task_birth_source = if identity_config.enabled {
        let source = darkaegis_telemetry::linux::task_birth_source::LinuxTaskBirthSource::load(
            &identity_config.object_path,
            loaded.config.telemetry.signal_context.memory_activity,
        )?;
        source.select_live_reader()?;
        info!(
            event = "process_identity_source_selected",
            generation_domain = "linux_task_birth_monotonic_ns_v1",
            "explicit exact kernel task-birth source selected"
        );
        Some(source)
    } else {
        None
    };
    let socket_path = loaded.config.agent.socket_path.clone();
    prepare_socket_path(&socket_path)?;

    let listener = UnixListener::bind(&socket_path).map_err(|error| {
        format!(
            "failed to bind control socket {}: {error}",
            socket_path.display()
        )
    })?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        format!(
            "failed to set control socket permissions on {}: {error}",
            socket_path.display()
        )
    })?;
    let mut socket_guard = SocketGuard::new(socket_path.clone())?;
    let authorization = ControlAuthorization::owner_only(socket_guard.owner_uid());
    let alerts = AlertEmitter::configured(&loaded.config.alert_history, socket_guard.owner_uid())?;
    #[cfg(feature = "local-alert-sqlite")]
    let mut alerts = alerts;
    if loaded.config.local_alert_store.enabled {
        #[cfg(feature = "local-alert-sqlite")]
        alerts.enable_local_store(&loaded.config.local_alert_store, socket_guard.owner_uid())?;
        #[cfg(not(feature = "local-alert-sqlite"))]
        return Err(
            "local_alert_store.enabled requires an agent built with local-alert-sqlite".to_owned(),
        );
    }

    let process_enabled = loaded.config.telemetry.processes;
    let network_config = loaded.config.telemetry.network.clone();
    let filesystem_config = loaded.config.telemetry.filesystem.clone();
    let signal_context_config = loaded.config.telemetry.signal_context.clone();
    let baseline_config = loaded.config.baseline.clone();
    let network_baseline_enabled = network_config.enrichment.process_destination_baseline;
    let file_baseline_enabled = baseline_config.file_activity;
    let host_baseline = baseline_config
        .enabled
        .then(|| {
            HostBaselineRuntime::configured_with_activity(
                &baseline_config,
                socket_guard.owner_uid(),
                network_baseline_enabled,
                file_baseline_enabled,
            )
        })
        .transpose()?;
    let download_to_execute_active =
        download_to_execute_enabled(process_enabled, &filesystem_config);
    let root_real_uid_transition_active =
        root_real_uid_transition_enabled(process_enabled, &signal_context_config);
    let effective_root_transition_active = root_real_uid_transition_active;
    let executable_memory_fault_active =
        executable_memory_fault_enabled(process_enabled, &signal_context_config);
    let executable_memory_fault_image_context_active =
        executable_memory_fault_active && signal_context_config.executable_images;
    let executable_memory_fault_process_access_context_active =
        executable_memory_fault_active && signal_context_config.process_access;
    let executable_memory_fault_network_context_active =
        executable_memory_fault_active && network_config.enabled && network_config.outbound;
    let executable_memory_fault_privilege_context_active =
        executable_memory_fault_active && signal_context_config.privilege_changes;
    let executable_memory_fault_persistence_context_active = executable_memory_fault_active
        && filesystem_config.enabled
        && (filesystem_config.service_unit_writes
            || filesystem_config.scheduled_task_writes
            || filesystem_config.authorized_keys_writes);
    let any_ebpf_telemetry =
        process_enabled || network_config.enabled || signal_context_config.enabled;
    let any_event_telemetry = any_ebpf_telemetry || filesystem_config.enabled;
    let mut process_telemetry = None;
    let mut context_process_telemetry = None;
    let mut privilege_telemetry = None;
    let mut memory_telemetry = None;
    let mut network_telemetry = None;
    let mut filesystem_telemetry = None;
    let mut input_access_telemetry = None;
    let mut input_access_health = configured_input_access_status(&filesystem_config);
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| e.to_string())?.trim().to_owned();
    let authentication = crate::authentication::Runtime::start(&loaded.source.to_string(), boot.clone());
    let (identity_context, identity_context_receiver) = crate::identity_context::Runtime::start(
        &loaded.config.telemetry.identity_context, boot, authentication.status().enabled,
    )?;
    let interpreter_config = &loaded.config.telemetry.interpreter_evidence;
    let mut interpreter_health = darkaegis_protocol::InterpreterEvidenceStatus {
        configured: interpreter_config.enabled,
        scopes: if interpreter_config.enabled {
            interpreter_config.cgroup_paths.len()
        } else {
            0
        },
        runtimes: if interpreter_config.enabled && interpreter_config.explicit_input_reads {
            usize::from(interpreter_config.shell_executable.is_some())
                + usize::from(interpreter_config.python_executable.is_some())
        } else {
            0
        },
        kernel_script_launches: interpreter_config.enabled
            && interpreter_config.kernel_script_launches,
        explicit_input_reads: interpreter_config.enabled && interpreter_config.explicit_input_reads,
        ..Default::default()
    };
    let incomplete_runtime_approval = match &loaded.source {
        darkaegis_common::config::ConfigSource::File(path) => {
            darkaegis_common::runtime_approval::incomplete_transaction(
                path,
                socket_guard.owner_uid(),
            )
            .unwrap_or(true)
        }
        _ => false,
    };
    let interpreter_collector = if interpreter_config.enabled && incomplete_runtime_approval {
        interpreter_health.last_error = Some("interpreter_approval_incomplete".into());
        None
    } else if interpreter_config.enabled {
        let attachment =
            darkaegis_telemetry::linux::interpreter_evidence::InterpreterCollector::attach_report(
                interpreter_config,
            );
        interpreter_health.runtime_checks = attachment
            .runtime_checks
            .into_iter()
            .map(|check| darkaegis_protocol::InterpreterRuntimeStatus {
                kind: check.kind.into(),
                verified: check.error.is_none(),
                path: check.path.to_str().map(str::to_owned),
                expected_sha256: Some(check.expected_sha256),
                observed_sha256: check.observed_sha256,
                error: check.error,
            })
            .collect();
        match attachment.collector {
            Ok(source) => {
                interpreter_health.active = true;
                if interpreter_health
                    .runtime_checks
                    .iter()
                    .any(|check| !check.verified)
                {
                    interpreter_health.last_error = Some("interpreter_runtime_unapproved".into());
                }
                Some(source)
            }
            Err(reason) => {
                interpreter_health.last_error = Some("interpreter_attach_failed".into());
                warn!(event="interpreter_attach_failed",%reason,"optional interpreter evidence unavailable");
                None
            }
        }
    } else {
        None
    };
    let interpreter_runtime = interpreter_collector.as_ref().map(|source| {
        crate::interpreter_evidence::Runtime::new(
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap_or_default()
                .trim()
                .to_owned(),
            source.scope_ids(),
            source.service_scopes(),
            interpreter_config.process_capacity,
        )
    });
    let persistence_config = &loaded.config.telemetry.persistence_evidence;
    let persistence = persistence_lifecycle::Prepared::new(persistence_config);
    let persistence_health = persistence.health.clone();
    let persistence_runtime = persistence.source.as_ref().map(|source| {
        crate::persistence_evidence::Runtime::new(
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap_or_default()
                .trim()
                .to_owned(),
            source.guard(),
            persistence_config.process_capacity,
        )
    });
    let mut service_unit_creation_telemetry = Vec::new();
    let mut temporary_execution_telemetry = None;
    let mut temporary_execution_successes = None;
    let mut telemetry_links = None;
    let current_exec_telemetry = if loaded.config.telemetry.current_exec.enabled {
        let object_path = &loaded.config.telemetry.current_exec.object_path;
        Some(
            LinuxCurrentExecSource::attach(object_path).map_err(|error| {
                format!(
                    "failed to start current-exec metadata source from {}: {error}",
                    object_path.display()
                )
            })?,
        )
    } else {
        None
    };

    if any_ebpf_telemetry {
        let object_path = &loaded.config.telemetry.process_ebpf_object_path;
        let network_attachment = network_config.enabled.then_some(LinuxNetworkAttachment {
            cgroup_path: &network_config.cgroup_path,
            policy: LinuxNetworkCapturePolicy {
                inbound: network_config.inbound,
                outbound: network_config.outbound,
                tcp: network_config.tcp,
                udp: network_config.udp,
                failed_attempts: network_config.failed_attempts,
                udp_duplicate_window_seconds: network_config.udp_duplicate_window_seconds,
            },
        });
        if signal_context_config.enabled {
            let sources = LinuxSignalContextSources::attach_configured_with_identity(
                object_path,
                network_attachment,
                signal_context_config.process_faults,
                signal_context_config.privilege_changes,
                signal_context_config.memory_activity,
                signal_context_config.process_access,
                task_birth_source
                    .as_mut()
                    .map(|source| (source, identity_config.bpffs_root.as_path())),
            )
            .map_err(|error| {
                format!(
                    "failed to start configured signal-context telemetry from {}: {error}",
                    object_path.display()
                )
            })?;
            let (links, process, network, privilege, memory) = sources.into_configured_parts();
            telemetry_links = Some(links);
            context_process_telemetry = Some(process);
            network_telemetry = network;
            privilege_telemetry = privilege;
            memory_telemetry = memory;
        } else {
            let sources =
                LinuxTelemetrySources::attach(object_path, process_enabled, network_attachment)
                    .map_err(|error| {
                        format!(
                            "failed to start configured telemetry from {}: {error}",
                            object_path.display()
                        )
                    })?;
            let (links, process, network) = sources.into_parts();
            telemetry_links = Some(links);
            process_telemetry = process;
            network_telemetry = network;
        }
    }

    let graph_bridge_telemetry = if loaded.config.telemetry.current_exec.graph_bridge {
        let config = &loaded.config.telemetry.current_exec;
        let links = telemetry_links
            .as_ref()
            .ok_or_else(|| "graph exec bridge requires the main process collector".to_owned())?;
        let mut pin = links.pin_process_graph(&config.graph_bridge_bpffs_root)?;
        let map_id = pin.map_id();
        let source = if config.graph_ordered_lifecycle_observer {
            LinuxGraphExecSource::attach_ordered_lifecycle_observer(
                &config.graph_bridge_object_path,
                pin.path(),
                map_id,
            )
        } else if config.graph_missing_fork_observer {
            LinuxGraphExecSource::attach_missing_fork_observer(
                &config.graph_bridge_object_path,
                pin.path(),
                map_id,
            )
        } else {
            LinuxGraphExecSource::attach(&config.graph_bridge_object_path, pin.path(), map_id)
        }
        .map_err(|error| format!("failed to attach graph exec bridge: {error}"))?;
        pin.cleanup()?;
        info!(
            event = "graph_exec_bridge_attached",
            map_id,
            missing_fork_observer = config.graph_missing_fork_observer,
            ordered_lifecycle_observer = config.graph_ordered_lifecycle_observer,
            "observe-only graph exec bridge attached"
        );
        Some(source)
    } else {
        None
    };

    let process_arguments_telemetry = if loaded.config.telemetry.process_arguments.enabled {
        let config = &loaded.config.telemetry.process_arguments;
        let links = telemetry_links.as_ref().ok_or_else(|| {
            "process argument capture requires the main process collector".to_owned()
        })?;
        let mut pin = links.pin_process_graph(&config.bpffs_root)?;
        let source = LinuxExecArgumentSource::attach(&config.object_path, pin.path(), pin.map_id())
            .map_err(|error| format!("failed to attach opt-in process arguments: {error}"))?;
        pin.cleanup()?;
        info!(
            event = "process_arguments_attached",
            cache_capacity = config.cache_capacity,
            capture_bytes_per_exec = 512,
            "sensitive process argument capture explicitly enabled"
        );
        Some(source)
    } else {
        None
    };

    // This recovers the existing opted-in actor metadata only. A missing or
    // unsupported optional observer preserves original pidfd collection.
    let file_actor_configured = filesystem_config.enabled && task_birth_source.is_some();
    let mut file_actor_error = None;
    let file_actor_source = if file_actor_configured {
        let object = identity_config
            .object_path
            .with_file_name("darkaegis-file-actor.bpf.o");
        if !object.exists() {
            file_actor_error = Some("file_actor_object_missing".into());
            None
        } else if let Some(birth) = task_birth_source.as_ref() {
            match darkaegis_telemetry::linux::notification_identity::LinuxNotificationIdentitySource::load(&object,birth,&identity_config.bpffs_root) {
                Ok(source)=>{
                    darkaegis_linux_fanotify::notification_identity::install_notification_identity(source.clone()).map_err(|e|e.to_string())?;
                    info!(event="file_actor_source_attached","exact original-notification metadata recovery attached; no operation-time or live authority claim");
                    Some(source)
                },
                Err(reason)=>{file_actor_error=Some("file_actor_attach_unavailable".into());warn!(event="file_actor_source_unavailable",%reason,"optional notification recovery unavailable; original pidfd checks continue");None}
            }
        } else {
            None
        }
    } else {
        None
    };

    if filesystem_config.enabled && filesystem_config.input_access {
        match LinuxInputAccessSource::attach(&filesystem_config.input_access_directories) {
            Ok(source) => {
                input_access_telemetry = Some(source);
                input_access_health.active = true;
            }
            Err(reason) => {
                input_access_health.last_error = Some("input_access_attach_failed".into());
                warn!(event="input_access_attach_failed",%reason,"input access unavailable; existing detection continues");
            }
        }
    }
    if filesystem_close_write_enabled(&filesystem_config) {
        filesystem_telemetry = Some(
            LinuxFilesystemEventSource::attach_policy(filesystem_policy(&filesystem_config))
                .map_err(|error| {
                    format!("failed to start configured filesystem telemetry: {error}")
                })?,
        );
    }
    if filesystem_config.enabled && filesystem_config.service_unit_writes {
        let roots = service_unit_creation_roots()?;
        if roots.is_empty() {
            return Err(
                "service-unit collection is enabled but no systemd unit directory exists"
                    .to_owned(),
            );
        }
        for root in roots {
            service_unit_creation_telemetry.push(
                LinuxExecutableCreationSource::attach_service_unit_directory(&root).map_err(
                    |error| {
                        format!(
                            "failed to start service-unit creation telemetry for {}: {error}",
                            root.display()
                        )
                    },
                )?,
            );
        }
    }
    if filesystem_config.enabled && filesystem_config.temporary_file_execution {
        let source = if darkaegis_linux_fanotify::exact_process_birth_enabled() {
            let (sender, receiver) = broadcast::channel(filesystem_config.queue_capacity);
            temporary_execution_successes = Some(sender);
            LinuxTemporaryExecutionSource::attach_shared(temporary_execution_roots(), receiver)
        } else {
            LinuxTemporaryExecutionSource::attach(
                &loaded.config.telemetry.process_ebpf_object_path,
                temporary_execution_roots(),
            )
        };
        temporary_execution_telemetry = Some(source.map_err(|error| {
            format!("failed to start configured temporary-execution telemetry: {error}")
        })?);
    }

    if process_enabled {
        let object_path = &loaded.config.telemetry.process_ebpf_object_path;
        info!(
            event = "process_telemetry_attached",
            object_path = %object_path.display(),
            "process telemetry attached"
        );
    }
    if network_config.enabled {
        info!(
            event = "network_telemetry_attached",
            object_path = %loaded.config.telemetry.process_ebpf_object_path.display(),
            cgroup_path = %network_config.cgroup_path.display(),
            inbound = network_config.inbound,
            outbound = network_config.outbound,
            tcp = network_config.tcp,
            udp = network_config.udp,
            failed_attempts = network_config.failed_attempts,
            queue_capacity = network_config.queue_capacity,
            udp_duplicate_window_seconds = network_config.udp_duplicate_window_seconds,
            "network telemetry attached"
        );
    }
    if signal_context_config.enabled {
        info!(
            event = "signal_context_telemetry_attached",
            object_path = %loaded.config.telemetry.process_ebpf_object_path.display(),
            process_faults = signal_context_config.process_faults,
            privilege_changes = signal_context_config.privilege_changes,
            memory_activity = signal_context_config.memory_activity,
            executable_images = signal_context_config.executable_images,
            process_access = signal_context_config.process_access,
            executable_image_queue_capacity = signal_context_config.executable_image_queue_capacity,
            max_ancestors = DEFAULT_MAX_SIGNAL_CONTEXT_ANCESTORS,
            "signal-context telemetry attached"
        );
    }
    if filesystem_config.enabled {
        info!(
            event = "filesystem_telemetry_attached",
            system_configuration_writes = filesystem_config.system_configuration_writes,
            service_unit_writes = filesystem_config.service_unit_writes,
            service_unit_creation_sources = service_unit_creation_telemetry.len(),
            scheduled_task_writes = filesystem_config.scheduled_task_writes,
            ssh_configuration_writes = filesystem_config.ssh_configuration_writes,
            authorized_keys_writes = filesystem_config.authorized_keys_writes,
            sudoers_writes = filesystem_config.sudoers_writes,
            shell_startup_writes = filesystem_config.shell_startup_writes,
            privileged_binary_writes = filesystem_config.privileged_binary_writes,
            temporary_execution = filesystem_config.temporary_file_execution,
            additional_watch_paths = filesystem_config.additional_watch_paths.len(),
            queue_capacity = filesystem_config.queue_capacity,
            "filesystem telemetry attached"
        );
    }
    if process_enabled || filesystem_config.enabled || root_real_uid_transition_active {
        let mut rules = Vec::new();
        if process_enabled {
            rules.push("web_server_shell");
            rules.push("root_web_server_shell");
        }
        if signal_context_config.enabled && signal_context_config.process_faults {
            rules.push("unmapped_address_fault");
            rules.push("protection_fault");
        }
        if filesystem_close_write_enabled(&filesystem_config) {
            rules.extend([
                "systemd_service_write",
                "authorized_keys_write",
                "cron_write",
            ]);
        }
        if filesystem_config.enabled && filesystem_config.service_unit_writes {
            rules.push("systemd_service_created");
        }
        if filesystem_config.enabled && filesystem_config.temporary_file_execution {
            rules.push("temporary_path_execution");
        }
        if download_to_execute_active {
            rules.push("download_to_execute");
        }
        if root_real_uid_transition_active {
            rules.push("root_real_uid_transition");
        }
        if effective_root_transition_active {
            rules.push("effective_root_transition");
        }
        if executable_memory_fault_active {
            rules.push("executable_memory_fault");
        }
        let rules = rules.join(",");
        info!(
            event = "deterministic_detection_attached",
            source = "canonical_events",
            rules = %rules,
            local_only = true,
            "Rust-native deterministic rules attached"
        );
    }
    if baseline_config.enabled {
        let persistence_loaded = host_baseline
            .as_ref()
            .and_then(|baseline| baseline.persistence.as_ref())
            .is_some_and(|persistence| persistence.loaded);
        info!(
            event = "host_baseline_attached",
            local_only = true,
            persistent = baseline_config.state_path.is_some(),
            persistence_loaded,
            checkpoint_interval_seconds = baseline_config.checkpoint_interval_seconds,
            auto_seal = baseline_config.auto_seal,
            max_entries_per_dimension = baseline_config.max_entries_per_dimension,
            max_key_bytes = baseline_config.max_key_bytes,
            minimum_learning_observations = baseline_config.minimum_learning_observations,
            minimum_process_commands = baseline_config.minimum_process_commands,
            common_observation_threshold = baseline_config.common_observation_threshold,
            network_activity = network_baseline_enabled,
            file_activity = file_baseline_enabled,
            excluded_process_commands = baseline_config.excluded_process_commands.len(),
            excluded_executable_paths = baseline_config.excluded_executable_paths.len(),
            "host-local behavior baseline attached"
        );
    }
    let event_sender = any_event_telemetry.then(|| {
        let (sender, _initial_receiver) =
            broadcast::channel(loaded.config.telemetry.event_stream_capacity);
        sender
    });

    let canonical_process_source_attached =
        process_telemetry.is_some() || context_process_telemetry.is_some();
    let canonical_exec_coverage = if canonical_process_source_attached {
        CanonicalExecCoverageStatus {
            publisher: CanonicalExecPublisher::ProcessCollector,
            scope: CanonicalExecCoverageScope::CurrentAttachmentOnly,
            coverage_not_before_unix_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|duration| u64::try_from(duration.as_millis()).ok()),
            prior_history_gap_unproven: true,
            exact_file_proof_published: false,
            missing_fork_observations: None,
            generation_unavailable_execs_observed: Some(0),
            memfd_exec_provenance_verified: false,
        }
    } else {
        CanonicalExecCoverageStatus::default()
    };
    let protection = Arc::new(ProtectionController::new(
        &loaded.config.prevention.execution,
        socket_guard.owner_uid(),
        identity_context.denial_identity.clone(),
    )?);
    let status = Arc::new(RuntimeStatus {
        file_write: crate::file_write::Guard::new(
            &loaded.config.prevention.file_write,
            &loaded.config.agent.process_response_state_path,
            &loaded.config.agent.socket_path,
            socket_guard.owner_uid(),
        ),
        file_actor_source,
        file_actor_error,
        file_actor_configured,
        network_isolation: darkaegis_response::network_isolation::NetworkIsolator::new(
            &loaded.config.prevention.network_isolation,
            socket_guard.owner_uid(),
        ),
        indicators: indicators::Index::new(&loaded.config.event_history, socket_guard.owner_uid()),
        event_history: crate::event_history::History::open(
            &loaded.config.event_history,
            socket_guard.owner_uid(),
        )?,
        boot_session_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|e| format!("cannot read agent boot identity: {e}"))?
            .trim()
            .to_owned(),
        task_birth_health: task_birth_source.as_ref().map(|s| s.health_reader()),
        workload: workload::catalog::WorkloadCatalog::new(
            &loaded.config,
            socket_guard.owner_uid(),
        )?,
        process_responder: Arc::new(
            darkaegis_response::process::ProcessResponder::new(
                loaded.config.agent.process_termination_enabled,
                loaded.config.agent.process_response_state_path.clone(),
                socket_guard.owner_uid(),
            )
            .with_force_termination(loaded.config.agent.process_force_termination_enabled),
        ),
        protection: Arc::clone(&protection),
        started_at: Instant::now(),
        config_source: loaded.source.to_string(),
        config_file_sha256: loaded.file_sha256.clone(),
        required_sources: loaded.config.telemetry.required_sources.clone(),
        telemetry_modules: loaded
            .config
            .telemetry
            .enabled_modules()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        canonical_exec_coverage,
        alerts,
        detection: DetectionEngine,
        detection_correlation: (download_to_execute_active || executable_memory_fault_active).then(
            || {
                Mutex::new(DetectionCorrelator::with_features(
                    download_to_execute_active,
                    executable_memory_fault_active,
                    executable_memory_fault_image_context_active,
                    executable_memory_fault_process_access_context_active,
                    executable_memory_fault_network_context_active,
                    executable_memory_fault_privilege_context_active,
                    executable_memory_fault_persistence_context_active,
                ))
            },
        ),
        host_baseline: host_baseline.map(Mutex::new),
        host_baseline_persistence_write: Mutex::new(()),
        download_to_execute_active,
        root_real_uid_transition_active,
        effective_root_transition_active,
        executable_memory_fault_active,
        executable_memory_fault_image_context_active,
        executable_memory_fault_process_access_context_active,
        executable_memory_fault_network_context_active,
        executable_memory_fault_privilege_context_active,
        executable_memory_fault_persistence_context_active,
        authorization,
        ipc_requests_denied: AtomicU64::new(0),
        event_sender,
        process_events_normalized: AtomicU64::new(0),
        process_exit_events_normalized: AtomicU64::new(0),
        process_events_dropped: AtomicU64::new(0),
        generation_unavailable_execs_observed: AtomicU64::new(0),
        process_graph: any_event_telemetry.then(|| {
            let mut graph = ProcessGraph::default();
            graph.retain_recent_file_executions(filesystem_config.enabled);
            RwLock::new(graph)
        }),
        process_arguments: Mutex::new(ProcessArgumentCache::new(
            if loaded.config.telemetry.process_arguments.enabled {
                loaded.config.telemetry.process_arguments.cache_capacity
            } else {
                0
            },
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|e| format!("cannot read argument cache boot identity: {e}"))?
                .trim()
                .to_owned(),
        )),
        process_arguments_active: AtomicBool::new(process_arguments_telemetry.is_some()),
        process_arguments_observed: AtomicU64::new(0),
        process_arguments_health: Mutex::new(ExecArgumentHealth::default()),
        process_arguments_decode_failures: AtomicU64::new(0),
        exit_telemetry_available: process_enabled,
        network: configured_network_status(&network_config),
        network_collector_active: AtomicBool::new(network_config.enabled),
        network_inbound_events_normalized: AtomicU64::new(0),
        network_outbound_events_normalized: AtomicU64::new(0),
        network_kernel_events_dropped: AtomicU64::new(0),
        network_kernel_correlation_failures: AtomicU64::new(0),
        network_queue_events_dropped: AtomicU64::new(0),
        filesystem: configured_filesystem_status(&filesystem_config),
        input_access_health: Mutex::new(input_access_health),
        identity_context,
        authentication,
        interpreter_health: Mutex::new(interpreter_health),
        interpreter_runtime: Mutex::new(interpreter_runtime),
        persistence_runtime: Mutex::new(persistence_runtime),
        persistence_health: Mutex::new(persistence_health),
        persistence_process_capacity: persistence_config.process_capacity,
        stopped_file_workers: AtomicU64::new(0),
        filesystem_collector_active: AtomicBool::new(
            filesystem_telemetry.is_some()
                || !service_unit_creation_telemetry.is_empty()
                || temporary_execution_telemetry.is_some(),
        ),
        filesystem_events_normalized: AtomicU64::new(0),
        filesystem_kernel_queue_overflows: AtomicU64::new(0),
        filesystem_path_resolution_losses: AtomicU64::new(0),
        filesystem_attribution_losses: AtomicU64::new(0),
        filesystem_attribution_details: Mutex::new(FilesystemAttributionDetails::default()),
        filesystem_events_filtered: AtomicU64::new(0),
        filesystem_creation_kernel_queue_overflows: AtomicU64::new(0),
        filesystem_creation_path_resolution_losses: AtomicU64::new(0),
        filesystem_creation_attribution_losses: AtomicU64::new(0),
        filesystem_creation_events_filtered: AtomicU64::new(0),
        filesystem_queue_events_dropped: AtomicU64::new(0),
        filesystem_temporary_execution_process_events_dropped: AtomicU64::new(0),
        filesystem_temporary_execution_unconfirmed_candidates: AtomicU64::new(0),
        filesystem_temporary_execution_correlation_losses: AtomicU64::new(0),
        signal_context: configured_signal_context_status(&signal_context_config),
        executable_digests: AtomicU64::new(0),
        signal_context_collector_active: AtomicBool::new(signal_context_config.enabled),
        signal_context_process_faults_normalized: AtomicU64::new(0),
        signal_context_contexts_published: AtomicU64::new(0),
        signal_context_privilege_events_normalized: AtomicU64::new(0),
        signal_context_memory_events_normalized: AtomicU64::new(0),
        signal_context_executable_image_active: AtomicBool::new(
            signal_context_config.enabled && signal_context_config.executable_images,
        ),
        signal_context_executable_image_candidates_observed: AtomicU64::new(0),
        signal_context_executable_images_normalized: AtomicU64::new(0),
        signal_context_executable_image_enrichment_failures: AtomicU64::new(0),
        signal_context_executable_image_queue_events_dropped: AtomicU64::new(0),
        signal_context_process_access_events_normalized: AtomicU64::new(0),
        signal_context_kernel_events_dropped: AtomicU64::new(0),
        signal_context_attribution_losses: AtomicU64::new(0),
        signal_context_signal_correlation_losses: AtomicU64::new(0),
        signal_context_events_filtered: AtomicU64::new(0),
        signal_context_privilege_events_dropped: AtomicU64::new(0),
        signal_context_privilege_correlation_failures: AtomicU64::new(0),
        signal_context_privilege_attribution_losses: AtomicU64::new(0),
        signal_context_memory_events_dropped: AtomicU64::new(0),
        signal_context_memory_correlation_failures: AtomicU64::new(0),
        current_exec: CurrentExecStatus {
            collector_available: true,
            state_capacity: current_exec_telemetry.as_ref().map(|_| 4_096),
            graph_bridge_available: true,
            graph_missing_fork_observer_active: graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_missing_fork_observer,
            graph_ordered_lifecycle_observer_active: graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_lifecycle_observer,
            ..CurrentExecStatus::default()
        },
        current_exec_active: AtomicBool::new(current_exec_telemetry.is_some()),
        current_exec_events_observed: AtomicU64::new(0),
        current_exec_current_matches: AtomicU64::new(0),
        current_exec_stale_or_missing: AtomicU64::new(0),
        current_exec_health: Mutex::new(ExecSourceCollectorHealth::default()),
        graph_bridge_active: AtomicBool::new(graph_bridge_telemetry.is_some()),
        graph_bridge_events_observed: AtomicU64::new(0),
        graph_bridge_current_matches: AtomicU64::new(0),
        graph_bridge_stale_or_missing: AtomicU64::new(0),
        graph_bridge_inspection_refusals: AtomicU64::new(0),
        graph_bridge_candidates_normalized: AtomicU64::new(0),
        graph_bridge_candidate_refusals: AtomicU64::new(0),
        graph_missing_fork_events_observed: AtomicU64::new(0),
        graph_missing_fork_candidates_normalized: AtomicU64::new(0),
        graph_missing_fork_kernel_observed: AtomicU64::new(0),
        graph_ordered_lifecycle_exits_observed: AtomicU64::new(0),
        graph_ordered_work: Mutex::new(GraphOrderedWorkStatus {
            active: graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_lifecycle_observer,
            capacity: (graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_lifecycle_observer)
                .then_some(GRAPH_ORDERED_WORK_CAPACITY),
            boundary_capacity: (graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_lifecycle_observer)
                .then_some(
                    loaded
                        .config
                        .telemetry
                        .current_exec
                        .graph_ordered_exit_boundary_capacity,
                ),
            ..GraphOrderedWorkStatus::default()
        }),
        graph_ordered_journal: Mutex::new(GraphOrderedJournalStatus {
            active: graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_journal_observer,
            continuity_status: if graph_bridge_telemetry.is_some()
                && loaded
                    .config
                    .telemetry
                    .current_exec
                    .graph_ordered_journal_observer
            {
                GraphJournalContinuityStatus::AttachmentGapUnproven
            } else {
                GraphJournalContinuityStatus::Inactive
            },
            canonical_replay_eligible: false,
            queue_capacity: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_observer
                .then_some(
                    loaded
                        .config
                        .telemetry
                        .current_exec
                        .graph_ordered_journal_queue_capacity,
                ),
            batch_records: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_observer
                .then_some(
                    loaded
                        .config
                        .telemetry
                        .current_exec
                        .graph_ordered_journal_batch_records,
                ),
            ..GraphOrderedJournalStatus::default()
        }),
        graph_bridge_health: Mutex::new(GraphExecHealth::default()),
    });
    let weak = Arc::downgrade(&status);
    status
        .file_write
        .start(status.boot_session_id.clone(), move |finding| {
            let Some(runtime) = weak.upgrade() else {
                return false;
            };
            if let Err(error) = runtime
                .alerts
                .emit_detection_with_file_context(finding, None)
            {
                tracing::warn!(%error, "file-write finding unavailable");
                return false;
            }
            true
        });
    let max_request_bytes = loaded.config.agent.max_ipc_request_bytes;

    let resolved_exec_observer = if loaded.config.telemetry.resolved_exec_observer.enabled {
        let object_path = &loaded.config.telemetry.resolved_exec_observer.object_path;
        let source = LinuxResolvedExecEventSource::attach(object_path).map_err(|error| {
            format!(
                "failed to start observe-only resolved-exec source from {}: {error}",
                object_path.display()
            )
        })?;
        info!(
            event = "resolved_exec_observer_attached",
            observe_only = true,
            object_path = %object_path.display(),
            "resolved-exec source attached without canonical publication"
        );
        Some(source)
    } else {
        None
    };

    status.workload.start(Arc::downgrade(&status));

    info!(
        event = "agent_start",
        version = VERSION,
        config_source = %loaded.source,
        socket_path = %socket_path.display(),
        control_owner_uid = status.authorization.owner_uid(),
        control_socket_mode = "0600",
        telemetry_modules = ?status.telemetry_modules,
        "DarkAegis agent started"
    );

    let serve_result = serve(
        listener,
        status,
        max_request_bytes,
        TelemetryRuntime {
            identity_context: identity_context_receiver,
            interpreter: interpreter_collector,
            persistence,
            persistence_queue_capacity: persistence_config.queue_capacity,
            current_exec: current_exec_telemetry,
            resolved_exec_observer,
            process_arguments: process_arguments_telemetry,
            graph_bridge: graph_bridge_telemetry,
            graph_missing_fork_observer: loaded
                .config
                .telemetry
                .current_exec
                .graph_missing_fork_observer,
            graph_ordered_lifecycle_observer: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_lifecycle_observer,
            graph_ordered_exit_boundary_capacity: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_exit_boundary_capacity,
            graph_ordered_journal_observer: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_observer,
            graph_ordered_journal_path: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_path
                .clone(),
            graph_ordered_journal_batch_records: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_batch_records,
            graph_ordered_journal_queue_capacity: loaded
                .config
                .telemetry
                .current_exec
                .graph_ordered_journal_queue_capacity,
            process: process_telemetry,
            context_process: context_process_telemetry,
            privilege: privilege_telemetry,
            memory: memory_telemetry,
            executable_images: signal_context_config.enabled
                && signal_context_config.executable_images,
            executable_image_queue_capacity: signal_context_config.executable_image_queue_capacity,
            network: network_telemetry,
            network_queue_capacity: network_config.queue_capacity,
            filesystem: filesystem_telemetry,
            input_access: input_access_telemetry,
            service_unit_creations: service_unit_creation_telemetry,
            temporary_execution: temporary_execution_telemetry,
            temporary_execution_successes,
            filesystem_queue_capacity: filesystem_config.queue_capacity,
        },
    )
    .await;
    protection.stop()?;
    let signal_name = serve_result?;
    info!(
        event = "shutdown_signal",
        signal = signal_name,
        "shutdown requested"
    );

    socket_guard.cleanup()?;
    drop(telemetry_links);
    info!(event = "agent_stop", "DarkAegis agent stopped cleanly");
    Ok(())
}

fn configured_network_status(config: &NetworkTelemetryConfig) -> NetworkTelemetryStatus {
    let effective_tcp = config.enabled && config.tcp;
    let effective_udp = config.enabled && config.outbound && config.udp;
    NetworkTelemetryStatus {
        collector_available: true,
        collector_active: false,
        capabilities: NetworkCaptureCapabilities {
            inbound: true,
            outbound: true,
            tcp: true,
            udp: true,
            failed_attempts: true,
        },
        effective_capture: NetworkCaptureStatus {
            inbound: config.enabled && config.inbound && config.tcp,
            outbound: config.enabled && config.outbound && (config.tcp || config.udp),
            tcp: effective_tcp,
            udp: effective_udp,
            failed_attempts: config.enabled
                && config.outbound
                && config.tcp
                && config.failed_attempts,
        },
        active_enrichments: NetworkEnrichmentStatus {
            process_destination_baseline: config.enabled
                && config.outbound
                && config.enrichment.process_destination_baseline,
            ..NetworkEnrichmentStatus::default()
        },
        external_lookups_active: false,
        queue_capacity: config.enabled.then_some(config.queue_capacity),
        udp_duplicate_window_seconds: effective_udp.then_some(config.udp_duplicate_window_seconds),
        events_normalized: 0,
        inbound_events_normalized: 0,
        outbound_events_normalized: 0,
        kernel_events_dropped: 0,
        kernel_correlation_failures: 0,
        queue_events_dropped: 0,
    }
}

fn filesystem_policy(config: &FilesystemTelemetryConfig) -> LinuxFilesystemCapturePolicy {
    LinuxFilesystemCapturePolicy {
        system_configuration: config.system_configuration_writes,
        service_units: config.service_unit_writes,
        scheduled_tasks: config.scheduled_task_writes,
        ssh_configuration: config.ssh_configuration_writes,
        authorized_keys: config.authorized_keys_writes,
        sudoers: config.sudoers_writes,
        shell_startup: config.shell_startup_writes,
        privileged_binaries: config.privileged_binary_writes,
        additional_roots: config.additional_watch_paths.clone(),
    }
}

fn filesystem_close_write_enabled(config: &FilesystemTelemetryConfig) -> bool {
    config.enabled
        && (config.system_configuration_writes
            || config.service_unit_writes
            || config.scheduled_task_writes
            || config.ssh_configuration_writes
            || config.authorized_keys_writes
            || config.sudoers_writes
            || config.shell_startup_writes
            || config.privileged_binary_writes
            || !config.additional_watch_paths.is_empty())
}

fn download_to_execute_enabled(process_enabled: bool, config: &FilesystemTelemetryConfig) -> bool {
    process_enabled
        && config.enabled
        && config.temporary_file_execution
        && config.additional_watch_paths.iter().any(|watch_root| {
            temporary_execution_roots().iter().any(|temporary_root| {
                watch_root.starts_with(temporary_root) || temporary_root.starts_with(watch_root)
            })
        })
}

fn root_real_uid_transition_enabled(
    process_enabled: bool,
    config: &SignalContextTelemetryConfig,
) -> bool {
    process_enabled && config.enabled && config.privilege_changes
}

fn executable_memory_fault_enabled(
    process_enabled: bool,
    config: &SignalContextTelemetryConfig,
) -> bool {
    process_enabled && config.enabled && config.process_faults && config.memory_activity
}

fn temporary_execution_roots() -> Vec<PathBuf> {
    ["/tmp", "/var/tmp", "/dev/shm"]
        .into_iter()
        .map(PathBuf::from)
        .collect()
}

fn service_unit_creation_roots() -> Result<Vec<PathBuf>, String> {
    let mut roots = [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ]
    .into_iter()
    .map(PathBuf::from)
    .filter(|path| path.is_dir())
    .map(|path| {
        path.canonicalize().map_err(|error| {
            format!(
                "failed to canonicalize systemd unit directory {}: {error}",
                path.display()
            )
        })
    })
    .collect::<Result<Vec<_>, _>>()?;
    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn configured_input_access_status(
    config: &FilesystemTelemetryConfig,
) -> darkaegis_protocol::InputAccessTelemetryStatus {
    darkaegis_protocol::InputAccessTelemetryStatus {
        configured: config.enabled && config.input_access,
        directories: if config.enabled && config.input_access {
            config.input_access_directories.len()
        } else {
            0
        },
        coalesce_window_seconds: 30,
        ..Default::default()
    }
}
// Each worker runs once per agent lifetime. Failure of one must not be
// concealed by the continued operation of a different file source.
const FILE_WRITES_STOPPED: u64 = 1;
const UNIT_CREATION_STOPPED: u64 = 2;
const TEMPORARY_EXECUTION_STOPPED: u64 = 4;

fn clear_stopped_file_scopes(capture: &mut FilesystemCaptureStatus, stopped: u64) {
    if stopped & FILE_WRITES_STOPPED != 0 {
        *capture = FilesystemCaptureStatus {
            service_unit_creation: capture.service_unit_creation,
            temporary_execution: capture.temporary_execution,
            ..Default::default()
        };
    }
    if stopped & UNIT_CREATION_STOPPED != 0 {
        capture.service_unit_creation = false;
    }
    if stopped & TEMPORARY_EXECUTION_STOPPED != 0 {
        capture.temporary_execution = false;
    }
}

fn configured_filesystem_status(config: &FilesystemTelemetryConfig) -> FilesystemTelemetryStatus {
    FilesystemTelemetryStatus {
        attribution_loss_causes: Default::default(),
        collector_available: true,
        collector_active: false,
        input_access: configured_input_access_status(config),
        capabilities: FilesystemCaptureCapabilities {
            close_write: true,
            service_unit_creation: true,
            executable_creation: false,
            executable_permission_change: false,
            temporary_execution: true,
            rename: false,
            deletion: false,
        },
        effective_capture: FilesystemCaptureStatus {
            system_configuration_writes: config.enabled && config.system_configuration_writes,
            service_unit_writes: config.enabled && config.service_unit_writes,
            service_unit_creation: config.enabled && config.service_unit_writes,
            scheduled_task_writes: config.enabled && config.scheduled_task_writes,
            ssh_configuration_writes: config.enabled && config.ssh_configuration_writes,
            authorized_keys_writes: config.enabled && config.authorized_keys_writes,
            sudoers_writes: config.enabled && config.sudoers_writes,
            shell_startup_writes: config.enabled && config.shell_startup_writes,
            privileged_binary_writes: config.enabled && config.privileged_binary_writes,
            additional_watch_paths: if config.enabled {
                config.additional_watch_paths.len()
            } else {
                0
            },
            temporary_execution: config.enabled && config.temporary_file_execution,
        },
        queue_capacity: config.enabled.then_some(config.queue_capacity),
        events_normalized: 0,
        kernel_queue_overflows: 0,
        path_resolution_losses: 0,
        attribution_losses: 0,
        events_filtered: 0,
        queue_events_dropped: 0,
        temporary_execution_process_events_dropped: 0,
        temporary_execution_unconfirmed_candidates: 0,
        temporary_execution_correlation_losses: 0,
    }
}

fn configured_signal_context_status(
    config: &SignalContextTelemetryConfig,
) -> SignalContextTelemetryStatus {
    SignalContextTelemetryStatus {
        collector_available: true,
        collector_active: false,
        capabilities: SignalContextCapabilities {
            process_faults: true,
            privilege_changes: true,
            memory_activity: true,
            executable_images: true,
            process_access: true,
        },
        effective_capture: SignalContextCaptureStatus {
            process_faults: config.enabled && config.process_faults,
            privilege_changes: config.enabled && config.privilege_changes,
            memory_activity: config.enabled && config.memory_activity,
            executable_images: config.enabled && config.executable_images,
            process_access: config.enabled && config.process_access,
        },
        executable_sha256: config.enabled && config.executable_images && config.executable_sha256,
        executable_image_queue_capacity: (config.enabled && config.executable_images)
            .then_some(config.executable_image_queue_capacity),
        ..SignalContextTelemetryStatus::default()
    }
}

fn prepare_socket_path(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("control socket {} has no parent directory", path.display()))?;
    let parent_metadata = fs::metadata(parent).map_err(|error| {
        format!(
            "failed to inspect control socket directory {}: {error}",
            parent.display()
        )
    })?;
    if !parent_metadata.is_dir() {
        return Err(format!(
            "control socket parent {} is not a directory",
            parent.display()
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_socket() => Err(format!(
            "refusing to replace non-socket path {}",
            path.display()
        )),
        Ok(_) if parent_metadata.permissions().mode() & 0o002 != 0 => Err(format!(
            "refusing to remove a stale socket from world-writable directory {}",
            parent.display()
        )),
        Ok(_) => fs::remove_file(path)
            .map_err(|error| format!("failed to remove stale socket {}: {error}", path.display())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect control socket {}: {error}",
            path.display()
        )),
    }
}

fn graph_ordered_attachment_epoch() -> Result<[u8; 16], String> {
    let mut epoch = [0_u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut epoch))
        .map_err(|error| format!("failed to create ordered graph attachment epoch: {error}"))?;
    if epoch == [0; 16] {
        return Err("ordered graph attachment epoch was zero".to_owned());
    }
    Ok(epoch)
}

fn observe_ordered_work(
    gate: &mut Option<OrderedExecWorkGate>,
    source: &Option<LinuxGraphExecSource>,
    status: &RuntimeStatus,
    record: &GraphOrderedLifecycleRecord,
) -> Option<OrderedWorkTransition> {
    let gate = gate.as_mut()?;
    if gate.failed() {
        return None;
    }
    let source_healthy = source
        .as_ref()
        .and_then(|source| source.health().ok())
        .is_some_and(|health| health.source_clean());
    let result = gate.observe(record, source_healthy);
    status.record_graph_ordered_work(gate);
    match result {
        Ok(transition) => Some(transition),
        Err(reason) => {
            warn!(event = "graph_ordered_work_stopped", reason = %reason,
                "observe-only ordered work gate stopped; canonical exec owner is unchanged");
            None
        }
    }
}

fn stop_ordered_work(gate: &mut Option<OrderedExecWorkGate>, status: &RuntimeStatus, reason: &str) {
    if let Some(gate) = gate.as_mut() {
        if !gate.failed() {
            gate.stop_due_to_source(reason);
            status.record_graph_ordered_work(gate);
            warn!(
                event = "graph_ordered_work_stopped",
                reason, "observe-only ordered work gate stopped; canonical exec owner is unchanged"
            );
        }
    }
}

/// Experimental shadow journal. Its synced records never become canonical work.
struct GraphJournalWorker {
    sender: sync_mpsc::SyncSender<GraphOrderedLifecycleRecord>,
    stopped: Arc<AtomicBool>,
    source_healthy: Arc<AtomicBool>,
    status: Arc<RuntimeStatus>,
    handle: thread::JoinHandle<()>,
}

type GraphJournalHealthReply = oneshot::Sender<bool>;

fn check_graph_journal_source_after_sync(
    status: &RuntimeStatus,
    source: &Option<LinuxGraphExecSource>,
) -> bool {
    let health = source.as_ref().and_then(|source| source.health().ok());
    let observed_clean = health.is_some_and(GraphExecHealth::source_clean);
    if let Some(health) = health {
        status.update_graph_bridge_health(health);
    }
    if let Ok(mut journal) = status.graph_ordered_journal.lock() {
        journal.post_sync_health_checks = journal.post_sync_health_checks.saturating_add(1);
        let clean = observed_clean;
        if !clean {
            journal.post_sync_health_failures = journal.post_sync_health_failures.saturating_add(1);
        }
        return clean;
    }
    false
}

fn stop_graph_journal(status: &RuntimeStatus, stopped: &AtomicBool, reason: &str) {
    if !stopped.swap(true, Ordering::AcqRel) {
        if let Ok(mut journal) = status.graph_ordered_journal.lock() {
            journal.active = false;
            journal.stop_reason = Some(reason.to_owned());
            journal.records_abandoned = journal
                .records_enqueued
                .saturating_sub(journal.records_synced);
        }
        warn!(
            event = "graph_ordered_journal_stopped",
            reason, "observe-only journal stopped; canonical exec owner is unchanged"
        );
    }
}

fn flush_graph_journal(
    journal: &mut OrderedExecCommitJournal,
    status: &RuntimeStatus,
    stopped: &AtomicBool,
    source_healthy: &AtomicBool,
    health_requests: &mpsc::UnboundedSender<GraphJournalHealthReply>,
) -> bool {
    if journal.pending_records() == 0 {
        return true;
    }
    let start = Instant::now();
    let result = journal.commit(|| {
        if stopped.load(Ordering::Acquire) || !source_healthy.load(Ordering::Acquire) {
            return false;
        }
        let (reply, receiver) = oneshot::channel();
        if health_requests.send(reply).is_err() {
            return false;
        }
        receiver.blocking_recv().unwrap_or(false)
            && !stopped.load(Ordering::Acquire)
            && source_healthy.load(Ordering::Acquire)
    });
    match result {
        Ok(transitions) => {
            if let Ok(mut health) = status.graph_ordered_journal.lock() {
                health.records_synced = health
                    .records_synced
                    .saturating_add(transitions.len() as u64);
                health.batches_synced = health.batches_synced.saturating_add(1);
                health.max_sync_ns = health
                    .max_sync_ns
                    .max(start.elapsed().as_nanos().min(u64::MAX as u128) as u64);
            }
            // The transitions are deliberately discarded: this is not a
            // canonical event or digest admission path.
            true
        }
        Err(error) => {
            stop_graph_journal(status, stopped, &error);
            false
        }
    }
}

impl GraphJournalWorker {
    fn spawn(
        status: Arc<RuntimeStatus>,
        path: &Path,
        batch_records: usize,
        queue_capacity: usize,
        boundary_capacity: usize,
        health_requests: mpsc::UnboundedSender<GraphJournalHealthReply>,
    ) -> Result<Self, String> {
        let boot_session_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| format!("cannot read journal boot session ID: {error}"))?
            .trim()
            .to_owned();
        let journal = OrderedExecCommitJournal::create(
            path,
            &boot_session_id,
            status.authorization.owner_uid(),
            graph_ordered_attachment_epoch()?,
            GRAPH_ORDERED_WORK_CAPACITY,
            boundary_capacity,
            batch_records,
        )?;
        let (sender, receiver) = sync_mpsc::sync_channel(queue_capacity);
        let stopped = Arc::new(AtomicBool::new(false));
        let source_healthy = Arc::new(AtomicBool::new(true));
        let worker_stopped = Arc::clone(&stopped);
        let worker_health = Arc::clone(&source_healthy);
        let worker_status = Arc::clone(&status);
        let handle = thread::Builder::new()
            .name("da-graph-journal".to_owned())
            .spawn(move || {
                let mut journal = journal;
                loop {
                    if worker_stopped.load(Ordering::Acquire) {
                        break;
                    }
                    match receiver.recv_timeout(Duration::from_millis(10)) {
                        Ok(record) => {
                            if let Err(error) =
                                journal.stage(&record, worker_health.load(Ordering::Acquire))
                            {
                                stop_graph_journal(&worker_status, &worker_stopped, &error);
                                break;
                            }
                            if journal.pending_records() >= batch_records
                                && !flush_graph_journal(
                                    &mut journal,
                                    &worker_status,
                                    &worker_stopped,
                                    &worker_health,
                                    &health_requests,
                                )
                            {
                                break;
                            }
                        }
                        Err(sync_mpsc::RecvTimeoutError::Timeout) => {
                            if !flush_graph_journal(
                                &mut journal,
                                &worker_status,
                                &worker_stopped,
                                &worker_health,
                                &health_requests,
                            ) {
                                break;
                            }
                        }
                        Err(sync_mpsc::RecvTimeoutError::Disconnected) => {
                            // A clean daemon stop closes the only sender. All
                            // previously accepted records have been received;
                            // synchronize the final partial batch before exit.
                            let _committed = flush_graph_journal(
                                &mut journal,
                                &worker_status,
                                &worker_stopped,
                                &worker_health,
                                &health_requests,
                            );
                            break;
                        }
                    }
                }
                if let Ok(mut health) = worker_status.graph_ordered_journal.lock() {
                    health.active = false;
                    health.records_abandoned = health
                        .records_enqueued
                        .saturating_sub(health.records_synced);
                }
            })
            .map_err(|error| format!("cannot spawn ordered journal worker: {error}"))?;
        Ok(Self {
            sender,
            stopped,
            source_healthy,
            status,
            handle,
        })
    }

    fn enqueue(&self, source: &Option<LinuxGraphExecSource>, record: GraphOrderedLifecycleRecord) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let clean = source
            .as_ref()
            .and_then(|source| source.health().ok())
            .is_some_and(|health| health.source_clean());
        if !clean {
            self.source_healthy.store(false, Ordering::Release);
            stop_graph_journal(
                &self.status,
                &self.stopped,
                "ordered graph source unhealthy",
            );
            return;
        }
        match self.sender.try_send(record) {
            Ok(()) => {
                if let Ok(mut health) = self.status.graph_ordered_journal.lock() {
                    health.records_enqueued = health.records_enqueued.saturating_add(1);
                }
            }
            Err(sync_mpsc::TrySendError::Full(_)) => {
                if let Ok(mut health) = self.status.graph_ordered_journal.lock() {
                    health.queue_drops = health.queue_drops.saturating_add(1);
                }
                stop_graph_journal(&self.status, &self.stopped, "ordered journal queue full");
            }
            Err(sync_mpsc::TrySendError::Disconnected(_)) => {
                if let Ok(mut health) = self.status.graph_ordered_journal.lock() {
                    health.queue_drops = health.queue_drops.saturating_add(1);
                }
                stop_graph_journal(
                    &self.status,
                    &self.stopped,
                    "ordered journal worker disconnected",
                );
            }
        }
    }

    fn source_failed(&self, reason: &str) {
        self.source_healthy.store(false, Ordering::Release);
        stop_graph_journal(&self.status, &self.stopped, reason);
    }

    async fn finish(self) -> Result<(), String> {
        // Closing the sole sender lets the worker drain the finite queue and
        // synchronize its final partial batch. A prior fail-closed stop still
        // wins: its atomic flag prevents the drain from admitting more work.
        drop(self.sender);
        tokio::task::spawn_blocking(move || self.handle.join())
            .await
            .map_err(|error| format!("ordered journal join task failed: {error}"))?
            .map_err(|_| "ordered journal worker panicked".to_owned())?;
        let health = self
            .status
            .graph_ordered_journal
            .lock()
            .map_err(|_| "ordered journal health lock poisoned".to_owned())?;
        info!(
            event = "graph_ordered_journal_shutdown",
            records_enqueued = health.records_enqueued,
            records_synced = health.records_synced,
            batches_synced = health.batches_synced,
            post_sync_health_checks = health.post_sync_health_checks,
            post_sync_health_failures = health.post_sync_health_failures,
            queue_drops = health.queue_drops,
            records_abandoned = health.records_abandoned,
            stop_reason = health.stop_reason.as_deref().unwrap_or("none"),
            "observe-only journal worker completed shutdown"
        );
        Ok(())
    }
}

fn canonical_exec_readiness(
    graph_source_active: bool,
    graph_missing_fork_supported: bool,
    memfd_provenance_required: bool,
) -> ExecSourceReadiness {
    ExecSourceReadiness {
        process_collector_active: true,
        graph_source_active,
        graph_missing_fork_supported,
        // These observe-only components do not establish a production replay
        // policy or authorize a canonical graph source switch.
        graph_ordered_lifecycle_ready: false,
        graph_replay_retention_ready: false,
        graph_gap_reporting_ready: false,
        memfd_provenance_required,
        graph_memfd_provenance_supported: false,
    }
}

async fn serve(
    listener: UnixListener,
    status: Arc<RuntimeStatus>,
    max_request_bytes: usize,
    telemetry: TelemetryRuntime,
) -> Result<&'static str, String> {
    let TelemetryRuntime {
        mut identity_context,
        interpreter,
        persistence,
        persistence_queue_capacity,
        mut current_exec,
        mut resolved_exec_observer,
        mut process_arguments,
        mut graph_bridge,
        graph_missing_fork_observer,
        graph_ordered_lifecycle_observer,
        graph_ordered_exit_boundary_capacity,
        graph_ordered_journal_observer,
        graph_ordered_journal_path,
        graph_ordered_journal_batch_records,
        graph_ordered_journal_queue_capacity,
        mut process,
        mut context_process,
        mut privilege,
        mut memory,
        executable_images,
        executable_image_queue_capacity,
        network,
        network_queue_capacity,
        filesystem,
        service_unit_creations,
        temporary_execution,
        temporary_execution_successes,
        input_access,
        filesystem_queue_capacity,
    } = telemetry;
    let mut interrupt = signal(SignalKind::interrupt())
        .map_err(|error| format!("failed to register SIGINT handler: {error}"))?;
    let mut terminate = signal(SignalKind::terminate())
        .map_err(|error| format!("failed to register SIGTERM handler: {error}"))?;
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let mut clients = JoinSet::new();
    let (baseline_checkpoint_shutdown, baseline_checkpoint_shutdown_receiver) =
        watch::channel(false);
    let baseline_checkpoint_task =
        status
            .host_baseline_checkpoint_interval()
            .map(|checkpoint_interval| {
                tokio::spawn(run_host_baseline_checkpoints(
                    Arc::clone(&status),
                    checkpoint_interval,
                    baseline_checkpoint_shutdown_receiver,
                ))
            });
    let (alert_checkpoint_shutdown, alert_checkpoint_shutdown_receiver) = watch::channel(false);
    let alert_checkpoint_task = status
        .alerts
        .checkpoint_interval()
        .map(|checkpoint_interval| {
            tokio::spawn(run_alert_history_checkpoints(
                Arc::clone(&status),
                checkpoint_interval,
                alert_checkpoint_shutdown_receiver,
            ))
        });
    let process_telemetry_enabled = process.is_some();
    let mut process_arguments_enabled = process_arguments.is_some();
    let mut process_arguments_health_interval = interval(Duration::from_secs(1));
    process_arguments_health_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut canonical_exec_owner = if process.is_some() || context_process.is_some() {
        Some(ExecSourceOwnerGate::new(
            ExecSourceOwner::ProcessCollector,
            canonical_exec_readiness(
                graph_bridge.is_some(),
                graph_missing_fork_observer,
                memory.is_some(),
            ),
        )?)
    } else {
        None
    };
    if let Some(owner) = canonical_exec_owner.as_ref() {
        info!(
            event = "canonical_exec_owner_selected",
            owner = "process_collector",
            coverage_scope = owner.coverage_scope().as_str(),
            pre_attachment_gap_unproven = true,
            graph_exact_publication = false,
            graph_observer_active = graph_bridge.is_some(),
            "canonical exec ownership fixed for this daemon attachment"
        );
    }
    let mut current_exec_enabled = current_exec.is_some();
    let mut current_exec_health_interval = interval(Duration::from_secs(1));
    current_exec_health_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut graph_bridge_enabled = graph_bridge.is_some();
    let mut graph_ordered_work = if graph_ordered_lifecycle_observer {
        Some(OrderedExecWorkGate::new_with_boundary_capacity(
            graph_ordered_attachment_epoch()?,
            GRAPH_ORDERED_WORK_CAPACITY,
            graph_ordered_exit_boundary_capacity,
        )?)
    } else {
        None
    };
    let (journal_health_sender, mut journal_health_receiver) =
        mpsc::unbounded_channel::<GraphJournalHealthReply>();
    let mut graph_journal = if graph_ordered_journal_observer {
        Some(GraphJournalWorker::spawn(
            Arc::clone(&status),
            &graph_ordered_journal_path,
            graph_ordered_journal_batch_records,
            graph_ordered_journal_queue_capacity,
            graph_ordered_exit_boundary_capacity,
            journal_health_sender,
        )?)
    } else {
        None
    };
    let mut graph_bridge_health_interval = interval(Duration::from_secs(1));
    graph_bridge_health_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let context_process_telemetry_enabled = context_process.is_some();
    let privilege_telemetry_enabled = privilege.is_some();
    let memory_telemetry_enabled = memory.is_some();
    let mut pending_memory_contexts = VecDeque::with_capacity(MEMORY_CONTEXT_REORDER_CAPACITY);
    let mut memory_flush_interval = interval(MEMORY_CONTEXT_REORDER_FLUSH_INTERVAL);
    memory_flush_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (network_sender, mut network_receiver) = mpsc::channel(network_queue_capacity);
    let mut network_task = network.map(|mut telemetry| {
        let status = Arc::clone(&status);
        tokio::spawn(async move {
            loop {
                let event = match timeout(
                    NETWORK_KERNEL_HEALTH_REFRESH_INTERVAL,
                    telemetry.next_event(),
                )
                .await
                {
                    Ok(result) => {
                        let normalized = result?;
                        let (event, health) = normalized.into_parts();
                        status.update_network_kernel_health(health);
                        event
                    }
                    Err(_) => {
                        let health = telemetry.refresh_kernel_health()?;
                        status.update_network_kernel_health(health);
                        continue;
                    }
                };
                match network_sender.try_send(event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_event)) => {
                        let _previous = status.network_queue_events_dropped.fetch_update(
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                            |value| Some(value.saturating_add(1)),
                        );
                    }
                    Err(TrySendError::Closed(_event)) => return Ok(()),
                }
            }
        })
    });
    let mut network_task_running = network_task.is_some();
    let mut network_receiver_open = network_task_running;
    // Access evidence has a separate queue and loss counters: a read burst must
    // not consume the existing write/exec queue or degrade its response proof.
    let (input_sender, mut input_receiver) = mpsc::channel(filesystem_queue_capacity);
    let mut input_task = input_access.map(|mut source| {
        let status = Arc::clone(&status);
        let sender = input_sender.clone();
        tokio::spawn(async move {
            loop {
                let event =
                    match timeout(FILESYSTEM_HEALTH_REFRESH_INTERVAL, source.next_event()).await {
                        Ok(result) => {
                            let event = result?;
                            status.update_input_access_health(source.health());
                            event
                        }
                        Err(_) => {
                            status.update_input_access_health(source.health());
                            source.scope_current()?;
                            continue;
                        }
                    };
                match sender.try_send(event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        if let Ok(mut h) = status.input_access_health.lock() {
                            h.queue_events_dropped = h.queue_events_dropped.saturating_add(1);
                        }
                    }
                    Err(TrySendError::Closed(_)) => return Ok(()),
                }
            }
        })
    });
    drop(input_sender);
    let mut input_task_running = input_task.is_some();
    let mut input_receiver_open = input_task_running;
    let mut interpreter_task = interpreter.map(|mut source| {
        let status = Arc::clone(&status);
        tokio::spawn(async move {
            loop {
                match timeout(Duration::from_secs(1), source.next_candidate()).await {
                    Ok(result) => {
                        let candidate = result.map_err(|reason| {
                            status.note_interpreter_source_error(&reason);
                            reason
                        })?;
                        status.publish_interpreter_candidate(candidate)?;
                    }
                    Err(_) => {}
                }
                status.update_interpreter_health(source.refresh_health().map_err(|reason| {
                    status.note_interpreter_source_error(&reason);
                    reason
                })?)?;
            }
        })
    });
    let mut interpreter_task_running = interpreter_task.is_some();
    let (persistence_sender, mut persistence_receiver) = mpsc::channel(persistence_queue_capacity);
    let mut persistence_task = if persistence.config.enabled && !persistence.health.failure_latched
    {
        Some(tokio::spawn(persistence_lifecycle::run(
            persistence,
            Arc::clone(&status),
            persistence_sender,
        )))
    } else {
        drop(persistence_sender);
        None
    };
    let mut persistence_task_running = persistence_task.is_some();
    let mut persistence_receiver_open = persistence_task_running;
    let mut identity_context_open = true;
    let (filesystem_sender, mut filesystem_receiver) = mpsc::channel(filesystem_queue_capacity);
    let close_write_sender = filesystem_sender.clone();
    let mut filesystem_task = filesystem.map(|mut telemetry| {
        let status = Arc::clone(&status);
        tokio::spawn(async move {
            loop {
                let event =
                    match timeout(FILESYSTEM_HEALTH_REFRESH_INTERVAL, telemetry.next_event()).await
                    {
                        Ok(result) => {
                            let normalized = result?;
                            let (event, health) = normalized.into_parts();
                            status.update_filesystem_health(health);
                            event
                        }
                        Err(_) => {
                            status.update_filesystem_health(telemetry.health());
                            continue;
                        }
                    };
                match close_write_sender.try_send(event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_event)) => {
                        let _previous = status.filesystem_queue_events_dropped.fetch_update(
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                            |value| Some(value.saturating_add(1)),
                        );
                    }
                    Err(TrySendError::Closed(_event)) => return Ok(()),
                }
            }
        })
    });
    let mut filesystem_task_running = filesystem_task.is_some();
    let service_unit_creation_sender = filesystem_sender.clone();
    let mut service_unit_creation_task = (!service_unit_creations.is_empty()).then(|| {
        let status = Arc::clone(&status);
        tokio::spawn(async move {
            let mut sources = JoinSet::new();
            for mut telemetry in service_unit_creations {
                let sender = service_unit_creation_sender.clone();
                let status = Arc::clone(&status);
                sources.spawn(async move {
                    let mut previous_health = FilesystemCollectorHealth::default();
                    loop {
                        let event = match timeout(
                            FILESYSTEM_HEALTH_REFRESH_INTERVAL,
                            telemetry.next_event(),
                        )
                        .await
                        {
                            Ok(result) => {
                                let normalized = result?;
                                let (event, health) = normalized.into_parts();
                                status.update_filesystem_creation_health(
                                    health,
                                    &mut previous_health,
                                );
                                event
                            }
                            Err(_) => {
                                status.update_filesystem_creation_health(
                                    telemetry.health(),
                                    &mut previous_health,
                                );
                                continue;
                            }
                        };
                        match sender.try_send(event) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_event)) => {
                                let _previous = status
                                    .filesystem_queue_events_dropped
                                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                                        Some(value.saturating_add(1))
                                    });
                            }
                            Err(TrySendError::Closed(_event)) => return Ok(()),
                        }
                    }
                });
            }
            drop(service_unit_creation_sender);
            match sources.join_next().await {
                Some(Ok(result)) => result,
                Some(Err(error)) => Err(format!(
                    "service-unit creation telemetry task failed: {error}"
                )),
                None => Ok(()),
            }
        })
    });
    let mut service_unit_creation_task_running = service_unit_creation_task.is_some();
    let temporary_execution_sender = filesystem_sender.clone();
    let mut temporary_execution_task = temporary_execution.map(|mut telemetry| {
        let status = Arc::clone(&status);
        tokio::spawn(async move {
            loop {
                let event =
                    match timeout(FILESYSTEM_HEALTH_REFRESH_INTERVAL, telemetry.next_event()).await
                    {
                        Ok(result) => {
                            let normalized = result?;
                            let (event, health) = normalized.into_parts();
                            status.update_temporary_execution_health(health);
                            event
                        }
                        Err(_) => {
                            status.update_temporary_execution_health(telemetry.health());
                            continue;
                        }
                    };
                match temporary_execution_sender.try_send(event) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_event)) => {
                        let _previous = status.filesystem_queue_events_dropped.fetch_update(
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                            |value| Some(value.saturating_add(1)),
                        );
                    }
                    Err(TrySendError::Closed(_event)) => return Ok(()),
                }
            }
        })
    });
    drop(filesystem_sender);
    let mut temporary_execution_task_running = temporary_execution_task.is_some();
    let mut filesystem_receiver_open = filesystem_task_running
        || service_unit_creation_task_running
        || temporary_execution_task_running;
    let (executable_image_candidate_sender, mut executable_image_candidate_receiver) =
        mpsc::channel::<ProcessExecEvent>(executable_image_queue_capacity);
    let (executable_image_result_sender, mut executable_image_result_receiver) =
        mpsc::channel::<ExecutableImageInspection>(executable_image_queue_capacity);
    // Diagnostic-only and separately requested: ordinary debug logging must
    // not start recording per-process timing observations on its own.
    let image_timing_enabled = std::env::var("DARKAEGIS_IMAGE_TIMING_PROBE")
        .is_ok_and(|value| value == "1")
        && tracing::enabled!(tracing::Level::DEBUG);
    let measurements = status
        .signal_context
        .executable_sha256
        .then(|| status.indicators.omissions.clone());
    let mut executable_image_task = executable_images.then(|| {
        tokio::spawn(async move {
            use darkaegis_telemetry::linux::{
                ImageMeasurement, inspect_linux_executable_image_measured,
            };
            let meter = measurements
                .map(|counts| (Arc::new(Mutex::new(ImageMeasurement::default())), counts));
            while let Some(candidate) = executable_image_candidate_receiver.recv().await {
                let pid = candidate.process.pid;
                let meter = meter.clone();
                let (result, timing) = match tokio::task::spawn_blocking(move || {
                    if let Some((meter, counts)) = meter {
                        let mut budget = meter.lock().unwrap_or_else(|err| err.into_inner());
                        let mut timing = image_timing_enabled.then(Default::default);
                        let result = inspect_linux_executable_image_measured(
                            &candidate,
                            &mut budget,
                            timing.as_mut(),
                        );
                        if result.is_ok() {
                            if let Some(reason) = budget.last_skip() {
                                counts.record(reason);
                            }
                        }
                        (result, timing)
                    } else if image_timing_enabled {
                        let (result, timing) =
                            inspect_linux_executable_image_with_control_flow_timing(&candidate);
                        (result, Some(timing))
                    } else {
                        (
                            inspect_linux_executable_image_with_control_flow(&candidate),
                            None,
                        )
                    }
                })
                .await
                {
                    Ok(result) => result,
                    Err(error) => (
                        Err(format!("executable-image inspection task failed: {error}")),
                        None,
                    ),
                };
                if executable_image_result_sender
                    .send(ExecutableImageInspection {
                        pid,
                        result,
                        timing,
                    })
                    .await
                    .is_err()
                {
                    return Ok::<(), String>(());
                }
            }
            Ok::<(), String>(())
        })
    });
    let mut executable_image_task_running = executable_image_task.is_some();
    let mut executable_image_result_receiver_open = executable_image_task_running;

    let mut pending_graph_inspection = None;
    let mut resolved_exec_join = ResolvedExecJoin::new(4_096).map_err(|error| error.to_owned())?;
    let resolved_exec_boot_id = if resolved_exec_observer.is_some() {
        Some(
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|error| format!("cannot read resolved-exec source boot ID: {error}"))?
                .trim()
                .to_owned(),
        )
    } else {
        None
    };
    let mut resolved_exec_binder = resolved_exec_boot_id
        .as_ref()
        .map(|boot_id| ResolvedExecObserverBinder::new(boot_id.clone(), 4_096))
        .transpose()
        .map_err(str::to_owned)?;
    let mut resolved_exec_graph_binder = resolved_exec_boot_id
        .as_ref()
        .filter(|_| graph_bridge.is_some())
        .map(|boot_id| ResolvedExecObserverBinder::new(boot_id.clone(), 4_096))
        .transpose()
        .map_err(str::to_owned)?;
    let mut resolved_exec_events_observed = 0u64;
    let mut resolved_exec_joins_observed = 0u64;
    let mut resolved_exec_canonical_matches = 0u64;
    let mut resolved_exec_canonical_refusals = 0u64;
    let mut resolved_exec_canonical_unavailable = 0u64;
    let mut resolved_exec_graph_matches = 0u64;
    let mut resolved_exec_graph_refusals = 0u64;
    let mut resolved_exec_graph_unavailable = 0u64;
    let mut resolved_exec_refusals = 0u64;
    let mut resolved_exec_source_failures = 0u64;
    let mut resolved_exec_health_tick = interval(RESOLVED_EXEC_HEALTH_REFRESH_INTERVAL);
    let signal_name = loop {
        tokio::select! {
            _ = interrupt.recv() => break "SIGINT",
            _ = terminate.recv() => break "SIGTERM",
            Some(reply) = journal_health_receiver.recv(), if graph_journal.is_some() => {
                let clean = check_graph_journal_source_after_sync(&status, &graph_bridge);
                if !clean {
                    if let Some(worker) = graph_journal.as_ref() {
                        worker.source_failed("post-sync graph source health failed");
                    }
                }
                let _sent = reply.send(clean);
            }
            _ = resolved_exec_health_tick.tick(), if resolved_exec_observer.is_some() => {
                let failure = resolved_exec_observer
                    .as_ref()
                    .and_then(|source| resolved_exec_health_failure(source.current_health()));
                if let Some(reason) = failure {
                    resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                    warn!(event = "resolved_exec_observer_disabled", reason = %reason, "observe-only source was retired after idle health failure");
                    resolved_exec_observer = None;
                    resolved_exec_binder = None;
                    resolved_exec_graph_binder = None;
                }
            }
            accepted = listener.accept() => {
                let (stream, _address) = accepted
                    .map_err(|error| format!("failed to accept local control connection: {error}"))?;
                let permit = match Arc::clone(&permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(
                            event = "ipc_capacity_reached",
                            max_clients = MAX_CONCURRENT_CLIENTS,
                            "rejecting local control connection"
                        );
                        continue;
                    }
                };
                let status = Arc::clone(&status);
                clients.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_client(stream, status, max_request_bytes).await {
                        debug!(event = "ipc_client_error", error = %error);
                    }
                });
            }
            observed = next_resolved_exec_event(&mut resolved_exec_observer), if resolved_exec_observer.is_some() => {
                match observed {
                    Ok((event, health)) => {
                        resolved_exec_events_observed = resolved_exec_events_observed.saturating_add(1);
                        match resolved_exec_join.observe(event, health) {
                            Ok(Some(candidate)) => {
                                resolved_exec_joins_observed = resolved_exec_joins_observed.saturating_add(1);
                                if let Some(binder) = resolved_exec_binder.as_mut() {
                                    match binder.candidate(candidate, health) {
                                        Ok(outcome) => count_resolved_exec_binding_outcome(outcome,
                                            &mut resolved_exec_canonical_matches,
                                            &mut resolved_exec_canonical_refusals,
                                            &mut resolved_exec_canonical_unavailable),
                                        Err(reason) => {
                                            resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                                            warn!(event = "resolved_exec_observer_disabled", reason, "observe-only binding capacity or source health failed");
                                            resolved_exec_observer = None;
                                            resolved_exec_binder = None;
                                            resolved_exec_graph_binder = None;
                                        }
                                    }
                                }
                                if let Some(binder) = resolved_exec_graph_binder.as_mut() {
                                    match binder.candidate(candidate, health) {
                                        Ok(outcome) => count_resolved_exec_binding_outcome(outcome,
                                            &mut resolved_exec_graph_matches,
                                            &mut resolved_exec_graph_refusals,
                                            &mut resolved_exec_graph_unavailable),
                                        Err(reason) => {
                                            resolved_exec_graph_refusals = resolved_exec_graph_refusals.saturating_add(1);
                                            warn!(event = "resolved_exec_graph_comparison_disabled", reason,
                                                "observe-only graph comparison stopped; canonical publication unchanged");
                                            resolved_exec_graph_binder = None;
                                        }
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(reason) => {
                                resolved_exec_refusals = resolved_exec_refusals.saturating_add(1);
                                if matches!(reason, "resolved_exec_source_loss" | "resolved_exec_source_poisoned" | "resolved_exec_capacity_exceeded") {
                                    resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                                    warn!(event = "resolved_exec_observer_disabled", reason, "observe-only source was retired after loss or capacity failure");
                                    resolved_exec_observer = None;
                                    resolved_exec_binder = None;
                                    resolved_exec_graph_binder = None;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                        warn!(event = "resolved_exec_observer_disabled", error = %error, "observe-only source was retired after read or decode failure");
                        resolved_exec_observer = None;
                        resolved_exec_binder = None;
                        resolved_exec_graph_binder = None;
                    }
                }
            }
            normalized = next_process_event(&mut process), if process_telemetry_enabled => {
                let normalized = normalized?;
                let (event, kernel_dropped_events) = normalized.into_parts();
                if matches!(&event,Event::ProcessExec(_)) {
                    if let Some(sender)=&temporary_execution_successes {let _=sender.send((event.clone(),kernel_dropped_events));}
                }
                route_canonical_process_exec(&mut canonical_exec_owner, &event)?;
                if let Event::ProcessExec(exec)=&event {if let Ok(mut cache)=status.process_arguments.lock(){cache.observe_exec(exec);}}
                if let Err(error) = observe_resolved_exec_canonical(
                    &mut resolved_exec_observer, &mut resolved_exec_binder, &event,
                    &mut resolved_exec_canonical_matches, &mut resolved_exec_canonical_refusals,
                    &mut resolved_exec_canonical_unavailable,
                ) {
                    resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                    warn!(event = "resolved_exec_observer_disabled", error = %error, "observe-only canonical binding stopped");
                    resolved_exec_observer = None;
                    resolved_exec_binder = None;
                    resolved_exec_graph_binder = None;
                }
                status.publish_process_event(event, kernel_dropped_events)?;
            }
            observed = next_exec_argument_event(&mut process_arguments), if process_arguments_enabled => {
                match observed {
                    Ok(record) => {
                        let health = process_arguments.as_ref()
                            .ok_or_else(|| "argument source disappeared".to_owned())?
                            .health();
                        match health {
                            Ok(health) if health.is_clean() => {
                                if let Ok(mut current) = status.process_arguments_health.lock() {
                                    current.graph_skips = current.graph_skips.max(health.graph_skips);
                                }
                                if let Ok(mut cache) = status.process_arguments.lock() {
                                    cache.insert(record);
                                    status.process_arguments_observed.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    status.stop_process_arguments(None, true);
                                    process_arguments = None;
                                    process_arguments_enabled = false;
                                }
                            }
                            Ok(health) => {
                                warn!(event = "process_arguments_loss", ?health,
                                    "argument capture stopped and sensitive cache cleared");
                                status.stop_process_arguments(Some(health), false);
                                process_arguments = None;
                                process_arguments_enabled = false;
                            }
                            Err(error) => {
                                warn!(event = "process_arguments_health_failure", error = %error,
                                    "argument capture stopped and sensitive cache cleared");
                                status.stop_process_arguments(None, true);
                                process_arguments = None;
                                process_arguments_enabled = false;
                            }
                        }
                    }
                    Err(error) => {
                        warn!(event = "process_arguments_decode_failure", error = %error,
                            "argument capture stopped and sensitive cache cleared");
                        status.stop_process_arguments(None, true);
                        process_arguments = None;
                        process_arguments_enabled = false;
                    }
                }
            }
            _ = process_arguments_health_interval.tick(), if process_arguments_enabled => {
                match process_arguments.as_ref().and_then(|source| source.health().ok()) {
                    Some(health) if health.is_clean() => {
                        if let Ok(mut current) = status.process_arguments_health.lock() {
                            current.graph_skips = current.graph_skips.max(health.graph_skips);
                        }
                    }
                    health => {
                        warn!(event = "process_arguments_health_failure", ?health,
                            "argument capture stopped and sensitive cache cleared");
                        status.stop_process_arguments(health, health.is_none());
                        process_arguments = None;
                        process_arguments_enabled = false;
                    }
                }
            }
            observed = next_current_exec_event(&mut current_exec), if current_exec_enabled => {
                let inspected = observed.and_then(|event| {
                    let source = current_exec.as_ref().ok_or_else(|| "current-exec source disappeared".to_owned())?;
                    Ok((source.current_for(event)?, source.health()?))
                });
                match inspected {
                    Ok((is_current, health)) => {
                        status.record_current_exec(is_current, health);
                        if !health.is_clean() {
                            stop_ordered_work(&mut graph_ordered_work, &status,
                                "independent current-exec source reported loss");
                        }
                    }
                    Err(error) => {
                        error!(event = "current_exec_source_failure", error = %error,
                            "current-exec metadata source stopped; other telemetry remains active");
                        stop_ordered_work(&mut graph_ordered_work, &status,
                            "independent current-exec source failed");
                        status.current_exec_active.store(false, Ordering::Relaxed);
                        current_exec = None;
                        current_exec_enabled = false;
                    }
                }
            }
            _ = current_exec_health_interval.tick(), if current_exec_enabled => {
                let health = current_exec.as_ref()
                    .ok_or_else(|| "current-exec source disappeared".to_owned())
                    .and_then(LinuxCurrentExecSource::health);
                match health {
                    Ok(health) => {
                        status.update_current_exec_health(health);
                        if !health.is_clean() {
                            stop_ordered_work(&mut graph_ordered_work, &status,
                                "independent current-exec source reported loss");
                        }
                    }
                    Err(error) => {
                        error!(event = "current_exec_health_failure", error = %error,
                            "current-exec metadata source stopped; other telemetry remains active");
                        stop_ordered_work(&mut graph_ordered_work, &status,
                            "independent current-exec health failed");
                        status.current_exec_active.store(false, Ordering::Relaxed);
                        current_exec = None;
                        current_exec_enabled = false;
                    }
                }
            }
            observed = next_graph_bridge_event(
                &mut graph_bridge,
                graph_missing_fork_observer,
                graph_ordered_lifecycle_observer,
            ), if graph_bridge_enabled => {
                match observed {
                    Ok(GraphBridgeInput::Exec(record)) => {
                        if let Some(worker) = graph_journal.as_ref() {
                            worker.enqueue(&graph_bridge,
                                GraphOrderedLifecycleRecord::Exec(record.clone()));
                        }
                        let transition = observe_ordered_work(
                            &mut graph_ordered_work,
                            &graph_bridge,
                            &status,
                            &GraphOrderedLifecycleRecord::Exec(record.clone()),
                        );
                        let token = match transition {
                            Some(OrderedWorkTransition::ExecQueued(token)) => Some(token),
                            _ => None,
                        };
                        pending_graph_inspection = Some((record, token));
                    }
                    Ok(GraphBridgeInput::Exit(record)) => {
                        if let Some(worker) = graph_journal.as_ref() {
                            worker.enqueue(&graph_bridge,
                                GraphOrderedLifecycleRecord::Exit(record));
                        }
                        let transition = observe_ordered_work(
                            &mut graph_ordered_work,
                            &graph_bridge,
                            &status,
                            &GraphOrderedLifecycleRecord::Exit(record),
                        );
                        status.graph_ordered_lifecycle_exits_observed
                            .fetch_add(1, Ordering::Relaxed);
                        debug!(
                            event = "graph_exec_exit_observed",
                            pid = record.pid,
                            task_start_ns = record.task_start_ns,
                            self_exec_id = record.self_exec_id,
                            timestamp_ns = record.timestamp_ns,
                            work_transition = ?transition,
                            "observe-only exact leader exit from ordered graph ring"
                        );
                    }
                    Err(error) => {
                        error!(event = "graph_exec_bridge_failure", error = %error,
                            "observe-only graph exec bridge stopped; other telemetry remains active");
                        stop_ordered_work(&mut graph_ordered_work, &status,
                            "ordered graph source failed");
                        if let Some(worker) = graph_journal.as_ref() {
                            worker.source_failed("ordered graph source failed");
                        }
                        status.graph_bridge_active.store(false, Ordering::Relaxed);
                        graph_bridge = None;
                        graph_bridge_enabled = false;
                    }
                }
            }
            _ = graph_bridge_health_interval.tick(), if graph_bridge_enabled => {
                let health = graph_bridge.as_ref()
                    .ok_or_else(|| "graph exec bridge disappeared".to_owned())
                    .and_then(|source| {
                        let health = source.health()?;
                        if graph_missing_fork_observer {
                            status.graph_missing_fork_kernel_observed.store(
                                source.coverage_missing_graph_count()?, Ordering::Relaxed);
                        }
                        Ok(health)
                    });
                match health {
                    Ok(health) => {
                        status.update_graph_bridge_health(health);
                        if !health.source_clean() {
                            stop_ordered_work(&mut graph_ordered_work, &status,
                                "ordered graph source reported loss");
                            if let Some(worker) = graph_journal.as_ref() {
                                worker.source_failed("ordered graph source reported loss");
                            }
                        }
                    }
                    Err(error) => {
                        error!(event = "graph_exec_bridge_health_failure", error = %error,
                            "observe-only graph exec bridge stopped; other telemetry remains active");
                        stop_ordered_work(&mut graph_ordered_work, &status,
                            "ordered graph source health failed");
                        if let Some(worker) = graph_journal.as_ref() {
                            worker.source_failed("ordered graph source health failed");
                        }
                        status.graph_bridge_active.store(false, Ordering::Relaxed);
                        graph_bridge = None;
                        graph_bridge_enabled = false;
                    }
                }
            }
            normalized = next_context_process_event(&mut context_process), if context_process_telemetry_enabled => {
                let normalized = normalized?;
                let (event, health) = normalized.into_parts();
                if matches!(&event,Event::ProcessExec(_)) {
                    if let Some(sender)=&temporary_execution_successes {let _=sender.send((event.clone(),health.kernel_dropped_events));}
                }
                route_canonical_process_exec(&mut canonical_exec_owner, &event)?;
                if let Event::ProcessExec(exec)=&event {if let Ok(mut cache)=status.process_arguments.lock(){cache.observe_exec(exec);}}
                if let Err(error) = observe_resolved_exec_canonical(
                    &mut resolved_exec_observer, &mut resolved_exec_binder, &event,
                    &mut resolved_exec_canonical_matches, &mut resolved_exec_canonical_refusals,
                    &mut resolved_exec_canonical_unavailable,
                ) {
                    resolved_exec_source_failures = resolved_exec_source_failures.saturating_add(1);
                    warn!(event = "resolved_exec_observer_disabled", error = %error, "observe-only canonical binding stopped");
                    resolved_exec_observer = None;
                    resolved_exec_binder = None;
                    resolved_exec_graph_binder = None;
                }
                let executable_image_candidate = if executable_images {
                    match &event {
                        Event::ProcessExec(event) => Some(event.clone()),
                        _ => None,
                    }
                } else {
                    None
                };
                status.publish_context_process_event(event, health)?;
                if let Some(candidate) = executable_image_candidate {
                    status.record_executable_image_candidate();
                    match executable_image_candidate_sender.try_send(candidate) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_candidate)) => {
                            status.record_executable_image_queue_drop();
                        }
                        Err(TrySendError::Closed(_candidate)) => {
                            status.record_executable_image_queue_drop();
                            status
                                .signal_context_executable_image_active
                                .store(false, Ordering::Relaxed);
                        }
                    }
                }
                flush_pending_memory_contexts(&status, &mut pending_memory_contexts, false)?;
            }
            normalized = next_privilege_event(&mut privilege), if privilege_telemetry_enabled => {
                let normalized = normalized?;
                let (event, health) = normalized.into_parts();
                status.publish_privilege_event(event, health)?;
            }
            polled = poll_memory(&mut memory), if memory_telemetry_enabled => {
                match polled? {
                    MemoryPoll::Event(normalized) => {
                        let (event, health) = (*normalized).into_parts();
                        status.update_memory_health(health);
                        if pending_memory_contexts.len() >= MEMORY_CONTEXT_REORDER_CAPACITY {
                            if let Some(oldest) = pending_memory_contexts.pop_front() {
                                status.publish_memory_context_event(oldest.event)?;
                            }
                        }
                        pending_memory_contexts.push_back(PendingMemoryContext {
                            event,
                            received_at: Instant::now(),
                        });
                        flush_pending_memory_contexts(
                            &status,
                            &mut pending_memory_contexts,
                            false,
                        )?;
                    }
                    MemoryPoll::Health(health) => status.update_memory_health(health),
                }
            }
            // The grace timer only has work while a memory context is waiting
            // for process-generation reordering. Polling it every 25 ms with
            // an empty queue creates avoidable idle wakeups.
            _ = memory_flush_interval.tick(), if memory_telemetry_enabled && !pending_memory_contexts.is_empty() => {
                flush_pending_memory_contexts(&status, &mut pending_memory_contexts, false)?;
            }
            network_event = network_receiver.recv(), if network_receiver_open => {
                match network_event {
                    Some(event) => status.publish_network_event(event)?,
                    None => network_receiver_open = false,
                }
            }
            input_event=input_receiver.recv(),if input_receiver_open=>{
                match input_event{Some(event)=>status.publish_filesystem_event(event)?,None=>input_receiver_open=false,}
            }
            joined=wait_filesystem_task(&mut input_task),if input_task_running=>{
                input_task_running=false;
                if let Ok(mut health)=status.input_access_health.lock(){health.active=false;health.last_error=Some("input_access_source_stopped".into());}
                warn!(event="input_access_source_stopped",result=?joined,"input access stopped; existing detection continues");input_task=None;
            }
            identity=identity_context.recv(),if identity_context_open=>{
                match identity {Some(event)=>{if let Err(reason)=status.publish_identity_context(event){warn!(event="identity_context_unavailable",%reason);}},None=>identity_context_open=false,}
            },
            candidate=persistence_receiver.recv(),if persistence_receiver_open=>{
                match candidate {Some(candidate)=>{if let Err(reason)=status.publish_persistence_candidate(candidate){status.stop_persistence_source("persistence_binding_stopped");warn!(event="persistence_binding_stopped",%reason);}},None=>persistence_receiver_open=false,}
            },
            joined=wait_filesystem_task(&mut persistence_task),if persistence_task_running=>{
                persistence_task_running=false;
                if !status.persistence_health.lock().is_ok_and(|h|h.failure_latched){status.stop_persistence_source("persistence_source_stopped");}
                warn!(event="persistence_source_stopped",result=?joined,"optional mutation source stopped; other collection continues");persistence_task=None;
            },
            joined=wait_filesystem_task(&mut interpreter_task),if interpreter_task_running=>{
                interpreter_task_running=false;status.stop_interpreter_source();
                warn!(event="interpreter_source_stopped",result=?joined,"optional interpreter evidence stopped; other collection continues");interpreter_task=None;
            }
            filesystem_event = filesystem_receiver.recv(), if filesystem_receiver_open => {
                match filesystem_event {
                    Some(event) => status.publish_filesystem_event(event)?,
                    None => filesystem_receiver_open = false,
                }
            }
            executable_image = executable_image_result_receiver.recv(), if executable_image_result_receiver_open => {
                match executable_image {
                    Some(ExecutableImageInspection { pid, result, timing }) => {
                        if let Some(timing) = timing {
                            debug!(
                                event = "executable_image_inspection_timing",
                                pid,
                                success = result.is_ok(),
                                start_age_ns = timing.start_age_ns.unwrap_or(0),
                                pin_attempt_age_ns = timing.pin_attempt_age_ns.unwrap_or(0),
                                pin_result_age_ns = timing.pin_result_age_ns.unwrap_or(0),
                                reconfirm_attempt_age_ns = timing.reconfirm_attempt_age_ns.unwrap_or(0),
                                finish_age_ns = timing.finish_age_ns.unwrap_or(0),
                            );
                        }
                        match result {
                            Ok(event) => status.publish_executable_image_context_event(event)?,
                            Err(reason) => {
                                status.record_executable_image_enrichment_failure();
                                debug!(
                                    event = "executable_image_enrichment_failure",
                                    pid,
                                    reason = %reason,
                                );
                            }
                        }
                    }
                    None => executable_image_result_receiver_open = false,
                }
            }
            joined = wait_network_task(&mut network_task), if network_task_running => {
                network_task_running = false;
                network_receiver_open = false;
                status.network_collector_active.store(false, Ordering::Relaxed);
                match joined {
                    Ok(Ok(())) => warn!(
                        event = "network_telemetry_stopped",
                        "network telemetry stopped unexpectedly"
                    ),
                    Ok(Err(error)) => error!(
                        event = "network_telemetry_failure",
                        error = %error,
                        "network telemetry failed; process telemetry remains active"
                    ),
                    Err(error) => error!(
                        event = "network_telemetry_task_failure",
                        error = %error,
                        "network telemetry task failed; process telemetry remains active"
                    ),
                }
                network_task = None;
            }
            joined = wait_filesystem_task(&mut filesystem_task), if filesystem_task_running => {
                filesystem_task_running = false;
                status.stopped_file_workers.fetch_or(FILE_WRITES_STOPPED, Ordering::Relaxed);
                status.filesystem_collector_active.store(
                    service_unit_creation_task_running || temporary_execution_task_running,
                    Ordering::Relaxed,
                );
                match joined {
                    Ok(Ok(())) => warn!(
                        event = "filesystem_telemetry_stopped",
                        "filesystem telemetry stopped unexpectedly"
                    ),
                    Ok(Err(error)) => error!(
                        event = "filesystem_telemetry_failure",
                        error = %error,
                        "filesystem telemetry failed; other telemetry remains active"
                    ),
                    Err(error) => error!(
                        event = "filesystem_telemetry_task_failure",
                        error = %error,
                        "filesystem telemetry task failed; other telemetry remains active"
                    ),
                }
                filesystem_task = None;
            }
            joined = wait_filesystem_task(&mut service_unit_creation_task), if service_unit_creation_task_running => {
                service_unit_creation_task_running = false;
                status.stopped_file_workers.fetch_or(UNIT_CREATION_STOPPED, Ordering::Relaxed);
                status.filesystem_collector_active.store(
                    filesystem_task_running || temporary_execution_task_running,
                    Ordering::Relaxed,
                );
                match joined {
                    Ok(Ok(())) => warn!(
                        event = "service_unit_creation_telemetry_stopped",
                        "service-unit creation telemetry stopped unexpectedly"
                    ),
                    Ok(Err(error)) => error!(
                        event = "service_unit_creation_telemetry_failure",
                        error = %error,
                        "service-unit creation telemetry failed; other telemetry remains active"
                    ),
                    Err(error) => error!(
                        event = "service_unit_creation_telemetry_task_failure",
                        error = %error,
                        "service-unit creation telemetry task failed; other telemetry remains active"
                    ),
                }
                service_unit_creation_task = None;
            }
            joined = wait_filesystem_task(&mut temporary_execution_task), if temporary_execution_task_running => {
                temporary_execution_task_running = false;
                status.stopped_file_workers.fetch_or(TEMPORARY_EXECUTION_STOPPED, Ordering::Relaxed);
                status.filesystem_collector_active.store(
                    filesystem_task_running || service_unit_creation_task_running,
                    Ordering::Relaxed,
                );
                match joined {
                    Ok(Ok(())) => warn!(
                        event = "temporary_execution_telemetry_stopped",
                        "temporary-execution telemetry stopped unexpectedly"
                    ),
                    Ok(Err(error)) => error!(
                        event = "temporary_execution_telemetry_failure",
                        error = %error,
                        "temporary-execution telemetry failed; other telemetry remains active"
                    ),
                    Err(error) => error!(
                        event = "temporary_execution_telemetry_task_failure",
                        error = %error,
                        "temporary-execution telemetry task failed; other telemetry remains active"
                    ),
                }
                temporary_execution_task = None;
            }
            joined = wait_executable_image_task(&mut executable_image_task), if executable_image_task_running => {
                executable_image_task_running = false;
                executable_image_result_receiver_open = false;
                status
                    .signal_context_executable_image_active
                    .store(false, Ordering::Relaxed);
                match joined {
                    Ok(Ok(())) => warn!(
                        event = "executable_image_enrichment_stopped",
                        "executable-image enrichment stopped unexpectedly"
                    ),
                    Ok(Err(error)) => error!(
                        event = "executable_image_enrichment_failure",
                        error = %error,
                        "executable-image enrichment failed; other telemetry remains active"
                    ),
                    Err(error) => error!(
                        event = "executable_image_enrichment_task_failure",
                        error = %error,
                        "executable-image enrichment task failed; other telemetry remains active"
                    ),
                }
                executable_image_task = None;
            }
            Some(joined) = clients.join_next(), if !clients.is_empty() => {
                if let Err(error) = joined {
                    warn!(event = "ipc_task_failure", error = %error);
                }
            }
        }
        if let Some((record, work_token)) = pending_graph_inspection.take() {
            let (
                pid,
                timestamp_ns,
                graph_start_ns,
                task_start_ns,
                self_exec_id,
                inode,
                cgroup_id,
                missing_fork,
            ) = match &record {
                GraphExecCoverageRecord::GraphPresent(record) => (
                    record.pid,
                    record.timestamp_ns,
                    record.graph_start_ns,
                    record.task_start_ns,
                    record.self_exec_id,
                    record.inode,
                    record.cgroup_id,
                    false,
                ),
                GraphExecCoverageRecord::ForkHistoryUnavailable(record) => (
                    record.pid,
                    record.timestamp_ns,
                    0,
                    record.task_start_ns,
                    record.self_exec_id,
                    record.inode,
                    record.cgroup_id,
                    true,
                ),
            };
            let assessment = graph_bridge
                .as_ref()
                .ok_or_else(|| "graph bridge source is unavailable".to_owned())
                .and_then(|bridge| {
                    let source = current_exec
                        .as_ref()
                        .ok_or_else(|| "current-exec source is unavailable".to_owned())?;
                    let bridge_health = || {
                        let health = bridge.health()?;
                        status.update_graph_bridge_health(health);
                        Ok(health)
                    };
                    match &record {
                        GraphExecCoverageRecord::GraphPresent(record) => {
                            assess_graph_record_current_with_bridge_health(
                                record,
                                bridge_health,
                                || source.health(),
                                |event| source.current_for(event),
                            )
                        }
                        GraphExecCoverageRecord::ForkHistoryUnavailable(record) => {
                            assess_missing_fork_record_current_with_health(
                                record,
                                bridge_health,
                                || source.health(),
                                |event| source.current_for(event),
                            )
                        }
                    }
                });
            let is_current = matches!(assessment, Ok(true));
            let assessment_healthy = assessment.is_ok();
            let current_state = match assessment {
                Ok(true) => {
                    status
                        .graph_bridge_current_matches
                        .fetch_add(1, Ordering::Relaxed);
                    "current"
                }
                Ok(false) => {
                    status
                        .graph_bridge_stale_or_missing
                        .fetch_add(1, Ordering::Relaxed);
                    "stale_or_missing"
                }
                Err(error) => {
                    status
                        .graph_bridge_inspection_refusals
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(event = "graph_exec_inspection_refused", pid,
                        reason = %error, "exact current-exec inspection refused");
                    "refused"
                }
            };
            if let Some(token) = work_token {
                if let Some(gate) = graph_ordered_work.as_mut().filter(|gate| !gate.failed()) {
                    let result = gate.complete(token, assessment_healthy, is_current);
                    status.record_graph_ordered_work(gate);
                    debug!(event = "graph_ordered_work_completed", pid,
                        self_exec_id, result = ?result,
                        "observe-only ordered work completion checked against exact current state");
                }
            }
            status
                .graph_bridge_events_observed
                .fetch_add(1, Ordering::Relaxed);
            if missing_fork {
                status
                    .graph_missing_fork_events_observed
                    .fetch_add(1, Ordering::Relaxed);
            }
            debug!(
                event = "graph_exec_observed",
                pid,
                timestamp_ns,
                graph_start_ns,
                task_start_ns,
                self_exec_id,
                inode,
                fork_history = if missing_fork {
                    "unavailable"
                } else {
                    "verified"
                },
                current_state,
                "observe-only exact exec and fork-map identity"
            );
            // The same-hook record is useful for source-to-source comparison
            // even after a short-lived process has exited. Exact-current is
            // still required by the separate fingerprint/canonical-candidate
            // path below; this comparison never publishes an event.
            if let (Some(source), Some(binder), Some(bridge)) = (
                resolved_exec_observer.as_ref(),
                resolved_exec_graph_binder.as_mut(),
                graph_bridge.as_ref(),
            ) {
                let comparison = (|| -> Result<ObserveOutcome, String> {
                    if !bridge.health()?.source_clean() {
                        return Err("graph source degraded before comparison".to_owned());
                    }
                    let candidate = match &record {
                        GraphExecCoverageRecord::GraphPresent(record)
                            if !graph_missing_fork_observer =>
                        {
                            bridge.candidate_event(record)?
                        }
                        _ => bridge.coverage_candidate_event(&record)?,
                    };
                    if !bridge.health()?.source_clean() {
                        return Err("graph source degraded during comparison".to_owned());
                    }
                    let resolved_health = source.current_health()?;
                    binder
                        .graph_candidate(candidate, resolved_health)
                        .map_err(str::to_owned)
                })();
                match comparison {
                    Ok(outcome) => count_resolved_exec_binding_outcome(
                        outcome,
                        &mut resolved_exec_graph_matches,
                        &mut resolved_exec_graph_refusals,
                        &mut resolved_exec_graph_unavailable,
                    ),
                    Err(reason) => {
                        resolved_exec_graph_refusals =
                            resolved_exec_graph_refusals.saturating_add(1);
                        warn!(event = "resolved_exec_graph_comparison_disabled",
                            reason = %reason,
                            "observe-only graph comparison stopped; canonical publication unchanged");
                        resolved_exec_graph_binder = None;
                    }
                }
            }
            if is_current {
                let candidate = graph_bridge
                    .as_ref()
                    .ok_or_else(|| "graph bridge source is unavailable".to_owned())
                    .and_then(|source| match &record {
                        GraphExecCoverageRecord::GraphPresent(record)
                            if !graph_missing_fork_observer =>
                        {
                            source.candidate_event(record)
                        }
                        _ => source.coverage_candidate_event(&record),
                    });
                match candidate {
                    Ok(event) => {
                        let route = canonical_exec_owner
                            .as_mut()
                            .ok_or_else(|| "canonical exec owner is unavailable".to_owned())?
                            .route(ExecSourceOwner::GraphKernel, &event, true)?;
                        if route != ExecSourceRoute::SuppressedNonOwner {
                            return Err(
                                "observe-only graph candidate acquired canonical ownership"
                                    .to_owned(),
                            );
                        }
                        let proof = event.platform.as_ref().and_then(|platform| match platform {
                            darkaegis_events::ProcessPlatformMetadata::Linux(metadata) => {
                                metadata.kernel_exec_proof
                            }
                            _ => None,
                        });
                        let file = proof.and_then(|proof| proof.main_executable_file);
                        status
                            .graph_bridge_candidates_normalized
                            .fetch_add(1, Ordering::Relaxed);
                        if missing_fork {
                            status
                                .graph_missing_fork_candidates_normalized
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        debug!(
                            event = "graph_exec_candidate_normalized",
                            pid,
                            candidate_event_id = %event.event_id,
                            candidate_schema_version = event.schema_version,
                            candidate_graph_start_ns = event.process.start_time_monotonic_ns.unwrap_or(0),
                            candidate_parent_pid = event.parent.as_ref().map_or(0, |parent| parent.pid),
                            candidate_parent_start_ns = event.parent.as_ref().and_then(|parent| parent.start_time_monotonic_ns).unwrap_or(0),
                            candidate_uid = %event.user.user_id,
                            candidate_gid = %event.user.primary_group_id.as_deref().unwrap_or("unavailable"),
                            candidate_command = %event.executable.command,
                            candidate_cgroup_id = cgroup_id,
                            candidate_task_start_ns = proof.map_or(0, |proof| proof.task_start_monotonic_ns),
                            candidate_self_exec_id = proof.map_or(0, |proof| proof.self_exec_id),
                            candidate_inode = file.map_or(0, |file| file.inode),
                            candidate_device_major = file.map_or(0, |file| file.device_major),
                            candidate_device_minor = file.map_or(0, |file| file.device_minor),
                            candidate_path_present = event.executable.path.is_some(),
                            candidate_backing_present = event.executable.backing.is_some(),
                            canonical_route = "suppressed_nonowner",
                            "unpublished exact-current process-exec candidate"
                        );
                    }
                    Err(error) => {
                        status
                            .graph_bridge_candidate_refusals
                            .fetch_add(1, Ordering::Relaxed);
                        debug!(event = "graph_exec_candidate_refused", pid,
                            reason = %error, "observe-only candidate normalization refused");
                    }
                }
            }
        }
    };

    let _shutdown_result = baseline_checkpoint_shutdown.send(true);
    let _alert_shutdown_result = alert_checkpoint_shutdown.send(true);
    if let Some(task) = baseline_checkpoint_task {
        if let Err(error) = task.await {
            warn!(event = "host_baseline_checkpoint_task_error", error = %error);
        }
    }
    if let Some(task) = alert_checkpoint_task {
        if let Err(error) = task.await {
            warn!(event = "alert_history_checkpoint_task_error", error = %error);
        }
    }

    if resolved_exec_graph_binder.is_some()
        || resolved_exec_graph_matches != 0
        || resolved_exec_graph_refusals != 0
        || resolved_exec_graph_unavailable != 0
    {
        info!(
            event = "resolved_exec_graph_comparison_shutdown",
            observe_only = true,
            canonical_published = false,
            graph_matches = resolved_exec_graph_matches,
            graph_refusals = resolved_exec_graph_refusals,
            graph_proof_unavailable = resolved_exec_graph_unavailable,
            "exact source-to-source graph comparison stopped"
        );
    }
    if let Some(source) = resolved_exec_observer.take() {
        match source.current_health() {
            Ok(health) => {
                info!(
                    event = "resolved_exec_observer_shutdown",
                    observe_only = true,
                    events_observed = resolved_exec_events_observed,
                    candidates_observed = resolved_exec_joins_observed,
                    canonical_matches = resolved_exec_canonical_matches,
                    canonical_refusals = resolved_exec_canonical_refusals,
                    canonical_proof_unavailable = resolved_exec_canonical_unavailable,
                    refusals = resolved_exec_refusals,
                    source_failures = resolved_exec_source_failures,
                    source_read_failures = health.source_read_failures,
                    ring_drops = health.ring_drops,
                    "observe-only resolved-exec source stopped"
                );
            }
            Err(error) => warn!(
                event = "resolved_exec_observer_shutdown_health_unavailable",
                error = %error,
                "observe-only source health could not be read at shutdown"
            ),
        }
        drop(source);
    }

    // A shutdown signal must not silently discard already-normalized memory
    // events. Any event still awaiting its lifecycle record is published with
    // explicit unavailable context rather than guessing process identity.
    flush_pending_memory_contexts(&status, &mut pending_memory_contexts, true)?;

    // No client may delay shutdown beyond its two-second deadline. Aborting here
    // also prevents accepting additional work after the signal was observed.
    clients.shutdown().await;
    if let Some(task) = network_task.take() {
        task.abort();
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(event = "network_telemetry_shutdown_error", error = %error),
            Err(error) if error.is_cancelled() => {}
            Err(error) => warn!(event = "network_telemetry_shutdown_task_error", error = %error),
        }
    }
    if let Some(task) = input_task.take() {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = persistence_task.take() {
        task.abort();
        let _ = task.await;
    }
    status.stop_persistence_source("persistence_source_stopped");
    if let Some(task) = interpreter_task.take() {
        task.abort();
        let _ = task.await;
    }
    if let Ok(mut health) = status.interpreter_health.lock() {
        health.active = false;
    }
    if let Ok(mut health) = status.input_access_health.lock() {
        health.active = false;
    }
    if let Some(task) = filesystem_task.take() {
        task.abort();
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(event = "filesystem_telemetry_shutdown_error", error = %error),
            Err(error) if error.is_cancelled() => {}
            Err(error) => warn!(event = "filesystem_telemetry_shutdown_task_error", error = %error),
        }
    }
    if let Some(task) = service_unit_creation_task.take() {
        task.abort();
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(event = "service_unit_creation_shutdown_error", error = %error)
            }
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                warn!(event = "service_unit_creation_shutdown_task_error", error = %error)
            }
        }
    }
    if let Some(worker) = graph_journal.take() {
        let source_clean = graph_bridge
            .as_ref()
            .and_then(|source| source.health().ok())
            .is_some_and(|health| health.source_clean());
        if !source_clean {
            worker.source_failed("ordered graph source unhealthy at shutdown");
        }
        let finish = worker.finish();
        tokio::pin!(finish);
        loop {
            tokio::select! {
                result = &mut finish => {
                    result?;
                    break;
                }
                Some(reply) = journal_health_receiver.recv() => {
                    let clean = check_graph_journal_source_after_sync(&status, &graph_bridge);
                    let _sent = reply.send(clean);
                }
            }
        }
    }
    if let Some(task) = temporary_execution_task.take() {
        task.abort();
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(event = "temporary_execution_shutdown_error", error = %error)
            }
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                warn!(event = "temporary_execution_shutdown_task_error", error = %error)
            }
        }
    }
    if let Some(task) = executable_image_task.take() {
        task.abort();
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(event = "executable_image_shutdown_error", error = %error)
            }
            Err(error) if error.is_cancelled() => {}
            Err(error) => {
                warn!(event = "executable_image_shutdown_task_error", error = %error)
            }
        }
    }
    if checkpoint_host_baseline(Arc::clone(&status)).await? {
        debug!(
            event = "host_baseline_final_checkpoint",
            "final host baseline checkpoint completed"
        );
    }
    if checkpoint_alert_history(Arc::clone(&status)).await? {
        debug!(
            event = "alert_history_final_checkpoint",
            "final alert history checkpoint completed"
        );
    }
    let store_status = Arc::clone(&status);
    let history_status = Arc::clone(&status);
    tokio::task::spawn_blocking(move || history_status.event_history.close())
        .await
        .map_err(|_| "event history shutdown task failed")??;
    tokio::task::spawn_blocking(move || store_status.alerts.flush_local_store())
        .await
        .map_err(|error| format!("local alert-store shutdown task failed: {error}"))??;
    status
        .network_collector_active
        .store(false, Ordering::Relaxed);
    status
        .filesystem_collector_active
        .store(false, Ordering::Relaxed);
    status
        .signal_context_collector_active
        .store(false, Ordering::Relaxed);
    status
        .signal_context_executable_image_active
        .store(false, Ordering::Relaxed);
    status.current_exec_active.store(false, Ordering::Relaxed);
    status.graph_bridge_active.store(false, Ordering::Relaxed);
    Ok(signal_name)
}

async fn next_current_exec_event(
    source: &mut Option<LinuxCurrentExecSource>,
) -> Result<CurrentExecEvent, String> {
    match source {
        Some(source) => source.next_event().await,
        None => std::future::pending().await,
    }
}

async fn next_resolved_exec_event(
    source: &mut Option<LinuxResolvedExecEventSource>,
) -> Result<(ResolvedExecEvent, ResolvedExecHealth), String> {
    match source {
        Some(source) => source.next_event().await,
        None => std::future::pending().await,
    }
}

fn resolved_exec_health_failure(health: Result<ResolvedExecHealth, String>) -> Option<String> {
    match health {
        Ok(health) if health.source_read_failures != 0 || health.ring_drops != 0 => Some(format!(
            "source loss: read={} ring={}",
            health.source_read_failures, health.ring_drops
        )),
        Ok(_) => None,
        Err(error) => Some(error),
    }
}

fn count_resolved_exec_binding_outcome(
    outcome: ObserveOutcome,
    matches: &mut u64,
    refusals: &mut u64,
    unavailable: &mut u64,
) {
    match outcome {
        ObserveOutcome::Pending => {}
        ObserveOutcome::Matched => *matches = matches.saturating_add(1),
        ObserveOutcome::Refused(_) => *refusals = refusals.saturating_add(1),
        ObserveOutcome::ExactProofUnavailable => {
            *unavailable = unavailable.saturating_add(1);
        }
    }
}

fn observe_resolved_exec_canonical(
    source: &mut Option<LinuxResolvedExecEventSource>,
    binder: &mut Option<ResolvedExecObserverBinder>,
    event: &Event,
    matches: &mut u64,
    refusals: &mut u64,
    unavailable: &mut u64,
) -> Result<(), String> {
    let Event::ProcessExec(exec) = event else {
        return Ok(());
    };
    let (Some(source), Some(binder)) = (source.as_ref(), binder.as_mut()) else {
        return Ok(());
    };
    let health = source.current_health()?;
    let outcome = binder
        .canonical(exec.clone(), health)
        .map_err(str::to_owned)?;
    count_resolved_exec_binding_outcome(outcome, matches, refusals, unavailable);
    Ok(())
}

async fn next_graph_bridge_event(
    source: &mut Option<LinuxGraphExecSource>,
    missing_fork_observer: bool,
    ordered_lifecycle_observer: bool,
) -> Result<GraphBridgeInput, String> {
    match source {
        Some(source) if ordered_lifecycle_observer => source
            .next_ordered_lifecycle_event()
            .await
            .map(|record| match record {
                GraphOrderedLifecycleRecord::Exec(exec) => GraphBridgeInput::Exec(exec),
                GraphOrderedLifecycleRecord::Exit(exit) => GraphBridgeInput::Exit(exit),
            }),
        Some(source) if missing_fork_observer => source
            .next_coverage_event()
            .await
            .map(GraphBridgeInput::Exec),
        Some(source) => source
            .next_event()
            .await
            .map(GraphExecCoverageRecord::GraphPresent)
            .map(GraphBridgeInput::Exec),
        None => std::future::pending().await,
    }
}

fn route_canonical_process_exec(
    owner: &mut Option<ExecSourceOwnerGate>,
    event: &Event,
) -> Result<(), String> {
    let Event::ProcessExec(exec) = event else {
        return Ok(());
    };
    let route = owner
        .as_mut()
        .ok_or_else(|| "canonical exec owner is unavailable".to_owned())?
        // Source health is accounted by the collector; this check enforces only
        // the startup-fixed publication route, without changing loss policy.
        .route(ExecSourceOwner::ProcessCollector, exec, true)?;
    if route != ExecSourceRoute::Eligible {
        return Err("process collector lost canonical exec ownership".to_owned());
    }
    Ok(())
}

async fn next_process_event(
    process_telemetry: &mut Option<LinuxProcessEventSource>,
) -> Result<NormalizedProcessEvent, String> {
    match process_telemetry {
        Some(telemetry) => telemetry.next_event().await,
        None => std::future::pending().await,
    }
}

async fn next_exec_argument_event(
    source: &mut Option<LinuxExecArgumentSource>,
) -> Result<ExecArgumentObservation, String> {
    match source {
        Some(source) => source.next_event().await,
        None => std::future::pending().await,
    }
}

async fn next_context_process_event(
    process_telemetry: &mut Option<LinuxContextProcessEventSource>,
) -> Result<NormalizedContextProcessEvent, String> {
    match process_telemetry {
        Some(telemetry) => telemetry.next_event().await,
        None => std::future::pending().await,
    }
}

async fn next_privilege_event(
    privilege_telemetry: &mut Option<LinuxPrivilegeEventSource>,
) -> Result<NormalizedPrivilegeEvent, String> {
    match privilege_telemetry {
        Some(telemetry) => telemetry.next_event().await,
        None => std::future::pending().await,
    }
}

async fn poll_memory(
    memory_telemetry: &mut Option<LinuxMemoryEventSource>,
) -> Result<MemoryPoll, String> {
    match memory_telemetry {
        Some(telemetry) => {
            match timeout(
                MEMORY_KERNEL_HEALTH_REFRESH_INTERVAL,
                telemetry.next_event(),
            )
            .await
            {
                Ok(result) => result.map(Box::new).map(MemoryPoll::Event),
                Err(_) => telemetry.refresh_kernel_health().map(MemoryPoll::Health),
            }
        }
        None => std::future::pending().await,
    }
}

async fn wait_network_task(
    task: &mut Option<JoinHandle<Result<(), String>>>,
) -> Result<Result<(), String>, JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

async fn wait_filesystem_task(
    task: &mut Option<JoinHandle<Result<(), String>>>,
) -> Result<Result<(), String>, JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

async fn wait_executable_image_task(
    task: &mut Option<JoinHandle<Result<(), String>>>,
) -> Result<Result<(), String>, JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

async fn handle_client(
    stream: UnixStream,
    status: Arc<RuntimeStatus>,
    max_request_bytes: usize,
) -> Result<(), String> {
    let credentials = stream
        .peer_cred()
        .map_err(|error| format!("failed to read local peer credentials: {error}"))?;
    let (reader, writer) = stream.into_split();

    let permitted = status.authorization.permits(credentials.uid());
    if !permitted {
        let denied_total = status.record_denied_request();
        // Log the first denial and powers of two thereafter. The counter remains
        // exact while a permission mistake cannot create an unbounded log flood.
        if denied_total.is_power_of_two() {
            warn!(
                event = "ipc_authorization_denied",
                peer_pid = ?credentials.pid(),
                peer_uid = credentials.uid(),
                peer_gid = credentials.gid(),
                denied_total,
                "rejected local control connection"
            );
        }
        return write_response(
            writer,
            &Response::Error(ErrorResponse {
                code: "permission_denied".to_owned(),
                message: "local control access is restricted to the agent owner".to_owned(),
            }),
        )
        .await;
    }

    let mut reader = BufReader::new(reader).take((max_request_bytes + 1) as u64);
    let mut frame = Vec::with_capacity(max_request_bytes.min(4_096));
    let bytes_read = timeout(CLIENT_TIMEOUT, reader.read_until(b'\n', &mut frame))
        .await
        .map_err(|_| "timed out waiting for a complete IPC request".to_owned())?
        .map_err(|error| format!("failed to read request: {error}"))?;

    let response = if bytes_read == 0 {
        Response::Error(ErrorResponse {
            code: "empty_request".to_owned(),
            message: "request was empty".to_owned(),
        })
    } else if bytes_read > max_request_bytes {
        Response::Error(ErrorResponse {
            code: "frame_too_large".to_owned(),
            message: format!("request exceeds {max_request_bytes} bytes"),
        })
    } else {
        while matches!(frame.last(), Some(b'\n' | b'\r')) {
            frame.pop();
        }
        let decoded = serde_json::from_slice::<Request>(&frame);
        match decoded {
            Ok(Request::NetworkIsolationStatus) => Response::NetworkIsolation(
                status.network_isolation.snapshot().without_packet_counts(),
            ),
            Ok(Request::NetworkIsolationHistory) => Response::NetworkIsolation(
                status.network_isolation.snapshot().without_packet_counts(),
            ),
            Ok(Request::NetworkIsolationEvidence { before_generation }) => {
                match status.network_isolation.evidence(before_generation) {
                    Ok(response) => Response::NetworkIsolation(response),
                    Err(reason) => Response::Error(ErrorResponse {
                        code: "network_isolation_unavailable".into(),
                        message: reason.into(),
                    }),
                }
            }
            Ok(Request::NetworkIsolationInspect) => {
                let controller = Arc::clone(&status.network_isolation);
                match tokio::task::spawn_blocking(move || controller.inspect()).await {
                    Ok(Ok(response)) => {
                        Response::NetworkIsolation(response.without_packet_counts())
                    }
                    Ok(Err(reason)) => Response::Error(ErrorResponse {
                        code: "network_isolation_unavailable".into(),
                        message: reason,
                    }),
                    _ => Response::Error(ErrorResponse {
                        code: "network_isolation_unavailable".into(),
                        message: "Network inspection interrupted; inspect again.".into(),
                    }),
                }
            }
            Ok(Request::NetworkIsolationApply { request, detailed }) => {
                let controller = Arc::clone(&status.network_isolation);
                let uid = credentials.uid();
                match tokio::task::spawn_blocking(move || controller.apply(request, uid)).await {
                    Ok(Ok(response)) => Response::NetworkIsolation(if detailed {
                        response
                    } else {
                        response.without_packet_counts()
                    }),
                    Ok(Err(reason)) => Response::Error(ErrorResponse {
                        code: "network_isolation_refused".into(),
                        message: reason,
                    }),
                    _ => Response::Error(ErrorResponse {
                        code: "network_isolation_unconfirmed".into(),
                        message: "Network response interrupted; inspect kernel state and history."
                            .into(),
                    }),
                }
            }
            Ok(Request::WorkloadAudit) => Response::WorkloadAudit(status.workload.snapshot()),
            Ok(Request::WorkloadProfileAudit { profile }) => {
                match status.workload.snapshot_profile(Some(&profile)) {
                    Ok(value) => Response::WorkloadAudit(value),
                    Err(reason) => Response::Error(ErrorResponse {
                        code: "workload_profile_unavailable".into(),
                        message: reason,
                    }),
                }
            }
            Ok(Request::WorkloadProfileSetMode {
                profile,
                mode,
                expected_policy_version,
                expected_mode_generation,
                expected_policy_sha256,
            }) => {
                let workload = Arc::clone(&status.workload);
                let selected = profile.clone();
                match tokio::task::spawn_blocking(move || {
                    workload.set_profile_mode(
                        Some(&selected),
                        mode,
                        expected_policy_version,
                        expected_mode_generation,
                        &expected_policy_sha256,
                    )
                })
                .await
                {
                    Ok(Ok(())) => match status.workload.snapshot_profile(Some(&profile)) {
                        Ok(value) => Response::WorkloadAudit(value),
                        Err(reason) => Response::Error(ErrorResponse {
                            code: "workload_profile_unavailable".into(),
                            message: reason,
                        }),
                    },
                    Ok(Err(reason)) => Response::Error(ErrorResponse {
                        code: "behavior_mode_refused".into(),
                        message: reason,
                    }),
                    _ => Response::Error(ErrorResponse {
                        code: "behavior_mode_refused".into(),
                        message: "Scoped mode change interrupted; refresh this profile.".into(),
                    }),
                }
            }
            Ok(Request::BehaviorPolicySetMode {
                mode,
                expected_policy_version,
                expected_mode_generation,
                expected_policy_sha256,
            }) => {
                let workload = Arc::clone(&status.workload);
                match tokio::task::spawn_blocking(move||workload.set_policy_mode(mode,expected_policy_version,expected_mode_generation,&expected_policy_sha256)).await {
                        Ok(Ok(()))=>Response::WorkloadAudit(status.workload.snapshot()),
                        Ok(Err(reason))=>Response::Error(ErrorResponse{code:"behavior_mode_refused".into(),message:format!("Behavior mode change refused: {reason}")}),
                        _=>Response::Error(ErrorResponse{code:"behavior_mode_refused".into(),message:"Behavior mode change refused; refresh policy status and check the local decision store.".into()}),
                    }
            }
            Ok(Request::Quarantine { request }) => {
                let uid = credentials.uid();
                match tokio::task::spawn_blocking(move || crate::quarantine::execute(request, uid)).await {
                    Ok(Ok(report)) => Response::Quarantine(Box::new(report)),
                    Ok(Err(message)) => Response::Error(ErrorResponse { code: "quarantine_refused".into(), message }),
                    Err(_) => Response::Error(ErrorResponse {
                        code: "quarantine_unknown".into(),
                        message: "Check the quarantine catalog before retrying.".into(),
                    }),
                }
            }
            Ok(Request::Authentication { after, session }) => {
                match status.authentication.page(after, session.as_ref()) {
                    Some(page) => Response::Authentication(Box::new(page)),
                    None => Response::Error(ErrorResponse {
                        code: "authentication_unavailable".into(),
                        message: "Check the requested login session or sequence.".into(),
                    }),
                }
            }
            Ok(Request::IdentityContext { process }) => {
                if process.pid == 0
                    || process.pid > i32::MAX as u32
                    || process.start_time_monotonic_ns == 0
                    || !darkaegis_events::valid_boot_session_id(&process.boot_session_id)
                {
                    Response::Error(ErrorResponse {
                        code: "invalid_identity_context_query".into(),
                        message: "A valid exact process scope is required.".into(),
                    })
                } else {
                    Response::IdentityContext(status.identity_context.query(process))
                }
            }
            Ok(Request::DigestHunt { query }) => {
                let agent = Arc::clone(&status);
                match tokio::task::spawn_blocking(move || agent.hunt_digest(&query)).await {
                    Ok(Ok(response)) => response,
                    Ok(Err(message)) => Response::Error(ErrorResponse {
                        code: "digest_query_unavailable".into(),
                        message,
                    }),
                    Err(_) => Response::Error(ErrorResponse {
                        code: "digest_query_unavailable".into(),
                        message: "Local digest lookup interrupted.".into(),
                    }),
                }
            }
            Ok(Request::EventHistory {
                process,
                before,
                limit,
            }) => {
                if limit == 0
                    || limit > 32
                    || before.is_some_and(|s| s == 0 || s > i64::MAX as u64)
                    || process.as_ref().is_some_and(|p| {
                        p.pid == 0
                            || p.start_time_monotonic_ns == 0
                            || !darkaegis_events::valid_boot_session_id(&p.boot_session_id)
                    })
                {
                    Response::Error(ErrorResponse {
                        code: "invalid_event_history_query".into(),
                        message: "Exact process scope and a 1–32 record limit are required.".into(),
                    })
                } else {
                    let history = Arc::clone(&status);
                    match tokio::task::spawn_blocking(move || {
                        history.event_history.query(process, before, limit)
                    })
                    .await
                    {
                        Ok(Ok(page)) => Response::EventHistory(page),
                        _ => Response::Error(ErrorResponse {
                            code: "event_history_unavailable".into(),
                            message: "Local history read failed or is busy; retry.".into(),
                        }),
                    }
                }
            }
            Ok(Request::ProcessResponseInspect { target }) => {
                let control = Arc::clone(&status.process_responder);
                let pid = credentials
                    .pid()
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                match tokio::task::spawn_blocking(move || control.inspect(target, pid)).await {
                    Ok(result) => Response::ProcessResponse(result),
                    Err(_) => Response::Error(ErrorResponse {
                        code: "response_unavailable".into(),
                        message: "process inspection unavailable".into(),
                    }),
                }
            }
            Ok(Request::ProcessResponseHistory { target }) => {
                match status.process_responder.history(target.as_ref()) {
                    Ok(result) => Response::ProcessResponse(result),
                    Err(error) => Response::Error(ErrorResponse {
                        code: "response_unavailable".into(),
                        message: error,
                    }),
                }
            }
            Ok(Request::ProcessTerminate { request }) => {
                if request.origin == darkaegis_protocol::ProcessResponseOrigin::BehaviorPolicy {
                    return write_response(
                        writer,
                        &Response::Error(ErrorResponse {
                            code: "policy_origin_not_external".into(),
                            message: "Behavior policy authority is internal to the agent.".into(),
                        }),
                    )
                    .await;
                }
                if let Some(pid) = credentials.pid().and_then(|v| u32::try_from(v).ok()) {
                    let control = Arc::clone(&status.process_responder);
                    let uid = credentials.uid();
                    match tokio::task::spawn_blocking(move || control.terminate(request, uid, pid))
                        .await
                    {
                        Ok(Ok(result)) => Response::ProcessResponse(result),
                        Ok(Err(error)) => Response::Error(ErrorResponse {
                            code: "process_response_refused".into(),
                            message: error,
                        }),
                        Err(_) => Response::Error(ErrorResponse {
                            code: "response_unavailable".into(),
                            message: "response interrupted; inspect local history".into(),
                        }),
                    }
                } else {
                    Response::Error(ErrorResponse {
                        code: "peer_identity_unavailable".into(),
                        message: "kernel peer PID unavailable".into(),
                    })
                }
            }
            Ok(Request::Status) => Response::Status(Box::new(status.snapshot())),
            Ok(Request::ProtectionDetails { before_sequence }) => {
                Response::Protection(status.protection.details(before_sequence, false, false))
            }
            Ok(Request::ProtectionJustification { before_sequence }) => {
                Response::Protection(status.protection.details(before_sequence, true, false))
            }

            Ok(Request::ProtectionWithFileWrites) => {
                Response::FileWriteStatus(status.file_write.snapshot())
            }
            Ok(Request::ProtectionPathDecisions { before_sequence }) => {
                Response::Protection(status.protection.details(before_sequence, true, true))
            }
            Ok(Request::Protection) => Response::Protection(status.protection.snapshot()),
            Ok(Request::ProtectionSetMode {
                mode,
                expected_policy_version,
                expected_mode_generation,
            }) => {
                let control = Arc::clone(&status.protection);
                match tokio::task::spawn_blocking(move || {
                    control.set_mode(mode, expected_policy_version, expected_mode_generation)
                })
                .await
                {
                    Ok(Ok(response)) => {
                        info!(
                            event = "protection_mode_control_accepted",
                            peer_uid = credentials.uid(),
                            peer_gid = credentials.gid(),
                            mode = mode.as_str(),
                            expected_policy_version,
                            expected_mode_generation,
                            "authorized local protection mode change accepted"
                        );
                        Response::Protection(response)
                    }
                    Ok(Err(message)) => Response::Error(ErrorResponse {
                        code: "protection_mode_change_failed".to_owned(),
                        message,
                    }),
                    Err(_) => Response::Error(ErrorResponse {
                        code: "protection_mode_change_failed".to_owned(),
                        message: "protection mode worker failed".to_owned(),
                    }),
                }
            }
            Ok(Request::AlertPriority) => {
                let query_status = Arc::clone(&status);
                match tokio::task::spawn_blocking(move || query_status.alerts.priority()).await {
                    Ok(Ok(snapshot)) => Response::AlertPriority(snapshot),
                    Ok(Err(message)) => Response::Error(ErrorResponse {
                        code: "alert_priority_unavailable".to_owned(),
                        message,
                    }),
                    Err(_) => Response::Error(ErrorResponse {
                        code: "alert_priority_unavailable".to_owned(),
                        message: "alert-priority read task failed".to_owned(),
                    }),
                }
            }
            Ok(Request::TestAlert) => match status.alerts.emit_self_test() {
                Ok(outcome) => Response::TestAlert(darkaegis_protocol::TestAlertResponse {
                    protocol_version: PROTOCOL_VERSION,
                    emitted: outcome.emitted,
                    alert_id: outcome.alert_id,
                    suppressed_in_window: outcome.suppressed_in_window,
                    total_emitted: outcome.totals.emitted,
                    total_suppressed: outcome.totals.suppressed,
                }),
                Err(error) => Response::Error(ErrorResponse {
                    code: "alert_emission_failed".to_owned(),
                    message: error,
                }),
            },
            Ok(Request::TestAlertSeverity { severity }) => {
                match status.alerts.emit_self_test_with_severity(severity) {
                    Ok(outcome) => Response::TestAlert(darkaegis_protocol::TestAlertResponse {
                        protocol_version: PROTOCOL_VERSION,
                        emitted: outcome.emitted,
                        alert_id: outcome.alert_id,
                        suppressed_in_window: outcome.suppressed_in_window,
                        total_emitted: outcome.totals.emitted,
                        total_suppressed: outcome.totals.suppressed,
                    }),
                    Err(error) => Response::Error(ErrorResponse {
                        code: "alert_emission_failed".to_owned(),
                        message: error,
                    }),
                }
            }
            Ok(Request::RecentAlerts { limit }) => {
                if limit == 0 || limit > MAX_RECENT_ALERTS {
                    Response::Error(ErrorResponse {
                        code: "invalid_alert_limit".to_owned(),
                        message: format!("alert limit must be between 1 and {MAX_RECENT_ALERTS}"),
                    })
                } else {
                    match status.alerts.recent(usize::from(limit)) {
                        Ok(snapshot) => Response::RecentAlerts(RecentAlertsResponse {
                            protocol_version: PROTOCOL_VERSION,
                            process_lifetime_only: !snapshot.persistence_enabled,
                            persistence_enabled: snapshot.persistence_enabled,
                            persistence_dirty: snapshot.persistence_dirty,
                            checkpoint_failures: snapshot.checkpoint_failures,
                            retention_capacity: RECENT_ALERT_CAPACITY as u16,
                            evicted: snapshot.evicted,
                            alerts: snapshot.alerts,
                        }),
                        Err(message) => Response::Error(ErrorResponse {
                            code: "recent_alerts_unavailable".to_owned(),
                            message,
                        }),
                    }
                }
            }
            Ok(Request::AlertSummariesPage {
                before,
                limit,
                severity,
                rule_id,
                process,
            }) => {
                let valid_id = |value: &str| {
                    !value.is_empty()
                        && value.len() <= MAX_ALERT_QUERY_ID_BYTES
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b':')
                        })
                };
                if limit == 0
                    || limit > MAX_ALERT_SUMMARY_PAGE_SIZE
                    || before.as_deref().is_some_and(|value| !valid_id(value))
                    || rule_id.as_deref().is_some_and(|value| !valid_id(value))
                    || process.as_ref().is_some_and(|value| {
                        value.pid == 0
                            || value.start_time_monotonic_ns == 0
                            || !darkaegis_events::valid_boot_session_id(&value.boot_session_id)
                    })
                {
                    Response::Error(ErrorResponse {
                        code: "invalid_alert_page_query".to_owned(),
                        message: "alert page limit or exact identifier is invalid".to_owned(),
                    })
                } else {
                    match status.alerts.page(
                        before.as_deref(),
                        usize::from(limit),
                        severity,
                        rule_id.as_deref(),
                        process.clone(),
                    ) {
                        Ok(page) => Response::AlertSummariesPage(AlertSummariesPageResponse {
                            protocol_version: PROTOCOL_VERSION,
                            requested_before: before,
                            requested_limit: limit,
                            requested_severity: severity,
                            requested_rule_id: rule_id,
                            requested_process: process,
                            retained: page.retained,
                            matching_retained: page.matching_retained,
                            evicted: page.evicted,
                            persistence_enabled: page.persistence_enabled,
                            persistence_dirty: page.persistence_dirty,
                            checkpoint_failures: page.checkpoint_failures,
                            alerts: page.alerts,
                            next_before: page.next_before,
                        }),
                        Err(message) => Response::Error(ErrorResponse {
                            code: "alert_page_unavailable".to_owned(),
                            message,
                        }),
                    }
                }
            }
            Ok(Request::StoredAlertPage {
                before,
                limit,
                severity,
                rule_id,
                process,
                source_event_id,
            }) => {
                let valid_id = |value: &str| {
                    !value.is_empty()
                        && value.len() <= MAX_ALERT_QUERY_ID_BYTES
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b':')
                        })
                };
                let valid_source_id = |value: &str| {
                    !value.is_empty()
                        && value.len() <= MAX_ALERT_SOURCE_EVENT_ID_BYTES
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b':')
                        })
                };
                if limit == 0
                    || limit > MAX_ALERT_SUMMARY_PAGE_SIZE
                    || before.as_deref().is_some_and(|value| !valid_id(value))
                    || rule_id.as_deref().is_some_and(|value| !valid_id(value))
                    || source_event_id
                        .as_deref()
                        .is_some_and(|value| !valid_source_id(value))
                    || process.as_ref().is_some_and(|value| {
                        value.pid == 0
                            || value.start_time_monotonic_ns == 0
                            || !darkaegis_events::valid_boot_session_id(&value.boot_session_id)
                    })
                {
                    Response::Error(ErrorResponse {
                        code: "invalid_stored_alert_query".to_owned(),
                        message: "stored alert page limit or exact identifier is invalid"
                            .to_owned(),
                    })
                } else if !status.alerts.local_store_status().active {
                    Response::Error(ErrorResponse {
                        code: "stored_alerts_unavailable".to_owned(),
                        message: "the optional local full-alert store is not active".to_owned(),
                    })
                } else {
                    let query_status = Arc::clone(&status);
                    let (query_before, query_rule, query_source) =
                        (before.clone(), rule_id.clone(), source_event_id.clone());
                    let query_process = process.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        query_status.alerts.stored_page(
                            query_before,
                            limit,
                            severity,
                            query_rule,
                            query_process,
                            query_source,
                        )
                    })
                    .await
                    .map_err(|error| format!("local alert-store read task failed: {error}"))
                    .and_then(|result| result);
                    match result {
                        Ok(Some((alerts, next_before))) => {
                            let response = Response::StoredAlertPage(StoredAlertPageResponse {
                                protocol_version: PROTOCOL_VERSION,
                                requested_before: before,
                                requested_limit: limit,
                                requested_severity: severity,
                                requested_rule_id: rule_id,
                                requested_process: process,
                                requested_source_event_id: source_event_id,
                                alerts,
                                next_before,
                            });
                            if serde_json::to_vec(&response).is_ok_and(|encoded| {
                                encoded.len() < darkaegis_protocol::MAX_FRAME_BYTES
                            }) {
                                response
                            } else {
                                Response::Error(ErrorResponse {
                                    code: "stored_alert_page_frame_exceeded".to_owned(),
                                    message:
                                        "stored alert summaries exceed the local response limit"
                                            .to_owned(),
                                })
                            }
                        }
                        Ok(None) => Response::Error(ErrorResponse {
                            code: "stored_alerts_unavailable".to_owned(),
                            message: "the optional local full-alert store is not active".to_owned(),
                        }),
                        Err(message) => Response::Error(ErrorResponse {
                            code: if matches!(
                                message.as_str(),
                                "stored alert cursor is no longer retained"
                                    | "stored alert cursor does not match the filters"
                            ) {
                                "stored_alert_cursor_invalid"
                            } else {
                                "stored_alert_page_unavailable"
                            }
                            .to_owned(),
                            message,
                        }),
                    }
                }
            }
            Ok(Request::AlertDetail { alert_id }) => {
                let valid_id = !alert_id.is_empty()
                    && alert_id.len() <= MAX_ALERT_QUERY_ID_BYTES
                    && alert_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                    });
                if !valid_id {
                    Response::Error(ErrorResponse {
                        code: "invalid_alert_id".to_owned(),
                        message: "alert ID must be an exact agent-generated identifier".to_owned(),
                    })
                } else {
                    let store_enabled = status.alerts.local_store_status().active;
                    let (lookup, summary_only) = match status.alerts.detail(&alert_id) {
                        Ok(AlertDetailLookup::Found(alert)) => (Ok(Some((alert, true))), false),
                        Ok(memory_result) => {
                            let summary_only =
                                matches!(memory_result, AlertDetailLookup::SummaryOnly);
                            let stored = if store_enabled {
                                let query_status = Arc::clone(&status);
                                let query_id = alert_id.clone();
                                tokio::task::spawn_blocking(move || {
                                    query_status.alerts.stored_detail(&query_id)
                                })
                                .await
                                .map_err(|error| {
                                    format!("local alert-store read task failed: {error}")
                                })
                                .and_then(|result| result)
                            } else {
                                Ok(None)
                            };
                            (
                                stored.map(|alert| alert.map(|value| (Box::new(value), false))),
                                summary_only,
                            )
                        }
                        Err(message) => (Err(message), false),
                    };
                    match lookup {
                        Ok(Some((alert, process_lifetime_only))) => {
                            let process_arguments = status.argument_detail_for_alert(&alert);
                            let detail = Response::AlertDetail(Box::new(AlertDetailResponse {
                                protocol_version: PROTOCOL_VERSION,
                                requested_alert_id: alert_id,
                                process_lifetime_only,
                                detail_capacity: ALERT_DETAIL_CAPACITY as u16,
                                alert: *alert,
                                process_arguments,
                            }));
                            if serde_json::to_vec(&detail)
                                .is_ok_and(|encoded| encoded.len() < darkaegis_protocol::MAX_FRAME_BYTES)
                            {
                                detail
                            } else {
                                Response::Error(ErrorResponse {
                                    code: "alert_detail_frame_exceeded".to_owned(),
                                    message: "full alert exceeds the local response limit; consult the local security journal by alert ID".to_owned(),
                                })
                            }
                        }
                        Ok(None) if summary_only => Response::Error(ErrorResponse {
                            code: "alert_detail_not_retained".to_owned(),
                            message: if store_enabled {
                                "only the summary remains; full detail is not retained in the optional local store; consult the local security journal by alert ID"
                            } else {
                                "only the summary remains; full detail is process-lifetime only; consult the local security journal by alert ID"
                            }.to_owned(),
                        }),
                        Ok(None) => Response::Error(ErrorResponse {
                            code: "alert_id_not_retained".to_owned(),
                            message: if store_enabled {
                                "alert ID is not retained in process memory or the optional local store"
                            } else {
                                "alert ID is not retained by this agent process"
                            }.to_owned(),
                        }),
                        Err(message) => Response::Error(ErrorResponse {
                            code: "alert_detail_unavailable".to_owned(),
                            message,
                        }),
                    }
                }
            }
            Ok(Request::FaultEvidence { alert_id, event_id }) => {
                let valid = |value: &str, max: usize| {
                    !value.is_empty()
                        && value.len() <= max
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'-' | b'_' | b'.' | b':')
                        })
                };
                if !valid(&alert_id, MAX_ALERT_QUERY_ID_BYTES)
                    || !valid(&event_id, MAX_ALERT_SOURCE_EVENT_ID_BYTES)
                {
                    Response::Error(ErrorResponse {
                        code: "invalid_fault_evidence_query".to_owned(),
                        message: "exact alert and source-event IDs are required".to_owned(),
                    })
                } else if !status.alerts.local_store_status().fault_evidence_active {
                    Response::Error(ErrorResponse {
                        code: "fault_evidence_unavailable".to_owned(),
                        message: "opt-in local fault-evidence retention is not active".to_owned(),
                    })
                } else {
                    #[cfg(feature = "local-alert-fault-evidence")]
                    {
                        let query_status = Arc::clone(&status);
                        let (query_alert, query_event) = (alert_id.clone(), event_id.clone());
                        let result = tokio::task::spawn_blocking(move || {
                            query_status
                                .alerts
                                .stored_fault_evidence(&query_alert, &query_event)
                        })
                        .await
                        .map_err(|error| format!("local fault-evidence read task failed: {error}"))
                        .and_then(|result| result);
                        match result {
                            Ok(Some(candidate)) => {
                                let projection = candidate
                                    .encode_json()
                                    .map_err(|_| {
                                        "stored fault projection could not be encoded".to_owned()
                                    })
                                    .and_then(|encoded| {
                                        serde_json::from_slice::<
                                            darkaegis_protocol::FaultEvidenceMetadata,
                                        >(&encoded)
                                        .map_err(|_| {
                                            "stored fault projection does not match the IPC schema"
                                                .to_owned()
                                        })
                                    });
                                match projection {
                                    Ok(evidence)
                                        if evidence.alert_id == alert_id
                                            && evidence.event_id == event_id =>
                                    {
                                        let response = Response::FaultEvidence(Box::new(
                                            darkaegis_protocol::FaultEvidenceResponse {
                                                protocol_version: PROTOCOL_VERSION,
                                                requested_alert_id: alert_id,
                                                requested_event_id: event_id,
                                                evidence,
                                            },
                                        ));
                                        if serde_json::to_vec(&response).is_ok_and(|encoded| {
                                            encoded.len() < darkaegis_protocol::MAX_FRAME_BYTES
                                        }) {
                                            response
                                        } else {
                                            Response::Error(ErrorResponse {
                                                code: "fault_evidence_frame_exceeded".to_owned(),
                                                message: "fault projection exceeds the local response limit".to_owned(),
                                            })
                                        }
                                    }
                                    _ => Response::Error(ErrorResponse {
                                        code: "fault_evidence_read_failed".to_owned(),
                                        message: "retained fault projection is invalid".to_owned(),
                                    }),
                                }
                            }
                            Ok(None) => Response::Error(ErrorResponse {
                                code: "fault_evidence_not_retained".to_owned(),
                                message: "this exact cited fault is not retained for the alert"
                                    .to_owned(),
                            }),
                            Err(_) => Response::Error(ErrorResponse {
                                code: "fault_evidence_read_failed".to_owned(),
                                message: "retained fault projection could not be read".to_owned(),
                            }),
                        }
                    }
                    #[cfg(not(feature = "local-alert-fault-evidence"))]
                    {
                        Response::Error(ErrorResponse {
                            code: "fault_evidence_unavailable".to_owned(),
                            message: "this agent build cannot read fault evidence".to_owned(),
                        })
                    }
                }
            }
            Ok(Request::ProcessTree { pid }) => match status.process_tree(pid) {
                Ok(tree) => Response::ProcessTree(tree),
                Err(error) => Response::Error(error),
            },
            Ok(Request::ProcessTreePage { pid, offset, limit }) => {
                match status.process_tree_page(pid, offset, limit) {
                    Ok(page) => Response::ProcessTreePage(page),
                    Err(error) => Response::Error(error),
                }
            }
            Ok(Request::ProcessFeatures { pid }) => match status.process_features(pid) {
                Ok(features) => Response::ProcessFeatures(features),
                Err(error) => Response::Error(error),
            },
            Ok(Request::HostBaselineInspect {
                dimension,
                offset,
                limit,
            }) => match status.inspect_host_baseline(dimension, offset, limit) {
                Ok(inspection) => Response::HostBaselineInspection(Box::new(inspection)),
                Err(error) => Response::Error(error),
            },
            Ok(Request::HostBaselineReset) => match status.reset_host_baseline() {
                Ok(reset) => Response::HostBaselineReset(Box::new(reset)),
                Err(error) => Response::Error(error),
            },
            Ok(Request::HostBaselineMaintenanceStart {
                duration_seconds,
                executable_paths,
            }) => {
                match status.start_host_baseline_maintenance(duration_seconds, executable_paths) {
                    Ok(maintenance) => Response::HostBaselineMaintenance(Box::new(maintenance)),
                    Err(error) => Response::Error(error),
                }
            }
            Ok(Request::HostBaselineMaintenanceStop) => {
                match status.stop_host_baseline_maintenance() {
                    Ok(maintenance) => Response::HostBaselineMaintenance(Box::new(maintenance)),
                    Err(error) => Response::Error(error),
                }
            }
            Ok(Request::Events) => return stream_events(writer, &status).await,
            Err(error) => Response::Error(ErrorResponse {
                code: "invalid_request".to_owned(),
                message: format!("invalid request: {error}"),
            }),
        }
    };

    write_response(writer, &response).await
}

async fn stream_events(mut writer: OwnedWriteHalf, status: &RuntimeStatus) -> Result<(), String> {
    let Some(mut receiver) = status.subscribe_events() else {
        return write_response(
            writer,
            &Response::Error(ErrorResponse {
                code: "telemetry_disabled".to_owned(),
                message: "event telemetry is not enabled".to_owned(),
            }),
        )
        .await;
    };

    write_frame(
        &mut writer,
        &Response::EventStreamStarted(EventStreamStartedResponse {
            protocol_version: PROTOCOL_VERSION,
        }),
    )
    .await?;

    loop {
        match receiver.recv().await {
            Ok(EventStreamRecord::Event(event)) => {
                write_frame(
                    &mut writer,
                    &Response::Event(Box::new(EventResponse {
                        protocol_version: PROTOCOL_VERSION,
                        event: *event,
                    })),
                )
                .await?;
            }
            Ok(EventStreamRecord::SignalContext(context)) => {
                write_frame(
                    &mut writer,
                    &Response::SignalContext(Box::new(SignalContextResponse {
                        protocol_version: PROTOCOL_VERSION,
                        context: *context,
                    })),
                )
                .await?;
            }
            Ok(EventStreamRecord::HostBaselineAssessment(assessment)) => {
                write_frame(
                    &mut writer,
                    &Response::HostBaselineAssessment(Box::new(HostBaselineAssessmentResponse {
                        protocol_version: PROTOCOL_VERSION,
                        assessment: *assessment,
                    })),
                )
                .await?;
            }
            Ok(EventStreamRecord::HostNetworkBaselineAssessment(assessment)) => {
                write_frame(
                    &mut writer,
                    &Response::HostNetworkBaselineAssessment(Box::new(
                        HostNetworkBaselineAssessmentResponse {
                            protocol_version: PROTOCOL_VERSION,
                            assessment: *assessment,
                        },
                    )),
                )
                .await?;
            }
            Ok(EventStreamRecord::HostFileBaselineAssessment(assessment)) => {
                write_frame(
                    &mut writer,
                    &Response::HostFileBaselineAssessment(Box::new(
                        HostFileBaselineAssessmentResponse {
                            protocol_version: PROTOCOL_VERSION,
                            assessment: *assessment,
                        },
                    )),
                )
                .await?;
            }
            Err(RecvError::Lagged(missed_events)) => {
                write_frame(
                    &mut writer,
                    &Response::EventStreamLagged(EventStreamLaggedResponse {
                        protocol_version: PROTOCOL_VERSION,
                        missed_events,
                    }),
                )
                .await?;
            }
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}

async fn write_response(mut writer: OwnedWriteHalf, response: &Response) -> Result<(), String> {
    write_frame(&mut writer, response).await?;
    writer
        .shutdown()
        .await
        .map_err(|error| format!("failed to close response: {error}"))
}

async fn write_frame(writer: &mut OwnedWriteHalf, response: &Response) -> Result<(), String> {
    let mut encoded = serde_json::to_vec(response)
        .map_err(|error| format!("failed to encode response: {error}"))?;
    if encoded.len() + 1 > darkaegis_protocol::MAX_FRAME_BYTES {
        return Err("encoded response exceeds the local IPC frame limit".to_owned());
    }
    encoded.push(b'\n');
    writer
        .write_all(&encoded)
        .await
        .map_err(|error| format!("failed to write response: {error}"))
}
