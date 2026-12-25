//! Deterministic local detection over canonical DarkAegis events.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use darkaegis_events::{
    AlertConfidence, AlertEvidenceStep, AlertEvidenceStepKind, AlertEvidenceStepRelation,
    AlertSeverity, BehaviorCategory, Event, ExecutableImageEvent, ExecutableImagePlatformMetadata,
    FileActivityEvent, FileObjectType, FileOperation, FilePath, FilePathKind, MemoryActivityEvent,
    MemoryBacking, MemoryEvidenceKind, MemoryOperation, MemoryProtection, NetworkConnectEvent,
    NetworkConnectionOutcome, NetworkDirection, PrivilegeChangeEvent, PrivilegeEventKind,
    PrivilegeMechanism, PrivilegeOutcome, ProcessAccessEvent, ProcessAccessOperation,
    ProcessAccessPlatformMetadata, ProcessExecEvent, ProcessFaultCause, ProcessFaultEvent,
    ProcessFaultKind, ProcessIdentity,
};

mod atomic_persistence;

/// Stable identifier for a shell execution whose exact parent is a web server.
pub const WEB_SERVER_SHELL_RULE_ID: &str = "DA-EXEC-WEBSERVER-SHELL";

/// A root-UID shell execution with an exact web-server parent execution.
pub const ROOT_WEB_SERVER_SHELL_RULE_ID: &str = "DA-EXEC-ROOT-WEBSERVER-SHELL";

/// A process terminated after a fault at an unmapped address.
pub const UNMAPPED_ADDRESS_FAULT_RULE_ID: &str = "DA-FAULT-UNMAPPED-ADDRESS";

/// A process terminated after a memory or control-flow protection violation.
pub const PROTECTION_FAULT_RULE_ID: &str = "DA-FAULT-PROTECTION-VIOLATION";

/// Stable identifier for successful execution from a temporary filesystem root.
pub const TEMPORARY_PATH_EXECUTION_RULE_ID: &str = "DA-EXEC-TEMPORARY-PATH";

/// Stable identifier for a downloader-written path that is subsequently executed.
pub const DOWNLOAD_TO_EXECUTE_RULE_ID: &str = "DA-EXEC-DOWNLOAD-TO-EXECUTE";

/// Stable identifier for a non-mediator process changing its real UID to root.
pub const ROOT_REAL_UID_TRANSITION_RULE_ID: &str = "DA-PRIV-ROOT-REAL-UID-TRANSITION";

/// Stable identifier for confirmed acquisition of effective root authority.
pub const EFFECTIVE_ROOT_TRANSITION_RULE_ID: &str = "DA-PRIV-EFFECTIVE-ROOT-TRANSITION";

/// Stable identifier for an executable-memory precursor followed by a fatal fault.
pub const EXECUTABLE_MEMORY_FAULT_RULE_ID: &str = "DA-EXPLOIT-EXECUTABLE-MEMORY-FAULT";

/// Maximum elapsed arrival time between a downloader write and successful execution.
pub const DEFAULT_DOWNLOAD_TO_EXECUTE_WINDOW: Duration = Duration::from_secs(300);

/// Maximum retained downloader processes and pending write candidates.
pub const DEFAULT_DOWNLOAD_TO_EXECUTE_CAPACITY: usize = 1_024;

/// Maximum arrival-time interval between executable-memory and fault evidence.
pub const DEFAULT_EXECUTABLE_MEMORY_FAULT_WINDOW: Duration = Duration::from_secs(300);

/// Maximum exact-generation executable-memory precursors retained at once.
pub const DEFAULT_EXECUTABLE_MEMORY_FAULT_CAPACITY: usize = 1_024;

/// Stable identifier for a write to a systemd service-unit path.
pub const SYSTEMD_SERVICE_WRITE_RULE_ID: &str = "DA-PERSIST-SYSTEMD-SERVICE-WRITE";

/// Stable identifier for creation of a systemd service-unit file.
pub const SYSTEMD_SERVICE_CREATED_RULE_ID: &str = "DA-PERSIST-SYSTEMD-SERVICE-CREATED";

/// Stable identifier for a write to an SSH authorized-keys file.
pub const AUTHORIZED_KEYS_WRITE_RULE_ID: &str = "DA-PERSIST-SSH-AUTHORIZED-KEYS-WRITE";

/// Stable identifier for a write to cron configuration.
pub const CRON_WRITE_RULE_ID: &str = "DA-PERSIST-CRON-WRITE";

/// A rule result ready for the local alert sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectionFinding {
    /// Stable rule identifier.
    pub rule_id: &'static str,
    /// Human-readable rule name.
    pub rule_name: &'static str,
    /// Behavior identified by the rule.
    pub description: &'static str,
    /// Stable internal category for the matched behavior.
    pub behavior_category: BehaviorCategory,
    /// Operational severity assigned to the behavior.
    pub severity: AlertSeverity,
    /// Confidence that the canonical evidence satisfies this rule.
    pub confidence: AlertConfidence,
    /// Exact process generation when supplied by the collector.
    pub process: ProcessIdentity,
    /// Executable label when retained by policy and available to the caller.
    pub process_executable: Option<String>,
    /// Primary canonical event that caused the match.
    pub event_id: String,
    /// Canonical event identifiers supporting the match.
    pub supporting_event_ids: Vec<String>,
    /// Detector-authored meaning and relationship for each cited event.
    pub evidence_steps: Vec<AlertEvidenceStep>,
    /// Exact canonical fault retained only in memory for a cited fault alert.
    /// This is not part of the alert payload or the production alert store.
    pub source_process_fault: Option<Box<ProcessFaultEvent>>,
    /// Observation time in milliseconds since the Unix epoch.
    pub timestamp_unix_ms: u64,
    /// Evidence-specific explanation of the match and its limits.
    pub rationale: String,
}

fn evidence_step(
    event_id: &str,
    kind: AlertEvidenceStepKind,
    relation: AlertEvidenceStepRelation,
) -> AlertEvidenceStep {
    AlertEvidenceStep {
        event_id: event_id.to_owned(),
        kind,
        relation,
    }
}

impl DetectionFinding {
    /// Returns the source fault only when it is the finding's exact primary
    /// event for the same process generation and observation millisecond.
    /// Storage admission must still check consent, boot and retention limits.
    pub fn cited_process_fault(&self) -> Option<&ProcessFaultEvent> {
        let fault = self.source_process_fault.as_deref()?;
        (fault.event_id == self.event_id
            && fault.process == self.process
            && fault.timestamp.observed_unix_ns / 1_000_000 == self.timestamp_unix_ms
            && self.supporting_event_ids.contains(&fault.event_id)
            && fault.validate().is_ok())
        .then_some(fault)
    }
}

/// Current bounded state and loss accounting for multi-event detection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DetectionCorrelationHealth {
    /// Exact-generation downloader processes currently retained.
    pub tracked_downloaders: usize,
    /// Downloader-attributed writes awaiting a matching successful execution.
    pub pending_downloads: usize,
    /// Pending writes removed after their correlation window elapsed.
    pub expired_candidates: u64,
    /// Potential evidence discarded to enforce the configured capacity.
    pub correlation_losses: u64,
    /// Exact-generation executable-memory precursors awaiting a fatal fault.
    pub tracked_executable_memory_precursors: usize,
    /// Fatal faults retained briefly in case their memory precursor arrives later.
    pub tracked_recent_fatal_faults: usize,
    /// Executable-memory precursors removed after their correlation window elapsed.
    pub expired_executable_memory_precursors: u64,
    /// Fatal faults removed after their correlation window elapsed.
    pub expired_recent_fatal_faults: u64,
    /// Exploit-correlation evidence discarded to enforce the configured capacity.
    pub executable_memory_fault_correlation_losses: u64,
    /// Exact-current-executable hardening postures retained as contextual evidence.
    pub tracked_executable_image_postures: usize,
    /// Executable-image postures removed after their correlation window elapsed.
    pub expired_executable_image_postures: u64,
    /// Image posture or exec-boundary evidence discarded to enforce capacity.
    pub executable_image_posture_correlation_losses: u64,
    /// Successful cross-process writes retained as optional target-side context.
    pub tracked_process_access_contexts: usize,
    /// Cross-process write contexts removed after their correlation window elapsed.
    pub expired_process_access_contexts: u64,
    /// Process-access context discarded to enforce correlation capacity.
    pub process_access_context_correlation_losses: u64,
    /// Outbound network records retained as optional same-generation context.
    pub tracked_network_contexts: usize,
    /// Outbound network contexts removed after their correlation window elapsed.
    pub expired_network_contexts: u64,
    /// Outbound network context discarded to enforce correlation capacity.
    pub network_context_correlation_losses: u64,
    /// Successful privilege transitions retained as optional same-generation context.
    pub tracked_privilege_contexts: usize,
    /// Privilege contexts removed after their correlation window elapsed.
    pub expired_privilege_contexts: u64,
    /// Privilege context discarded to enforce correlation capacity.
    pub privilege_context_correlation_losses: u64,
    /// Persistence-capable writes retained as optional same-generation context.
    pub tracked_persistence_contexts: usize,
    /// Persistence contexts removed after their correlation window elapsed.
    pub expired_persistence_contexts: u64,
    /// Persistence context discarded to enforce correlation capacity.
    pub persistence_context_correlation_losses: u64,
}

#[derive(Clone, Debug)]
struct TrackedDownloader {
    process: ProcessIdentity,
    command: String,
    execution_event_id: String,
    network_event_id: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingDownload {
    writer: ProcessIdentity,
    writer_command: String,
    writer_execution_event_id: String,
    network_event_id: Option<String>,
    write_event_id: String,
    boot_session_id: String,
    path: FilePath,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedExecutableMemoryPrecursor {
    process: ProcessIdentity,
    event_id: String,
    boot_session_id: String,
    operation: MemoryOperation,
    protection: MemoryProtection,
    previous_protection: Option<MemoryProtection>,
    backing: MemoryBacking,
    evidence: MemoryEvidenceKind,
    source_monotonic_ns: Option<u64>,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedFatalFault {
    event: ProcessFaultEvent,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedExecutableImagePosture {
    event: ExecutableImageEvent,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedExecBoundary {
    process: ProcessIdentity,
    boot_session_id: String,
    source_monotonic_ns: u64,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedProcessAccessContext {
    event: ProcessAccessEvent,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedNetworkContext {
    event: NetworkConnectEvent,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedPrivilegeContext {
    event: PrivilegeChangeEvent,
    observed_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedPersistenceContext {
    event: FileActivityEvent,
    observed_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecognizedRuntimeClass {
    JavaScript,
    JavaVirtualMachine,
    Dotnet,
    Emulator,
    Debugger,
    Profiler,
    CompatibilityLayer,
}

impl RecognizedRuntimeClass {
    const fn label(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript_runtime",
            Self::JavaVirtualMachine => "java_virtual_machine",
            Self::Dotnet => "dotnet_runtime",
            Self::Emulator => "emulator",
            Self::Debugger => "debugger",
            Self::Profiler => "profiler",
            Self::CompatibilityLayer => "compatibility_layer",
        }
    }
}

/// Bounded stateful correlation over validated canonical events.
///
/// This initial correlator retains only metadata needed to join an exact
/// downloader process, its byte-exact write path, and a later successful
/// execution. It never inspects file contents, packet payloads, or arguments.
#[derive(Debug)]
pub struct DetectionCorrelator {
    window: Duration,
    capacity: usize,
    download_to_execute_enabled: bool,
    executable_memory_fault_enabled: bool,
    executable_image_posture_enabled: bool,
    process_access_context_enabled: bool,
    network_context_enabled: bool,
    privilege_context_enabled: bool,
    persistence_context_enabled: bool,
    downloaders: VecDeque<TrackedDownloader>,
    pending_downloads: VecDeque<PendingDownload>,
    expired_candidates: u64,
    correlation_losses: u64,
    executable_memory_precursors: VecDeque<TrackedExecutableMemoryPrecursor>,
    recent_fatal_faults: VecDeque<TrackedFatalFault>,
    expired_executable_memory_precursors: u64,
    expired_recent_fatal_faults: u64,
    executable_memory_fault_correlation_losses: u64,
    executable_image_postures: VecDeque<TrackedExecutableImagePosture>,
    executable_exec_boundaries: VecDeque<TrackedExecBoundary>,
    expired_executable_image_postures: u64,
    executable_image_posture_correlation_losses: u64,
    process_access_contexts: VecDeque<TrackedProcessAccessContext>,
    expired_process_access_contexts: u64,
    process_access_context_correlation_losses: u64,
    network_contexts: VecDeque<TrackedNetworkContext>,
    expired_network_contexts: u64,
    network_context_correlation_losses: u64,
    privilege_contexts: VecDeque<TrackedPrivilegeContext>,
    expired_privilege_contexts: u64,
    privilege_context_correlation_losses: u64,
    persistence_contexts: VecDeque<TrackedPersistenceContext>,
    expired_persistence_contexts: u64,
    persistence_context_correlation_losses: u64,
}

impl Default for DetectionCorrelator {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_DOWNLOAD_TO_EXECUTE_WINDOW,
            DEFAULT_DOWNLOAD_TO_EXECUTE_CAPACITY,
        )
    }
}

impl DetectionCorrelator {
    /// Creates a correlator with an explicit time window and hard state bound.
    pub fn with_limits(window: Duration, capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            window,
            capacity,
            download_to_execute_enabled: true,
            executable_memory_fault_enabled: true,
            executable_image_posture_enabled: true,
            process_access_context_enabled: true,
            network_context_enabled: true,
            privilege_context_enabled: true,
            persistence_context_enabled: true,
            downloaders: VecDeque::with_capacity(capacity),
            pending_downloads: VecDeque::with_capacity(capacity),
            expired_candidates: 0,
            correlation_losses: 0,
            executable_memory_precursors: VecDeque::with_capacity(capacity),
            recent_fatal_faults: VecDeque::with_capacity(capacity),
            expired_executable_memory_precursors: 0,
            expired_recent_fatal_faults: 0,
            executable_memory_fault_correlation_losses: 0,
            executable_image_postures: VecDeque::with_capacity(capacity),
            executable_exec_boundaries: VecDeque::with_capacity(capacity),
            expired_executable_image_postures: 0,
            executable_image_posture_correlation_losses: 0,
            process_access_contexts: VecDeque::with_capacity(capacity),
            expired_process_access_contexts: 0,
            process_access_context_correlation_losses: 0,
            network_contexts: VecDeque::with_capacity(capacity),
            expired_network_contexts: 0,
            network_context_correlation_losses: 0,
            privilege_contexts: VecDeque::with_capacity(capacity),
            expired_privilege_contexts: 0,
            privilege_context_correlation_losses: 0,
            persistence_contexts: VecDeque::with_capacity(capacity),
            expired_persistence_contexts: 0,
            persistence_context_correlation_losses: 0,
        }
    }

    /// Creates a production correlator for only the explicitly active sources.
    pub fn with_features(
        download_to_execute_enabled: bool,
        executable_memory_fault_enabled: bool,
        executable_image_posture_enabled: bool,
        process_access_context_enabled: bool,
        network_context_enabled: bool,
        privilege_context_enabled: bool,
        persistence_context_enabled: bool,
    ) -> Self {
        let mut correlator = Self::with_limits(
            DEFAULT_DOWNLOAD_TO_EXECUTE_WINDOW,
            DEFAULT_DOWNLOAD_TO_EXECUTE_CAPACITY,
        );
        correlator.download_to_execute_enabled = download_to_execute_enabled;
        correlator.executable_memory_fault_enabled = executable_memory_fault_enabled;
        correlator.executable_image_posture_enabled = executable_image_posture_enabled;
        correlator.process_access_context_enabled = process_access_context_enabled;
        correlator.network_context_enabled = network_context_enabled;
        correlator.privilege_context_enabled = privilege_context_enabled;
        correlator.persistence_context_enabled = persistence_context_enabled;
        correlator
    }

    /// Observes one canonical event at a monotonic userspace arrival time.
    pub fn observe(&mut self, event: &Event, observed_at: Instant) -> Vec<DetectionFinding> {
        self.expire_pending(observed_at);
        let mut findings = Vec::new();

        if self.executable_memory_fault_enabled {
            match event {
                Event::MemoryActivity(event) => {
                    if let Some(finding) =
                        self.observe_executable_memory_precursor(event, observed_at)
                    {
                        findings.push(finding);
                    }
                }
                Event::ProcessFault(event) => {
                    if let Some(finding) = self.observe_process_fault(event, observed_at) {
                        findings.push(finding);
                    }
                }
                Event::ProcessExec(event) => {
                    self.executable_memory_precursors
                        .retain(|candidate| candidate.process.pid != event.process.pid);
                    self.process_access_contexts.retain(|candidate| {
                        candidate.event.actor.pid != event.process.pid
                            && candidate.event.target.pid != event.process.pid
                    });
                    self.network_contexts
                        .retain(|candidate| candidate.event.process.pid != event.process.pid);
                    self.privilege_contexts
                        .retain(|candidate| candidate.event.process.pid != event.process.pid);
                    self.persistence_contexts
                        .retain(|candidate| candidate.event.process.pid != event.process.pid);
                    self.observe_executable_exec_boundary(event, observed_at);
                }
                // Do not clear exact-generation correlation state on exit. Process,
                // memory, and fault records cross independent asynchronous paths,
                // so the exit record can legitimately arrive first. State remains
                // bounded by the time window and capacity.
                Event::ProcessFork(_)
                | Event::ProcessExit(_)
                | Event::NetworkFlow(_)
                | Event::InterpreterActivity(_)
                | Event::IdentityContext(_)
                | Event::FileMutation(_) => {}
                Event::ExecutableImage(event) => {
                    self.observe_executable_image_posture(event, observed_at);
                }
                Event::ProcessAccess(event) => {
                    self.observe_process_access_context(event, observed_at);
                }
                Event::NetworkConnect(event) => {
                    self.observe_network_context(event, observed_at);
                }
                Event::PrivilegeChange(event) => {
                    self.observe_privilege_context(event, observed_at);
                }
                Event::FileActivity(event) => {
                    self.observe_persistence_context(event, observed_at);
                }
            }
        }

        if !self.download_to_execute_enabled {
            return findings;
        }
        match event {
            Event::ProcessExec(event) => self.observe_process_exec(event),
            Event::NetworkConnect(event) => {
                if event.direction == NetworkDirection::Outbound
                    && event.outcome != NetworkConnectionOutcome::Failed
                {
                    if let Some(downloader) = self
                        .downloaders
                        .iter_mut()
                        .find(|candidate| candidate.process == event.process)
                    {
                        downloader.network_event_id = Some(event.event_id.clone());
                    }
                    for pending in self
                        .pending_downloads
                        .iter_mut()
                        .filter(|candidate| candidate.writer == event.process)
                    {
                        pending.network_event_id = Some(event.event_id.clone());
                    }
                }
            }
            Event::FileActivity(event) if event.operation == FileOperation::Executed => {
                if let Some(finding) = self.match_execution(event) {
                    findings.push(finding);
                }
            }
            Event::FileActivity(event) if is_file_write(event) => {
                self.observe_file_write(event, observed_at)
            }
            Event::ProcessFork(_)
            | Event::ExecutableImage(_)
            | Event::ProcessExit(_)
            | Event::ProcessFault(_)
            | Event::PrivilegeChange(_)
            | Event::FileActivity(_)
            | Event::MemoryActivity(_)
            | Event::ProcessAccess(_) => {}
            Event::NetworkFlow(_)
            | Event::InterpreterActivity(_)
            | Event::IdentityContext(_)
            | Event::FileMutation(_) => {}
        }
        findings
    }

    /// Returns current state and cumulative capacity/expiry accounting.
    pub fn health(&self) -> DetectionCorrelationHealth {
        DetectionCorrelationHealth {
            tracked_downloaders: self.downloaders.len(),
            pending_downloads: self.pending_downloads.len(),
            expired_candidates: self.expired_candidates,
            correlation_losses: self.correlation_losses,
            tracked_executable_memory_precursors: self.executable_memory_precursors.len(),
            tracked_recent_fatal_faults: self.recent_fatal_faults.len(),
            expired_executable_memory_precursors: self.expired_executable_memory_precursors,
            expired_recent_fatal_faults: self.expired_recent_fatal_faults,
            executable_memory_fault_correlation_losses: self
                .executable_memory_fault_correlation_losses,
            tracked_executable_image_postures: self.executable_image_postures.len(),
            expired_executable_image_postures: self.expired_executable_image_postures,
            executable_image_posture_correlation_losses: self
                .executable_image_posture_correlation_losses,
            tracked_process_access_contexts: self.process_access_contexts.len(),
            expired_process_access_contexts: self.expired_process_access_contexts,
            process_access_context_correlation_losses: self
                .process_access_context_correlation_losses,
            tracked_network_contexts: self.network_contexts.len(),
            expired_network_contexts: self.expired_network_contexts,
            network_context_correlation_losses: self.network_context_correlation_losses,
            tracked_privilege_contexts: self.privilege_contexts.len(),
            expired_privilege_contexts: self.expired_privilege_contexts,
            privilege_context_correlation_losses: self.privilege_context_correlation_losses,
            tracked_persistence_contexts: self.persistence_contexts.len(),
            expired_persistence_contexts: self.expired_persistence_contexts,
            persistence_context_correlation_losses: self.persistence_context_correlation_losses,
        }
    }

    fn observe_executable_memory_precursor(
        &mut self,
        event: &MemoryActivityEvent,
        observed_at: Instant,
    ) -> Option<DetectionFinding> {
        if event.process.start_time_monotonic_ns.is_none() || !is_executable_memory_precursor(event)
        {
            return None;
        }
        if let Some(position) = self.recent_fatal_faults.iter().rposition(|candidate| {
            candidate.event.host.boot_session_id == event.host.boot_session_id
                && candidate.event.process == event.process
                && memory_precedes_fault(event, &candidate.event)
        }) {
            let fault = self.recent_fatal_faults.remove(position)?.event;
            return Some(self.executable_memory_fault_finding(
                tracked_executable_memory_precursor(event, observed_at),
                &fault,
            ));
        }
        self.executable_memory_precursors.retain(|candidate| {
            candidate.boot_session_id != event.host.boot_session_id
                || candidate.process != event.process
        });
        if self.executable_memory_precursors.len() == self.capacity {
            let _discarded = self.executable_memory_precursors.pop_front();
            self.executable_memory_fault_correlation_losses = self
                .executable_memory_fault_correlation_losses
                .saturating_add(1);
        }
        self.executable_memory_precursors
            .push_back(tracked_executable_memory_precursor(event, observed_at));
        None
    }

    fn observe_process_fault(
        &mut self,
        event: &ProcessFaultEvent,
        observed_at: Instant,
    ) -> Option<DetectionFinding> {
        event.process.start_time_monotonic_ns?;
        let position = self
            .executable_memory_precursors
            .iter()
            .rposition(|candidate| {
                candidate.boot_session_id == event.host.boot_session_id
                    && candidate.process == event.process
                    && precursor_precedes_fault(candidate, event)
            });
        if let Some(position) = position {
            let candidate = self.executable_memory_precursors.remove(position)?;
            return Some(self.executable_memory_fault_finding(candidate, event));
        }

        self.recent_fatal_faults.retain(|candidate| {
            candidate.event.host.boot_session_id != event.host.boot_session_id
                || candidate.event.process != event.process
        });
        if self.recent_fatal_faults.len() == self.capacity {
            let _discarded = self.recent_fatal_faults.pop_front();
            self.executable_memory_fault_correlation_losses = self
                .executable_memory_fault_correlation_losses
                .saturating_add(1);
        }
        self.recent_fatal_faults.push_back(TrackedFatalFault {
            event: event.clone(),
            observed_at,
        });
        None
    }

    fn executable_memory_fault_finding(
        &self,
        candidate: TrackedExecutableMemoryPrecursor,
        event: &ProcessFaultEvent,
    ) -> DetectionFinding {
        let cause = event
            .cause
            .map_or_else(|| "unavailable".to_owned(), |cause| cause.to_string());
        let previous = candidate
            .previous_protection
            .map_or_else(|| "unavailable".to_owned(), memory_protection_label);
        let process_access = self.process_access_contexts.iter().rev().find(|access| {
            access.event.host.boot_session_id == candidate.boot_session_id
                && access.event.target == candidate.process
                && access_precedes_fault(&access.event, event)
        });
        let network = self.network_contexts.iter().rev().find(|context| {
            context.event.host.boot_session_id == candidate.boot_session_id
                && context.event.process == candidate.process
                && network_precedes_fault(&context.event, event)
        });
        let privilege = self.privilege_contexts.iter().rev().find(|context| {
            context.event.host.boot_session_id == candidate.boot_session_id
                && context.event.process == candidate.process
                && privilege_precedes_fault(&context.event, event)
        });
        let persistence = self.persistence_contexts.iter().rev().find(|context| {
            context.event.host.boot_session_id == candidate.boot_session_id
                && context.event.process == candidate.process
                && file_activity_precedes_fault(&context.event, event)
        });
        let image = self.executable_image_postures.iter().rev().find(|posture| {
            posture.event.host.boot_session_id == candidate.boot_session_id
                && posture.event.process == candidate.process
                && matches!(
                    (
                        posture.event.timestamp.source_monotonic_ns,
                        candidate.source_monotonic_ns,
                    ),
                    (Some(image_time), Some(memory_time)) if image_time <= memory_time
                )
        });
        let mut supporting_event_ids = vec![event.event_id.clone(), candidate.event_id.clone()];
        let mut evidence_steps = vec![
            evidence_step(
                &candidate.event_id,
                AlertEvidenceStepKind::ExecutableMemoryOperation,
                AlertEvidenceStepRelation::Correlated,
            ),
            evidence_step(
                &event.event_id,
                AlertEvidenceStepKind::FatalProcessFault,
                AlertEvidenceStepRelation::Trigger,
            ),
        ];
        let process_access_context = process_access.map_or_else(
            || "No successful cross-process write was retained for this exact target generation before the fault. Missing process-access context is not evidence that no access occurred.".to_owned(),
            |access| {
                supporting_event_ids.push(access.event.event_id.clone());
                evidence_steps.push(evidence_step(&access.event.event_id, AlertEvidenceStepKind::CrossProcessAccess, AlertEvidenceStepRelation::ContextOnly));
                format!(
                    "Canonical process-access event '{}' records exact actor pid {} start_monotonic_ns {} performing '{}' through '{}' against this target generation before the fault, with evidence '{}'. The event contains no target address, pointer, transferred byte value, register value, or process-memory content. This access is contextual only and did not change severity or confidence.",
                    access.event.event_id,
                    access.event.actor.pid,
                    access.event.actor.start_time_monotonic_ns.unwrap_or_default(),
                    access.event.operation,
                    process_access_mechanism_label(&access.event),
                    access.event.evidence,
                )
            },
        );
        let network_context = network.map_or_else(
            || "No outbound network record was retained for this exact process generation before the fault. Missing network context is not evidence that no communication occurred.".to_owned(),
            |context| {
                supporting_event_ids.push(context.event.event_id.clone());
                evidence_steps.push(evidence_step(&context.event.event_id, AlertEvidenceStepKind::OutboundConnection, AlertEvidenceStepRelation::ContextOnly));
                format!(
                    "Canonical network event '{}' records an exact-generation outbound '{}' connection to '{}:{}' with outcome '{}' before the fault. It contains endpoint metadata only and no packet payload or transferred content. This network activity is contextual only and did not change severity or confidence.",
                    context.event.event_id,
                    context.event.protocol,
                    context.event.destination.address,
                    context.event.destination.port,
                    context.event.outcome,
                )
            },
        );
        let privilege_context = privilege.map_or_else(
            || "No successful credential transition was retained for this exact process generation before the fault. Missing privilege context is not evidence that no authority change occurred.".to_owned(),
            |context| {
                supporting_event_ids.push(context.event.event_id.clone());
                evidence_steps.push(evidence_step(&context.event.event_id, AlertEvidenceStepKind::PrivilegeTransition, AlertEvidenceStepRelation::ContextOnly));
                let target = context.event.target_identity.as_ref().map_or_else(
                    || "unavailable".to_owned(),
                    |identity| {
                        format!(
                            "uid={},effective_uid={}",
                            identity.user_id,
                            identity.effective_user_id.as_deref().unwrap_or("unavailable"),
                        )
                    },
                );
                format!(
                    "Canonical privilege event '{}' records exact-generation '{}' through '{}' with target '{}' and outcome '{}' before the fault. It proves only the recorded credential transition, not malicious intent. This privilege activity is contextual only and did not change severity or confidence.",
                    context.event.event_id,
                    context.event.event_kind,
                    context.event.mechanism,
                    target,
                    context.event.outcome,
                )
            },
        );
        let persistence_context = persistence.map_or_else(
            || "No persistence-capable file write was retained for this exact process generation before the fault. Missing persistence context is not evidence that no persistence activity occurred.".to_owned(),
            |context| {
                supporting_event_ids.push(context.event.event_id.clone());
                evidence_steps.push(evidence_step(&context.event.event_id, AlertEvidenceStepKind::PersistenceFileWrite, AlertEvidenceStepRelation::ContextOnly));
                format!(
                    "Canonical file event '{}' records exact-generation '{}' activity on persistence-capable path '{}' before the fault by canonical event time. The event contains path metadata only and no file contents. This persistence-capable activity is contextual only and did not change severity or confidence.",
                    context.event.event_id,
                    context.event.operation,
                    context.event.path.escaped_display(),
                )
            },
        );
        let runtime_context = image.map_or_else(
            || "Runtime classification is unavailable because no exact-current-executable image was retained. Unavailable classification is not evidence that the process is unexplained or malicious.".to_owned(),
            |posture| match recognized_runtime_class(&posture.event) {
                Some(class) => format!(
                    "Runtime classification is recognized_system_runtime_candidate with class '{}'. This requires an exact current image under a system path plus root-owned, non-group/world-writable regular-file metadata. It is contextual only: recognition does not prove the activity is expected or benign and did not change severity or confidence.",
                    class.label(),
                ),
                None => "Runtime classification is unexplained by the narrow system-runtime classifier. This means only that the exact image did not satisfy a recognized class and its metadata requirements; it is not evidence of exploitation and did not change severity or confidence.".to_owned(),
            },
        );
        let image_context = image.map_or_else(
            || "No exact-current-executable hardening posture was available. Missing posture is treated as unavailable context, not as evidence of exploitation.".to_owned(),
            |posture| {
                supporting_event_ids.push(posture.event.event_id.clone());
                evidence_steps.push(evidence_step(&posture.event.event_id, AlertEvidenceStepKind::ExecutableImagePosture, AlertEvidenceStepRelation::ContextOnly));
                let control_flow = if posture.event.elf.control_flow_protections.is_empty() {
                    "none_reported".to_owned()
                } else {
                    posture
                        .event
                        .elf
                        .control_flow_protections
                        .iter()
                        .map(|protection| {
                            format!(
                                "{}(declaration={},host_capability={},process_activation={})",
                                protection.mechanism,
                                protection.declared_compatibility,
                                protection.host_capability,
                                protection.process_activation,
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                };
                format!(
                    "Exact-current-executable image event '{}' reports position_independent={}, stack_policy='{}', runtime_stack='{}', relro='{}', control_flow='{}', and evidence='{}'. This posture is contextual only; absent or weak hardening does not prove exploitation and did not change severity or confidence.",
                    posture.event.event_id,
                    posture.event.elf.position_independent,
                    posture.event.elf.stack_policy,
                    posture.event.elf.runtime_stack,
                    posture.event.elf.relro,
                    control_flow,
                    posture.event.evidence,
                )
            },
        );
        DetectionFinding {
            rule_id: EXECUTABLE_MEMORY_FAULT_RULE_ID,
            rule_name: "Executable-memory precursor followed by fatal fault",
            description: "An exact process generation performed a high-signal executable-memory operation and later terminated through a selected fatal fault.",
            behavior_category: BehaviorCategory::ExploitationAndMemoryAbuse,
            severity: AlertSeverity::High,
            confidence: AlertConfidence::Medium,
            process: event.process,
            process_executable: None,
            event_id: event.event_id.clone(),
            supporting_event_ids,
            evidence_steps,
            source_process_fault: Some(Box::new(event.clone())),
            timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
            rationale: format!(
                "Canonical memory event '{}' records {} with protection '{}', previous protection '{}', backing '{}', and evidence '{}'. Canonical fault event '{}' later records fault '{}' with cause '{}' and evidence '{}' for the exact same process generation within {} seconds. {} {} {} {} {} {} The independent signals make this sequence exploit-relevant, but debuggers, profilers, JIT runtimes, and ordinary software faults can produce parts of the same behavior; it does not by itself prove exploitation, injection, persistence, command-and-control, or malicious intent.",
                candidate.event_id,
                candidate.operation,
                memory_protection_label(candidate.protection),
                previous,
                candidate.backing,
                candidate.evidence,
                event.event_id,
                event.fault,
                cause,
                event.evidence,
                self.window.as_secs(),
                process_access_context,
                network_context,
                privilege_context,
                persistence_context,
                image_context,
                runtime_context,
            ),
        }
    }

    fn observe_process_access_context(&mut self, event: &ProcessAccessEvent, observed_at: Instant) {
        if !self.process_access_context_enabled
            || event.operation != ProcessAccessOperation::Write
            || event.actor.start_time_monotonic_ns.is_none()
            || event.target.start_time_monotonic_ns.is_none()
            || event.timestamp.source_monotonic_ns.is_none()
        {
            return;
        }
        self.process_access_contexts.retain(|candidate| {
            candidate.event.host.boot_session_id != event.host.boot_session_id
                || candidate.event.target != event.target
        });
        if self.process_access_contexts.len() == self.capacity {
            let _discarded = self.process_access_contexts.pop_front();
            self.process_access_context_correlation_losses = self
                .process_access_context_correlation_losses
                .saturating_add(1);
        }
        self.process_access_contexts
            .push_back(TrackedProcessAccessContext {
                event: event.clone(),
                observed_at,
            });
    }

    fn observe_network_context(&mut self, event: &NetworkConnectEvent, observed_at: Instant) {
        if !self.network_context_enabled
            || event.direction != NetworkDirection::Outbound
            || event.outcome == NetworkConnectionOutcome::Failed
            || event.process.start_time_monotonic_ns.is_none()
            || event.timestamp.source_monotonic_ns.is_none()
        {
            return;
        }
        self.network_contexts.retain(|candidate| {
            candidate.event.host.boot_session_id != event.host.boot_session_id
                || candidate.event.process != event.process
        });
        if self.network_contexts.len() == self.capacity {
            let _discarded = self.network_contexts.pop_front();
            self.network_context_correlation_losses =
                self.network_context_correlation_losses.saturating_add(1);
        }
        self.network_contexts.push_back(TrackedNetworkContext {
            event: event.clone(),
            observed_at,
        });
    }

    fn observe_privilege_context(&mut self, event: &PrivilegeChangeEvent, observed_at: Instant) {
        if !self.privilege_context_enabled
            || event.event_kind != PrivilegeEventKind::CredentialTransition
            || event.outcome != PrivilegeOutcome::Succeeded
            || event.process.start_time_monotonic_ns.is_none()
            || event.timestamp.source_monotonic_ns.is_none()
        {
            return;
        }
        self.privilege_contexts.retain(|candidate| {
            candidate.event.host.boot_session_id != event.host.boot_session_id
                || candidate.event.process != event.process
        });
        if self.privilege_contexts.len() == self.capacity {
            let _discarded = self.privilege_contexts.pop_front();
            self.privilege_context_correlation_losses =
                self.privilege_context_correlation_losses.saturating_add(1);
        }
        self.privilege_contexts.push_back(TrackedPrivilegeContext {
            event: event.clone(),
            observed_at,
        });
    }

    fn observe_persistence_context(&mut self, event: &FileActivityEvent, observed_at: Instant) {
        if !self.persistence_context_enabled
            || event.process.start_time_monotonic_ns.is_none()
            || !is_persistence_file_write(event)
        {
            return;
        }
        self.persistence_contexts.retain(|candidate| {
            candidate.event.host.boot_session_id != event.host.boot_session_id
                || candidate.event.process != event.process
        });
        if self.persistence_contexts.len() == self.capacity {
            let _discarded = self.persistence_contexts.pop_front();
            self.persistence_context_correlation_losses = self
                .persistence_context_correlation_losses
                .saturating_add(1);
        }
        self.persistence_contexts
            .push_back(TrackedPersistenceContext {
                event: event.clone(),
                observed_at,
            });
    }

    fn observe_executable_exec_boundary(&mut self, event: &ProcessExecEvent, observed_at: Instant) {
        if !self.executable_image_posture_enabled {
            return;
        }
        let Some(source_monotonic_ns) = event.timestamp.source_monotonic_ns else {
            return;
        };
        if event.process.start_time_monotonic_ns.is_none() {
            return;
        }
        self.executable_image_postures.retain(|posture| {
            posture.event.process.pid != event.process.pid
                || (posture.event.host.boot_session_id == event.host.boot_session_id
                    && posture.event.process == event.process
                    && posture.event.timestamp.source_monotonic_ns == Some(source_monotonic_ns))
        });
        self.executable_exec_boundaries
            .retain(|boundary| boundary.process.pid != event.process.pid);
        if self.executable_exec_boundaries.len() == self.capacity {
            let _discarded = self.executable_exec_boundaries.pop_front();
            self.executable_image_posture_correlation_losses = self
                .executable_image_posture_correlation_losses
                .saturating_add(1);
        }
        self.executable_exec_boundaries
            .push_back(TrackedExecBoundary {
                process: event.process,
                boot_session_id: event.host.boot_session_id.clone(),
                source_monotonic_ns,
                observed_at,
            });
    }

    fn observe_executable_image_posture(
        &mut self,
        event: &ExecutableImageEvent,
        observed_at: Instant,
    ) {
        if !self.executable_image_posture_enabled || event.process.start_time_monotonic_ns.is_none()
        {
            return;
        }
        let Some(source_monotonic_ns) = event.timestamp.source_monotonic_ns else {
            return;
        };
        let current_exec_matches = self.executable_exec_boundaries.iter().any(|boundary| {
            boundary.boot_session_id == event.host.boot_session_id
                && boundary.process == event.process
                && boundary.source_monotonic_ns == source_monotonic_ns
        });
        if !current_exec_matches {
            return;
        }
        self.executable_image_postures.retain(|posture| {
            posture.event.host.boot_session_id != event.host.boot_session_id
                || posture.event.process != event.process
        });
        if self.executable_image_postures.len() == self.capacity {
            let _discarded = self.executable_image_postures.pop_front();
            self.executable_image_posture_correlation_losses = self
                .executable_image_posture_correlation_losses
                .saturating_add(1);
        }
        self.executable_image_postures
            .push_back(TrackedExecutableImagePosture {
                event: event.clone(),
                observed_at,
            });
    }

    fn observe_process_exec(&mut self, event: &ProcessExecEvent) {
        self.downloaders
            .retain(|candidate| candidate.process.pid != event.process.pid);
        if event.process.start_time_monotonic_ns.is_none()
            || !is_downloader_command(&event.executable.command)
        {
            return;
        }
        if self.downloaders.len() == self.capacity {
            let _discarded = self.downloaders.pop_front();
            self.correlation_losses = self.correlation_losses.saturating_add(1);
        }
        self.downloaders.push_back(TrackedDownloader {
            process: event.process,
            command: event.executable.command.clone(),
            execution_event_id: event.event_id.clone(),
            network_event_id: None,
        });
    }

    fn observe_file_write(&mut self, event: &FileActivityEvent, observed_at: Instant) {
        if event.object_type != FileObjectType::RegularFile
            || event.process.start_time_monotonic_ns.is_none()
        {
            return;
        }
        let FilePath::UnixBytes { kind, .. } = &event.path else {
            return;
        };
        if *kind != FilePathKind::Absolute {
            return;
        }
        let Some(downloader) = self
            .downloaders
            .iter()
            .find(|candidate| candidate.process == event.process)
            .cloned()
        else {
            return;
        };

        // A later completed write to the same path supersedes older content.
        self.pending_downloads.retain(|candidate| {
            candidate.boot_session_id != event.host.boot_session_id || candidate.path != event.path
        });
        if self.pending_downloads.len() == self.capacity {
            let _discarded = self.pending_downloads.pop_front();
            self.correlation_losses = self.correlation_losses.saturating_add(1);
        }
        self.pending_downloads.push_back(PendingDownload {
            writer: downloader.process,
            writer_command: downloader.command,
            writer_execution_event_id: downloader.execution_event_id,
            network_event_id: downloader.network_event_id,
            write_event_id: event.event_id.clone(),
            boot_session_id: event.host.boot_session_id.clone(),
            path: event.path.clone(),
            observed_at,
        });
    }

    fn match_execution(&mut self, event: &FileActivityEvent) -> Option<DetectionFinding> {
        if event.object_type != FileObjectType::RegularFile
            || event.process.start_time_monotonic_ns.is_none()
        {
            return None;
        }
        let position = self.pending_downloads.iter().rposition(|candidate| {
            candidate.boot_session_id == event.host.boot_session_id && candidate.path == event.path
        })?;
        let candidate = self.pending_downloads.remove(position)?;
        let mut supporting_event_ids = vec![
            event.event_id.clone(),
            candidate.write_event_id.clone(),
            candidate.writer_execution_event_id.clone(),
        ];
        let mut evidence_steps = vec![
            evidence_step(
                &candidate.writer_execution_event_id,
                AlertEvidenceStepKind::DownloaderProcessExecuted,
                AlertEvidenceStepRelation::Correlated,
            ),
            evidence_step(
                &candidate.write_event_id,
                AlertEvidenceStepKind::FileWritten,
                AlertEvidenceStepRelation::Correlated,
            ),
            evidence_step(
                &event.event_id,
                AlertEvidenceStepKind::FileExecuted,
                AlertEvidenceStepRelation::Trigger,
            ),
        ];
        if let Some(network_event_id) = &candidate.network_event_id {
            supporting_event_ids.push(network_event_id.clone());
            evidence_steps.push(evidence_step(
                network_event_id,
                AlertEvidenceStepKind::OutboundConnection,
                AlertEvidenceStepRelation::ContextOnly,
            ));
        }
        let network_context = candidate.network_event_id.as_ref().map_or(
            "No canonical outbound network event was retained for the writer, so remote download is not asserted.",
            |_| "A canonical outbound network event was retained for the writer; packet payloads and transferred content were not collected.",
        );
        Some(DetectionFinding {
            rule_id: DOWNLOAD_TO_EXECUTE_RULE_ID,
            rule_name: "Downloader-written file executed",
            description: "A downloader-labeled process wrote a path that was successfully executed within the correlation window.",
            behavior_category: BehaviorCategory::Execution,
            severity: AlertSeverity::High,
            confidence: AlertConfidence::High,
            process: event.process,
            process_executable: Some(event.path.escaped_display()),
            event_id: event.event_id.clone(),
            supporting_event_ids,
            evidence_steps,
            source_process_fault: None,
            timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
            rationale: format!(
                "The canonical write event '{}' attributes path '{}' to exact {} process pid {} start_monotonic_ns {}, and canonical event '{}' records successful execution of the same byte-exact path within {} seconds. {} The command label and sequence do not by themselves prove malicious intent.",
                candidate.write_event_id,
                event.path.escaped_display(),
                candidate.writer_command,
                candidate.writer.pid,
                candidate.writer.start_time_monotonic_ns.unwrap_or_default(),
                event.event_id,
                self.window.as_secs(),
                network_context,
            ),
        })
    }

    fn expire_pending(&mut self, observed_at: Instant) {
        let before = self.pending_downloads.len();
        self.pending_downloads.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.pending_downloads.len());
        self.expired_candidates = self
            .expired_candidates
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.executable_memory_precursors.len();
        self.executable_memory_precursors.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.executable_memory_precursors.len());
        self.expired_executable_memory_precursors = self
            .expired_executable_memory_precursors
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.recent_fatal_faults.len();
        self.recent_fatal_faults.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.recent_fatal_faults.len());
        self.expired_recent_fatal_faults = self
            .expired_recent_fatal_faults
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.executable_image_postures.len();
        self.executable_image_postures.retain(|posture| {
            observed_at
                .checked_duration_since(posture.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.executable_image_postures.len());
        self.expired_executable_image_postures = self
            .expired_executable_image_postures
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));
        self.executable_exec_boundaries.retain(|boundary| {
            observed_at
                .checked_duration_since(boundary.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });

        let before = self.process_access_contexts.len();
        self.process_access_contexts.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.process_access_contexts.len());
        self.expired_process_access_contexts = self
            .expired_process_access_contexts
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.network_contexts.len();
        self.network_contexts.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.network_contexts.len());
        self.expired_network_contexts = self
            .expired_network_contexts
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.privilege_contexts.len();
        self.privilege_contexts.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.privilege_contexts.len());
        self.expired_privilege_contexts = self
            .expired_privilege_contexts
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));

        let before = self.persistence_contexts.len();
        self.persistence_contexts.retain(|candidate| {
            observed_at
                .checked_duration_since(candidate.observed_at)
                .is_none_or(|elapsed| elapsed <= self.window)
        });
        let expired = before.saturating_sub(self.persistence_contexts.len());
        self.expired_persistence_contexts = self
            .expired_persistence_contexts
            .saturating_add(u64::try_from(expired).unwrap_or(u64::MAX));
    }
}

fn tracked_executable_memory_precursor(
    event: &MemoryActivityEvent,
    observed_at: Instant,
) -> TrackedExecutableMemoryPrecursor {
    TrackedExecutableMemoryPrecursor {
        process: event.process,
        event_id: event.event_id.clone(),
        boot_session_id: event.host.boot_session_id.clone(),
        operation: event.operation,
        protection: event.protection,
        previous_protection: event.previous_protection,
        backing: event.backing,
        evidence: event.evidence,
        source_monotonic_ns: event.timestamp.source_monotonic_ns,
        observed_at,
    }
}

fn precursor_precedes_fault(
    precursor: &TrackedExecutableMemoryPrecursor,
    fault: &ProcessFaultEvent,
) -> bool {
    let Some(precursor_time) = precursor.source_monotonic_ns else {
        return false;
    };
    fault
        .timestamp
        .source_monotonic_ns
        .is_some_and(|fault_time| precursor_time <= fault_time)
}

fn memory_precedes_fault(memory: &MemoryActivityEvent, fault: &ProcessFaultEvent) -> bool {
    match (
        memory.timestamp.source_monotonic_ns,
        fault.timestamp.source_monotonic_ns,
    ) {
        (Some(memory_time), Some(fault_time)) => memory_time <= fault_time,
        _ => false,
    }
}

fn access_precedes_fault(access: &ProcessAccessEvent, fault: &ProcessFaultEvent) -> bool {
    match (
        access.timestamp.source_monotonic_ns,
        fault.timestamp.source_monotonic_ns,
    ) {
        (Some(access_time), Some(fault_time)) => access_time <= fault_time,
        _ => false,
    }
}

fn network_precedes_fault(network: &NetworkConnectEvent, fault: &ProcessFaultEvent) -> bool {
    match (
        network.timestamp.source_monotonic_ns,
        fault.timestamp.source_monotonic_ns,
    ) {
        (Some(network_time), Some(fault_time)) => network_time <= fault_time,
        _ => false,
    }
}

fn privilege_precedes_fault(privilege: &PrivilegeChangeEvent, fault: &ProcessFaultEvent) -> bool {
    match (
        privilege.timestamp.source_monotonic_ns,
        fault.timestamp.source_monotonic_ns,
    ) {
        (Some(privilege_time), Some(fault_time)) => privilege_time <= fault_time,
        _ => false,
    }
}

fn file_activity_precedes_fault(activity: &FileActivityEvent, fault: &ProcessFaultEvent) -> bool {
    match (
        activity.timestamp.source_monotonic_ns,
        fault.timestamp.source_monotonic_ns,
    ) {
        (Some(activity_time), Some(fault_time)) => activity_time <= fault_time,
        _ => activity.timestamp.observed_unix_ns <= fault.timestamp.observed_unix_ns,
    }
}

fn process_access_mechanism_label(event: &ProcessAccessEvent) -> String {
    match &event.platform {
        Some(ProcessAccessPlatformMetadata::Linux(metadata)) => metadata.mechanism.to_string(),
        _ => "unavailable".to_owned(),
    }
}

fn recognized_runtime_class(event: &ExecutableImageEvent) -> Option<RecognizedRuntimeClass> {
    let FilePath::UnixBytes {
        kind: FilePathKind::Absolute,
        value,
    } = &event.path
    else {
        return None;
    };
    let Some(ExecutableImagePlatformMetadata::Linux(metadata)) = event.platform else {
        return None;
    };
    if metadata.owner_uid != 0
        || metadata.mode & 0o170000 != 0o100000
        || metadata.mode & 0o022 != 0
        || !is_system_managed_executable_path(value)
    {
        return None;
    }
    let basename = value.rsplit(|byte| *byte == b'/').next()?;
    match basename {
        b"node" | b"nodejs" => Some(RecognizedRuntimeClass::JavaScript),
        b"java" => Some(RecognizedRuntimeClass::JavaVirtualMachine),
        b"dotnet" => Some(RecognizedRuntimeClass::Dotnet),
        b"gdb" | b"gdbserver" => Some(RecognizedRuntimeClass::Debugger),
        b"perf" => Some(RecognizedRuntimeClass::Profiler),
        b"wine" | b"wine64" | b"wine-preloader" | b"wine64-preloader" | b"wineserver" => {
            Some(RecognizedRuntimeClass::CompatibilityLayer)
        }
        name if name.starts_with(b"qemu-") => Some(RecognizedRuntimeClass::Emulator),
        _ => None,
    }
}

fn is_system_managed_executable_path(path: &[u8]) -> bool {
    [b"/usr/".as_slice(), b"/bin/", b"/sbin/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn is_executable_memory_precursor(event: &MemoryActivityEvent) -> bool {
    if !event.protection.executable {
        return false;
    }
    match event.operation {
        MemoryOperation::MappingCreated => {
            (event.backing == MemoryBacking::Anonymous && event.protection.writable)
                || matches!(
                    event.backing,
                    MemoryBacking::Memfd | MemoryBacking::DeletedFile
                )
        }
        MemoryOperation::ProtectionChanged => {
            event.protection.writable
                || event
                    .previous_protection
                    .is_some_and(|previous| previous.writable && !previous.executable)
        }
    }
}

fn memory_protection_label(protection: MemoryProtection) -> String {
    [
        if protection.readable { 'r' } else { '-' },
        if protection.writable { 'w' } else { '-' },
        if protection.executable { 'x' } else { '-' },
    ]
    .iter()
    .collect()
}

/// Exact retained parent-execution evidence supplied by the behavior graph.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParentExecutionEvidence<'a> {
    /// Exact parent process generation.
    pub process: ProcessIdentity,
    /// Canonical parent execution event identifier.
    pub event_id: &'a str,
    /// Portable command label from the parent execution event.
    pub command: &'a str,
}

/// Optional portable context available while evaluating one canonical event.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DetectionContext<'a> {
    /// Executable label retained for an event-attributed process.
    pub process_executable: Option<&'a str>,
    /// Exact parent execution retained for a process execution event.
    pub parent_execution: Option<ParentExecutionEvidence<'a>>,
}

/// Stateless evaluator for the initial Rust-native rule set.
#[derive(Clone, Copy, Debug, Default)]
pub struct DetectionEngine;

impl DetectionEngine {
    /// Evaluates one validated canonical event in deterministic rule order.
    ///
    /// Optional context is caller-supplied portable graph evidence.
    pub fn evaluate(&self, event: &Event, context: DetectionContext<'_>) -> Vec<DetectionFinding> {
        if let Event::FileMutation(mutation) = event {
            return atomic_persistence::evaluate(mutation, context.process_executable);
        }
        if let Event::ProcessExec(process_event) = event {
            return evaluate_process_execution(process_event, context.parent_execution);
        }
        if let Event::ProcessFault(fault_event) = event {
            return evaluate_process_fault(fault_event);
        }
        if let Event::PrivilegeChange(privilege_event) = event {
            let mut findings =
                evaluate_root_real_uid_transition(privilege_event, context.process_executable);
            findings.extend(evaluate_effective_root_transition(
                privilege_event,
                context.process_executable,
            ));
            return findings;
        }
        let Event::FileActivity(file_event) = event else {
            return Vec::new();
        };
        if file_event.operation == FileOperation::Executed {
            return evaluate_temporary_path_execution(file_event);
        }
        if !is_file_write(file_event) {
            return Vec::new();
        }
        let FilePath::UnixBytes { kind, value } = &file_event.path else {
            return Vec::new();
        };
        if *kind != FilePathKind::Absolute {
            return Vec::new();
        }

        let executable = context.process_executable.map(str::to_owned);
        if is_systemd_service_path(value) {
            if file_event.operation == FileOperation::Created {
                return vec![finding(
                    file_event,
                    executable,
                    RuleMetadata {
                        id: SYSTEMD_SERVICE_CREATED_RULE_ID,
                        name: "Systemd service unit created",
                        description: "A process created a .service file beneath a systemd unit directory.",
                        severity: AlertSeverity::High,
                        confidence: AlertConfidence::High,
                        rationale: "The canonical filesystem event directly records creation of a regular file at a systemd service-unit path. This is persistence-capable behavior, but the event alone does not prove that systemd loaded the unit or that the creator had malicious intent.",
                    },
                )];
            }
            return vec![finding(
                file_event,
                executable,
                RuleMetadata {
                    id: SYSTEMD_SERVICE_WRITE_RULE_ID,
                    name: "Systemd service unit modified",
                    description: "A process wrote a .service file beneath a systemd unit directory.",
                    severity: AlertSeverity::High,
                    confidence: AlertConfidence::High,
                    rationale: "The canonical filesystem event directly records a write to a systemd service-unit path. This is persistence-capable behavior, but the event alone does not prove malicious intent.",
                },
            )];
        }
        if is_authorized_keys_path(value) {
            return vec![finding(
                file_event,
                executable,
                RuleMetadata {
                    id: AUTHORIZED_KEYS_WRITE_RULE_ID,
                    name: "SSH authorized keys modified",
                    description: "A process wrote an SSH authorized_keys or authorized_keys2 file.",
                    severity: AlertSeverity::High,
                    confidence: AlertConfidence::High,
                    rationale: "The canonical filesystem event directly records a write to an SSH authorized-keys file. This can establish persistent access, but legitimate key administration can produce the same behavior.",
                },
            )];
        }
        if is_cron_path(value) {
            return vec![finding(
                file_event,
                executable,
                RuleMetadata {
                    id: CRON_WRITE_RULE_ID,
                    name: "Cron configuration modified",
                    description: "A process wrote a system or user cron configuration file.",
                    severity: AlertSeverity::Medium,
                    confidence: AlertConfidence::High,
                    rationale: "The canonical filesystem event directly records a write to cron configuration. This is persistence-capable behavior, but routine scheduled-task administration can produce the same behavior.",
                },
            )];
        }

        Vec::new()
    }
}

fn evaluate_root_real_uid_transition(
    event: &PrivilegeChangeEvent,
    process_command: Option<&str>,
) -> Vec<DetectionFinding> {
    let Some(command) = process_command else {
        return Vec::new();
    };
    let Some(target) = &event.target_identity else {
        return Vec::new();
    };
    if event.process.start_time_monotonic_ns.is_none()
        || event.event_kind != PrivilegeEventKind::CredentialTransition
        || event.mechanism != PrivilegeMechanism::CredentialSystemCall
        || event.outcome != PrivilegeOutcome::Succeeded
        || event.requesting_identity.user_id == "0"
        || target.user_id != "0"
        || is_privilege_mediator_command(command)
    {
        return Vec::new();
    }

    vec![DetectionFinding {
        rule_id: ROOT_REAL_UID_TRANSITION_RULE_ID,
        rule_name: "Non-mediator process changed real UID to root",
        description: "A process not labeled as a recognized privilege mediator completed a real-UID transition from a non-root identity to root.",
        behavior_category: BehaviorCategory::PrivilegeEscalation,
        severity: AlertSeverity::High,
        confidence: AlertConfidence::High,
        process: event.process,
        process_executable: Some(command.to_owned()),
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone()],
        evidence_steps: vec![evidence_step(
            &event.event_id,
            AlertEvidenceStepKind::PrivilegeTransition,
            AlertEvidenceStepRelation::Trigger,
        )],
        source_process_fault: None,
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: format!(
            "The canonical privilege event records exact process '{}' changing real UID from '{}' to root through a successful credential system call. Recognized mediator commands are excluded. Prior effective and saved IDs, TTY context, capability provenance, and administrator intent are unavailable, so this event does not by itself prove newly gained authority or malicious intent.",
            command, event.requesting_identity.user_id,
        ),
    }]
}

fn evaluate_effective_root_transition(
    event: &PrivilegeChangeEvent,
    process_command: Option<&str>,
) -> Vec<DetectionFinding> {
    let Some(command) = process_command else {
        return Vec::new();
    };
    let Some(target) = &event.target_identity else {
        return Vec::new();
    };
    let Some(requesting_effective_uid) = event.requesting_identity.effective_user_id.as_deref()
    else {
        return Vec::new();
    };
    if event.process.start_time_monotonic_ns.is_none()
        || event.event_kind != PrivilegeEventKind::CredentialTransition
        || event.mechanism != PrivilegeMechanism::CredentialSystemCall
        || event.outcome != PrivilegeOutcome::Succeeded
        // A root-real-UID helper restoring its own effective UID is not an
        // acquisition by a non-root real identity. Keep the canonical event,
        // but do not emit a standalone high-severity alert for that toggle.
        || event.requesting_identity.user_id == "0"
        || target.user_id != event.requesting_identity.user_id
        || requesting_effective_uid == "0"
        || target.effective_user_id.as_deref() != Some("0")
        || is_privilege_mediator_command(command)
    {
        return Vec::new();
    }

    vec![DetectionFinding {
        rule_id: EFFECTIVE_ROOT_TRANSITION_RULE_ID,
        rule_name: "Non-mediator process acquired effective root authority",
        description: "A process with a stable non-root real UID, not labeled as a recognized privilege mediator, completed a confirmed effective-UID transition from non-root to root.",
        behavior_category: BehaviorCategory::PrivilegeEscalation,
        severity: AlertSeverity::High,
        confidence: AlertConfidence::High,
        process: event.process,
        process_executable: Some(command.to_owned()),
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone()],
        evidence_steps: vec![evidence_step(
            &event.event_id,
            AlertEvidenceStepKind::PrivilegeTransition,
            AlertEvidenceStepRelation::Trigger,
        )],
        source_process_fault: None,
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: format!(
            "The canonical privilege event records exact process '{}' with stable non-root real UID '{}' changing effective UID from '{}' to root through a successful credential system call. The requesting effective UID was retained from a prior successful transition for the same process generation. Root-real-UID helper restoration and recognized mediator commands are excluded. Saved IDs, TTY context, capability provenance, and administrator intent remain unavailable, so the event proves acquisition of effective root authority but does not by itself prove malicious intent.",
            command, target.user_id, requesting_effective_uid,
        ),
    }]
}

fn evaluate_temporary_path_execution(event: &FileActivityEvent) -> Vec<DetectionFinding> {
    if event.object_type != FileObjectType::RegularFile {
        return Vec::new();
    }
    let FilePath::UnixBytes { kind, value } = &event.path else {
        return Vec::new();
    };
    if *kind != FilePathKind::Absolute || !is_temporary_execution_path(value) {
        return Vec::new();
    }
    vec![DetectionFinding {
        rule_id: TEMPORARY_PATH_EXECUTION_RULE_ID,
        rule_name: "Execution from temporary path",
        description: "A regular file was successfully executed from a temporary filesystem root.",
        behavior_category: BehaviorCategory::Execution,
        severity: AlertSeverity::Medium,
        confidence: AlertConfidence::High,
        process: event.process,
        process_executable: None,
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone()],
        evidence_steps: vec![evidence_step(
            &event.event_id,
            AlertEvidenceStepKind::TemporaryPathExecuted,
            AlertEvidenceStepRelation::Trigger,
        )],
        source_process_fault: None,
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: format!(
            "The canonical filesystem event correlates a successful execution from temporary path '{}'. Temporary-path execution is security-relevant, but legitimate installers, build systems, and test workloads can produce the same behavior.",
            event.path.escaped_display()
        ),
    }]
}

fn evaluate_process_execution(
    event: &ProcessExecEvent,
    parent: Option<ParentExecutionEvidence<'_>>,
) -> Vec<DetectionFinding> {
    if !is_shell_command(&event.executable.command) {
        return Vec::new();
    }
    let Some(parent) = parent else {
        return Vec::new();
    };
    if event.process.start_time_monotonic_ns.is_none()
        || parent.process.start_time_monotonic_ns.is_none()
        || event.parent != Some(parent.process)
        || parent.event_id == event.event_id
        || !is_web_server_command(parent.command)
    {
        return Vec::new();
    }

    let Some(parent_start) = parent.process.start_time_monotonic_ns else {
        return Vec::new();
    };
    let reported_root = event.user.user_id == "0";
    vec![DetectionFinding {
        rule_id: if reported_root {
            ROOT_WEB_SERVER_SHELL_RULE_ID
        } else {
            WEB_SERVER_SHELL_RULE_ID
        },
        rule_name: if reported_root {
            "Root-UID shell spawned by web server"
        } else {
            "Web server spawned a shell"
        },
        description: if reported_root {
            "A process with a web-server command label directly spawned a shell whose execution reported UID 0."
        } else {
            "A process with a web-server command label directly spawned a shell."
        },
        behavior_category: BehaviorCategory::Execution,
        severity: if reported_root {
            AlertSeverity::Critical
        } else {
            AlertSeverity::High
        },
        confidence: AlertConfidence::High,
        process: event.process,
        process_executable: event
            .executable
            .path
            .clone()
            .or_else(|| Some(event.executable.command.clone())),
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone(), parent.event_id.to_owned()],
        evidence_steps: vec![
            evidence_step(
                parent.event_id,
                AlertEvidenceStepKind::ParentProcessExecuted,
                AlertEvidenceStepRelation::Correlated,
            ),
            evidence_step(
                &event.event_id,
                AlertEvidenceStepKind::ShellExecuted,
                AlertEvidenceStepRelation::Trigger,
            ),
        ],
        source_process_fault: None,
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: format!(
            "The canonical execution event records shell '{}' with reported UID '{}' and exact parent '{}' (pid {}, start_monotonic_ns {}) from canonical event '{}'. This is a high-signal web-process ancestry pattern; reported UID 0 raises urgency when present, but the executions alone do not prove malicious intent or establish that an inbound request caused the shell.",
            event.executable.command,
            event.user.user_id,
            parent.command,
            parent.process.pid,
            parent_start,
            parent.event_id
        ),
    }]
}

fn evaluate_process_fault(event: &ProcessFaultEvent) -> Vec<DetectionFinding> {
    if event.process.start_time_monotonic_ns.is_none()
        || event.fault != ProcessFaultKind::SegmentationViolation
    {
        return Vec::new();
    }
    let (rule_id, rule_name, description, severity) = match event.cause {
        Some(ProcessFaultCause::MemoryAddressNotMapped) => (
            UNMAPPED_ADDRESS_FAULT_RULE_ID,
            "Process terminated at unmapped address",
            "A process terminated after an observed unmapped-address segmentation fault.",
            AlertSeverity::Informational,
        ),
        Some(
            ProcessFaultCause::MemoryAccessViolation
            | ProcessFaultCause::ControlProtectionViolation,
        ) => (
            PROTECTION_FAULT_RULE_ID,
            "Process terminated after protection fault",
            "A process terminated after an observed memory-access or control-flow protection violation.",
            AlertSeverity::Low,
        ),
        None => return Vec::new(),
    };
    vec![DetectionFinding {
        rule_id,
        rule_name,
        description,
        behavior_category: BehaviorCategory::Impact,
        severity,
        confidence: AlertConfidence::Medium,
        process: event.process,
        process_executable: None,
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone()],
        evidence_steps: vec![evidence_step(
            &event.event_id,
            AlertEvidenceStepKind::FatalProcessFault,
            AlertEvidenceStepRelation::Trigger,
        )],
        source_process_fault: Some(Box::new(event.clone())),
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: format!(
            "Canonical fault event '{}' records exact process generation pid {} start_monotonic_ns {} terminating with '{}' and source-correlated cause '{}'. The terminating signal is direct evidence, but generation and cause have correlation limits. This observation alone does not establish exploitation, attacker activity, or why the program faulted.",
            event.event_id,
            event.process.pid,
            event.process.start_time_monotonic_ns.unwrap_or_default(),
            event.fault,
            event
                .cause
                .map_or("unavailable".to_owned(), |cause| cause.to_string()),
        ),
    }]
}

#[derive(Clone, Copy)]
struct RuleMetadata {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    severity: AlertSeverity,
    confidence: AlertConfidence,
    rationale: &'static str,
}

fn finding(
    event: &FileActivityEvent,
    process_executable: Option<String>,
    rule: RuleMetadata,
) -> DetectionFinding {
    DetectionFinding {
        rule_id: rule.id,
        rule_name: rule.name,
        description: rule.description,
        behavior_category: BehaviorCategory::Persistence,
        severity: rule.severity,
        confidence: rule.confidence,
        process: event.process,
        process_executable,
        event_id: event.event_id.clone(),
        supporting_event_ids: vec![event.event_id.clone()],
        evidence_steps: vec![evidence_step(
            &event.event_id,
            AlertEvidenceStepKind::PersistenceFileWrite,
            AlertEvidenceStepRelation::Trigger,
        )],
        source_process_fault: None,
        timestamp_unix_ms: event.timestamp.observed_unix_ns / 1_000_000,
        rationale: rule.rationale.to_owned(),
    }
}

fn is_file_write(event: &FileActivityEvent) -> bool {
    event.object_type == FileObjectType::RegularFile
        && matches!(
            event.operation,
            FileOperation::Created | FileOperation::ContentModified
        )
}

fn is_persistence_file_write(event: &FileActivityEvent) -> bool {
    if !is_file_write(event) {
        return false;
    }
    let FilePath::UnixBytes {
        kind: FilePathKind::Absolute,
        value,
    } = &event.path
    else {
        return false;
    };
    is_systemd_service_path(value) || is_authorized_keys_path(value) || is_cron_path(value)
}

fn is_temporary_execution_path(path: &[u8]) -> bool {
    [
        b"/tmp".as_slice(),
        b"/var/tmp".as_slice(),
        b"/dev/shm".as_slice(),
    ]
    .iter()
    .any(|root| is_descendant(path, root))
}

/// Whether an absolute Unix path identifies a systemd service unit watched by local rules.
pub fn is_systemd_service_path(path: &[u8]) -> bool {
    const ROOTS: [&[u8]; 4] = [
        b"/etc/systemd/system",
        b"/run/systemd/system",
        b"/usr/lib/systemd/system",
        b"/lib/systemd/system",
    ];
    path.ends_with(b".service") && ROOTS.iter().any(|root| is_descendant(path, root))
}

/// Whether an absolute Unix path identifies an SSH authorized-keys file.
pub fn is_authorized_keys_path(path: &[u8]) -> bool {
    path.starts_with(b"/")
        && (path.ends_with(b"/.ssh/authorized_keys") || path.ends_with(b"/.ssh/authorized_keys2"))
}

/// Whether an absolute Unix path identifies system or user cron configuration.
/// Anacron's /var/spool/anacron entries are run timestamps, not job definitions.
pub fn is_cron_path(path: &[u8]) -> bool {
    matches!(path, b"/etc/crontab" | b"/etc/anacrontab")
        || [
            b"/etc/cron.d".as_slice(),
            b"/etc/cron.hourly".as_slice(),
            b"/etc/cron.daily".as_slice(),
            b"/etc/cron.weekly".as_slice(),
            b"/etc/cron.monthly".as_slice(),
            b"/etc/anacron.d".as_slice(),
            b"/var/spool/cron".as_slice(),
        ]
        .iter()
        .any(|root| is_descendant(path, root))
}

fn is_descendant(path: &[u8], root: &[u8]) -> bool {
    path.strip_prefix(root)
        .is_some_and(|suffix| suffix.first() == Some(&b'/'))
}

fn is_web_server_command(command: &str) -> bool {
    matches!(command, "nginx" | "apache2" | "httpd")
}

fn is_shell_command(command: &str) -> bool {
    matches!(command, "sh" | "bash" | "dash")
}

fn is_downloader_command(command: &str) -> bool {
    matches!(command, "curl" | "wget")
}

fn is_privilege_mediator_command(command: &str) -> bool {
    matches!(command, "sudo" | "su" | "doas" | "pkexec")
}

#[cfg(test)]
#[allow(
    clippy::panic,
    reason = "fixture construction failures must identify invalid test assumptions"
)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use darkaegis_events::{
        ControlFlowProtectionMechanism, ControlFlowProtectionObservation, CredentialIdentity,
        EVENT_SCHEMA_VERSION, EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION, ElfHardeningMetadata,
        ElfRelroStatus, ElfStackPolicy, EventTimestamp, EvidenceStrength, ExecutableIdentity,
        ExecutableImageFormat, ExecutableImageRole, FileActivityPlatformMetadata, HostIdentity,
        LinuxExecutableImageMetadata, LinuxFileActivityMetadata, LinuxProcessAccessMechanism,
        LinuxProcessAccessMetadata, LinuxProcessFaultMetadata,
        MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION, NetworkConnectEvent, NetworkEndpoint,
        NetworkTransportProtocol, OperatingSystem, PROCESS_ACCESS_EVENT_SCHEMA_VERSION,
        PROCESS_FAULT_EVENT_SCHEMA_VERSION, PrivilegeChangeEvent, PrivilegeEventKind,
        PrivilegeMechanism, PrivilegeOutcome, ProcessExecEvent, ProcessFaultCause,
        ProcessFaultKind, ProcessFaultPlatformMetadata, ProtectionActivationState,
        ProtectionCapabilityState, ProtectionDeclarationState, RuntimeStackState, UserIdentity,
    };

    use super::*;

    fn file_event(path: &[u8]) -> Event {
        Event::FileActivity(FileActivityEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: "file:boot:123:42:100:1".to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_000,
                source_monotonic_ns: None,
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(100),
            },
            operation: FileOperation::ContentModified,
            path: FilePath::from_unix_bytes(path.to_vec())
                .unwrap_or_else(|error| panic!("test path must be valid: {error}")),
            previous_path: None,
            object_type: FileObjectType::RegularFile,
            platform: Some(FileActivityPlatformMetadata::Linux(
                LinuxFileActivityMetadata {
                    device_id: Some(8),
                    inode: Some(9),
                    mode: Some(0o100600),
                    executable_size_class: None,
                    process_launch_imports: None,
                },
            )),
        })
    }

    fn execution_event(path: &[u8]) -> Event {
        let mut event = file_event(path);
        let Event::FileActivity(file_activity) = &mut event else {
            panic!("fixture must be a file event");
        };
        file_activity.operation = FileOperation::Executed;
        file_activity.platform = Some(FileActivityPlatformMetadata::Linux(
            LinuxFileActivityMetadata {
                device_id: Some(45),
                inode: Some(9),
                mode: Some(0o100700),
                executable_size_class: None,
                process_launch_imports: None,
            },
        ));
        event
    }

    fn process_event(command: &str, parent: ProcessIdentity) -> Event {
        Event::ProcessExec(ProcessExecEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: "exec:boot:200:42:42".to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_000,
                source_monotonic_ns: Some(200),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(200),
            },
            parent: Some(parent),
            user: UserIdentity {
                user_id: "33".to_owned(),
                primary_group_id: Some("33".to_owned()),
            },
            executable: ExecutableIdentity {
                command: command.to_owned(),
                path: None,
                arguments: None,
                backing: None,
                backing_evidence: None,
            },
            platform: None,
        })
    }

    fn downloader_event(command: &str, process: ProcessIdentity) -> Event {
        let mut event = process_event(
            command,
            ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 1,
                start_time_monotonic_ns: Some(1),
            },
        );
        let Event::ProcessExec(execution) = &mut event else {
            panic!("fixture must be a process event");
        };
        execution.event_id = format!(
            "exec:boot:100:{}:{}",
            process.pid,
            process.start_time_monotonic_ns.unwrap_or_default()
        );
        execution.process = process;
        event
    }

    fn attributed_file_event(
        path: &[u8],
        operation: FileOperation,
        process: ProcessIdentity,
        event_id: &str,
    ) -> Event {
        let mut event = file_event(path);
        let Event::FileActivity(activity) = &mut event else {
            panic!("fixture must be a file event");
        };
        activity.event_id = event_id.to_owned();
        activity.process = process;
        activity.operation = operation;
        if operation == FileOperation::Executed {
            activity.platform = Some(FileActivityPlatformMetadata::Linux(
                LinuxFileActivityMetadata {
                    device_id: Some(45),
                    inode: Some(9),
                    mode: Some(0o100700),
                    executable_size_class: None,
                    process_launch_imports: None,
                },
            ));
        }
        event
    }

    fn network_event(process: ProcessIdentity, outcome: NetworkConnectionOutcome) -> Event {
        Event::NetworkConnect(NetworkConnectEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: "network:boot:110:70:70".to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_100,
                source_monotonic_ns: Some(110),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process,
            protocol: NetworkTransportProtocol::Tcp,
            source: (outcome == NetworkConnectionOutcome::Succeeded).then_some(NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 40_000,
                ipv6_scope_id: None,
            }),
            destination: NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                port: 443,
                ipv6_scope_id: None,
            },
            direction: NetworkDirection::Outbound,
            outcome,
        })
    }

    fn privilege_event(requesting_uid: &str, target_uid: &str) -> Event {
        Event::PrivilegeChange(PrivilegeChangeEvent {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: "privilege:boot:300:42:42".to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_000,
                source_monotonic_ns: Some(300),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process: ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 42,
                start_time_monotonic_ns: Some(200),
            },
            event_kind: PrivilegeEventKind::CredentialTransition,
            mechanism: PrivilegeMechanism::CredentialSystemCall,
            mechanism_detail: Some("setuid".to_owned()),
            requesting_identity: CredentialIdentity {
                user_id: requesting_uid.to_owned(),
                effective_user_id: None,
                primary_group_id: Some(requesting_uid.to_owned()),
                effective_group_id: None,
            },
            target_identity: Some(CredentialIdentity {
                user_id: target_uid.to_owned(),
                effective_user_id: None,
                primary_group_id: Some(target_uid.to_owned()),
                effective_group_id: None,
            }),
            outcome: PrivilegeOutcome::Succeeded,
            tty_present: None,
        })
    }

    fn effective_privilege_event(
        requesting_effective_uid: &str,
        target_effective_uid: &str,
    ) -> Event {
        let mut event = privilege_event("65534", "65534");
        let Event::PrivilegeChange(privilege) = &mut event else {
            panic!("fixture must be a privilege event");
        };
        privilege.mechanism_detail = Some("setresuid".to_owned());
        privilege.requesting_identity.effective_user_id = Some(requesting_effective_uid.to_owned());
        privilege
            .target_identity
            .as_mut()
            .unwrap_or_else(|| panic!("fixture target must exist"))
            .effective_user_id = Some(target_effective_uid.to_owned());
        event
    }

    fn executable_memory_event(
        process: ProcessIdentity,
        event_id: &str,
        operation: MemoryOperation,
        backing: MemoryBacking,
        protection: MemoryProtection,
        previous_protection: Option<MemoryProtection>,
        evidence: MemoryEvidenceKind,
    ) -> Event {
        Event::MemoryActivity(MemoryActivityEvent {
            schema_version: MEMORY_ACTIVITY_EVENT_SCHEMA_VERSION,
            event_id: event_id.to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_200,
                source_monotonic_ns: Some(220),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process,
            operation,
            address: 0x7f00_0000,
            length: 4096,
            protection,
            previous_protection,
            backing,
            evidence,
            loaded_library: None,
            platform: None,
        })
    }

    fn process_exec_for(process: ProcessIdentity, source_monotonic_ns: u64) -> Event {
        let mut event = process_event(
            "controlled",
            ProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid: 1,
                start_time_monotonic_ns: Some(1),
            },
        );
        let Event::ProcessExec(execution) = &mut event else {
            panic!("fixture must be a process event");
        };
        execution.event_id = format!(
            "exec:boot:{source_monotonic_ns}:{}:{}",
            process.pid,
            process.start_time_monotonic_ns.unwrap_or_default()
        );
        execution.timestamp.source_monotonic_ns = Some(source_monotonic_ns);
        execution.process = process;
        event
    }

    fn process_access_write_event(
        actor: ProcessIdentity,
        target: ProcessIdentity,
        event_id: &str,
        source_monotonic_ns: u64,
    ) -> Event {
        Event::ProcessAccess(ProcessAccessEvent {
            schema_version: PROCESS_ACCESS_EVENT_SCHEMA_VERSION,
            event_id: event_id.to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_150,
                source_monotonic_ns: Some(source_monotonic_ns),
            },
            actor,
            target,
            operation: ProcessAccessOperation::Write,
            evidence: EvidenceStrength::CorrelatedInference,
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            platform: Some(ProcessAccessPlatformMetadata::Linux(
                LinuxProcessAccessMetadata {
                    write_confirmed: false,
                    tid: actor.pid,
                    mechanism: LinuxProcessAccessMechanism::ProcessVmWritev,
                    ptrace_request: None,
                },
            )),
        })
    }

    fn executable_image_event(process: ProcessIdentity, source_monotonic_ns: u64) -> Event {
        executable_image_event_with_identity(process, source_monotonic_ns, b"/tmp/controlled", None)
    }

    fn executable_image_event_with_identity(
        process: ProcessIdentity,
        source_monotonic_ns: u64,
        path: &[u8],
        metadata: Option<LinuxExecutableImageMetadata>,
    ) -> Event {
        Event::ExecutableImage(ExecutableImageEvent {
            fingerprint: None,
            schema_version: EXECUTABLE_IMAGE_EVENT_SCHEMA_VERSION,
            event_id: format!("image:boot:{source_monotonic_ns}:{}", process.pid,),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_100,
                source_monotonic_ns: Some(source_monotonic_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process,
            role: ExecutableImageRole::MainExecutable,
            path: FilePath::from_unix_bytes(path.to_vec())
                .unwrap_or_else(|error| panic!("image path must be valid: {error}")),
            format: ExecutableImageFormat::Elf,
            backing: None,
            elf: ElfHardeningMetadata {
                position_independent: true,
                stack_policy: ElfStackPolicy::NonExecutable,
                runtime_stack: RuntimeStackState::NonExecutable,
                relro: ElfRelroStatus::Full,
                control_flow_protections: vec![ControlFlowProtectionObservation {
                    mechanism: ControlFlowProtectionMechanism::X86ShadowStack,
                    declared_compatibility: ProtectionDeclarationState::Declared,
                    host_capability: ProtectionCapabilityState::Available,
                    process_activation: ProtectionActivationState::Active,
                }],
            },
            evidence: EvidenceStrength::CorrelatedInference,
            platform: metadata.map(ExecutableImagePlatformMetadata::Linux),
        })
    }

    fn process_fault_event(process: ProcessIdentity, event_id: &str) -> Event {
        process_fault_event_at(process, event_id, 230)
    }

    fn process_fault_event_at(
        process: ProcessIdentity,
        event_id: &str,
        source_monotonic_ns: u64,
    ) -> Event {
        Event::ProcessFault(ProcessFaultEvent {
            schema_version: PROCESS_FAULT_EVENT_SCHEMA_VERSION,
            event_id: event_id.to_owned(),
            timestamp: EventTimestamp {
                observed_unix_ns: 1_750_000_123_456_789_300,
                source_monotonic_ns: Some(source_monotonic_ns),
            },
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: "boot".to_owned(),
            },
            process,
            fault: ProcessFaultKind::SegmentationViolation,
            cause: Some(ProcessFaultCause::MemoryAddressNotMapped),
            evidence: EvidenceStrength::CorrelatedInference,
            platform: ProcessFaultPlatformMetadata::Linux(LinuxProcessFaultMetadata {
                tid: process.pid,
                signal: 11,
                raw_exit_code: 139,
                core_dump_flag: true,
                signal_code: Some(1),
            }),
        })
    }

    #[test]
    fn detects_shell_with_exact_web_server_parent_and_both_events() {
        let parent = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 21,
            start_time_monotonic_ns: Some(100),
        };
        for web_server in ["nginx", "apache2", "httpd"] {
            for shell in ["sh", "bash", "dash"] {
                let matches = DetectionEngine.evaluate(
                    &process_event(shell, parent),
                    DetectionContext {
                        process_executable: None,
                        parent_execution: Some(ParentExecutionEvidence {
                            process: parent,
                            event_id: "exec:boot:100:21:21",
                            command: web_server,
                        }),
                    },
                );

                assert_eq!(matches.len(), 1);
                let finding = &matches[0];
                assert_eq!(finding.rule_id, WEB_SERVER_SHELL_RULE_ID);
                assert_eq!(finding.behavior_category, BehaviorCategory::Execution);
                assert_eq!(finding.severity, AlertSeverity::High);
                assert_eq!(finding.confidence, AlertConfidence::High);
                assert_eq!(finding.process.pid, 42);
                assert_eq!(finding.process.start_time_monotonic_ns, Some(200));
                assert_eq!(finding.process_executable.as_deref(), Some(shell));
                assert_eq!(
                    finding.supporting_event_ids,
                    ["exec:boot:200:42:42", "exec:boot:100:21:21"]
                );
                assert_eq!(finding.evidence_steps.len(), 2);
                assert_eq!(
                    finding.evidence_steps[0].kind,
                    AlertEvidenceStepKind::ParentProcessExecuted
                );
                assert_eq!(
                    finding.evidence_steps[1].kind,
                    AlertEvidenceStepKind::ShellExecuted
                );
                assert!(finding.rationale.contains(web_server));
                assert!(finding.rationale.contains("do not prove malicious intent"));
            }
        }
    }

    #[test]
    fn root_uid_web_server_shell_is_critical_only_with_exact_parent() {
        let parent = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 21,
            start_time_monotonic_ns: Some(100),
        };
        let mut execution = process_event("dash", parent);
        let Event::ProcessExec(exec) = &mut execution else {
            unreachable!()
        };
        exec.user.user_id = "0".to_owned();
        execution.validate().expect("root execution fixture");
        let context = DetectionContext {
            parent_execution: Some(ParentExecutionEvidence {
                process: parent,
                event_id: "exec:boot:100:21:21",
                command: "nginx",
            }),
            ..DetectionContext::default()
        };
        let findings = DetectionEngine.evaluate(&execution, context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, ROOT_WEB_SERVER_SHELL_RULE_ID);
        assert_eq!(findings[0].severity, AlertSeverity::Critical);
        assert_eq!(findings[0].supporting_event_ids.len(), 2);
        assert!(
            findings[0]
                .rationale
                .contains("do not prove malicious intent")
        );

        assert!(
            DetectionEngine
                .evaluate(&execution, DetectionContext::default())
                .is_empty()
        );
    }

    #[test]
    fn selected_fatal_faults_have_truthful_low_and_informational_rules() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(200),
        };
        let mut fault = process_fault_event(process, "fault:boot:230:90:90");
        fault.validate().expect("unmapped-address fixture");
        let info = DetectionEngine.evaluate(&fault, DetectionContext::default());
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].rule_id, UNMAPPED_ADDRESS_FAULT_RULE_ID);
        assert_eq!(info[0].severity, AlertSeverity::Informational);
        assert_eq!(
            info[0].evidence_steps[0].kind,
            AlertEvidenceStepKind::FatalProcessFault
        );
        assert!(info[0].cited_process_fault().is_some());

        let Event::ProcessFault(event) = &mut fault else {
            unreachable!()
        };
        event.cause = Some(ProcessFaultCause::MemoryAccessViolation);
        let ProcessFaultPlatformMetadata::Linux(platform) = &mut event.platform else {
            unreachable!()
        };
        platform.signal_code = Some(2);
        fault.validate().expect("protection-fault fixture");
        let low = DetectionEngine.evaluate(&fault, DetectionContext::default());
        assert_eq!(low.len(), 1);
        assert_eq!(low[0].rule_id, PROTECTION_FAULT_RULE_ID);
        assert_eq!(low[0].severity, AlertSeverity::Low);
        assert!(low[0].rationale.contains("does not establish exploitation"));

        let Event::ProcessFault(event) = &mut fault else {
            unreachable!()
        };
        event.cause = Some(ProcessFaultCause::ControlProtectionViolation);
        let ProcessFaultPlatformMetadata::Linux(platform) = &mut event.platform else {
            unreachable!()
        };
        platform.signal_code = Some(10);
        fault.validate().expect("control-protection fixture");
        let control_protection = DetectionEngine.evaluate(&fault, DetectionContext::default());
        assert_eq!(control_protection.len(), 1);
        assert_eq!(control_protection[0].rule_id, PROTECTION_FAULT_RULE_ID);
        assert_eq!(control_protection[0].severity, AlertSeverity::Low);

        let Event::ProcessFault(event) = &mut fault else {
            unreachable!()
        };
        event.cause = None;
        let ProcessFaultPlatformMetadata::Linux(platform) = &mut event.platform else {
            unreachable!()
        };
        platform.signal_code = None;
        fault.validate().expect("unknown-cause fixture");
        assert!(
            DetectionEngine
                .evaluate(&fault, DetectionContext::default())
                .is_empty()
        );
    }

    #[test]
    fn detects_non_mediator_real_uid_transition_to_root_with_explicit_limits() {
        let matches = DetectionEngine.evaluate(
            &privilege_event("65534", "0"),
            DetectionContext {
                process_executable: Some("da-priv-root"),
                ..DetectionContext::default()
            },
        );

        assert_eq!(matches.len(), 1);
        let finding = &matches[0];
        assert_eq!(finding.rule_id, ROOT_REAL_UID_TRANSITION_RULE_ID);
        assert_eq!(
            finding.behavior_category,
            BehaviorCategory::PrivilegeEscalation
        );
        assert_eq!(finding.severity, AlertSeverity::High);
        assert_eq!(finding.confidence, AlertConfidence::High);
        assert_eq!(finding.process.start_time_monotonic_ns, Some(200));
        assert_eq!(finding.process_executable.as_deref(), Some("da-priv-root"));
        assert_eq!(
            finding.supporting_event_ids,
            std::slice::from_ref(&finding.event_id)
        );
        assert!(finding.rationale.contains("real UID"));
        assert!(finding.rationale.contains("Prior effective and saved IDs"));
        assert!(finding.rationale.contains("does not by itself prove"));
    }

    #[test]
    fn root_real_uid_rule_excludes_mediators_and_unsupported_identity_evidence() {
        for command in ["sudo", "su", "doas", "pkexec"] {
            assert!(
                DetectionEngine
                    .evaluate(
                        &privilege_event("1000", "0"),
                        DetectionContext {
                            process_executable: Some(command),
                            ..DetectionContext::default()
                        },
                    )
                    .is_empty()
            );
        }
        for (requesting, target) in [("0", "0"), ("1000", "1001")] {
            assert!(
                DetectionEngine
                    .evaluate(
                        &privilege_event(requesting, target),
                        DetectionContext {
                            process_executable: Some("da-priv-root"),
                            ..DetectionContext::default()
                        },
                    )
                    .is_empty()
            );
        }
        assert!(
            DetectionEngine
                .evaluate(&privilege_event("1000", "0"), DetectionContext::default())
                .is_empty()
        );

        let mut effective_only = privilege_event("1000", "1000");
        let Event::PrivilegeChange(event) = &mut effective_only else {
            panic!("fixture must be a privilege event");
        };
        event
            .target_identity
            .as_mut()
            .unwrap_or_else(|| panic!("fixture target must exist"))
            .effective_user_id = Some("0".to_owned());
        assert!(
            DetectionEngine
                .evaluate(
                    &effective_only,
                    DetectionContext {
                        process_executable: Some("da-priv-root"),
                        ..DetectionContext::default()
                    },
                )
                .is_empty()
        );
    }

    #[test]
    fn detects_confirmed_non_mediator_effective_root_acquisition() {
        let matches = DetectionEngine.evaluate(
            &effective_privilege_event("65534", "0"),
            DetectionContext {
                process_executable: Some("da-effective-root"),
                ..DetectionContext::default()
            },
        );

        assert_eq!(matches.len(), 1);
        let finding = &matches[0];
        assert_eq!(finding.rule_id, EFFECTIVE_ROOT_TRANSITION_RULE_ID);
        assert_eq!(
            finding.behavior_category,
            BehaviorCategory::PrivilegeEscalation
        );
        assert_eq!(finding.severity, AlertSeverity::High);
        assert_eq!(finding.confidence, AlertConfidence::High);
        assert!(finding.rationale.contains("effective UID"));
        assert!(finding.rationale.contains("proves acquisition"));
        assert!(
            finding
                .rationale
                .contains("does not by itself prove malicious intent")
        );
    }

    #[test]
    fn effective_root_rule_requires_both_confirmed_effective_identities() {
        for (requesting, target) in [
            (None, Some("0")),
            (Some("0"), Some("0")),
            (Some("65534"), None),
            (Some("65534"), Some("1000")),
        ] {
            let mut event = effective_privilege_event("65534", "0");
            let Event::PrivilegeChange(privilege) = &mut event else {
                panic!("fixture must be a privilege event");
            };
            privilege.requesting_identity.effective_user_id = requesting.map(str::to_owned);
            privilege
                .target_identity
                .as_mut()
                .unwrap_or_else(|| panic!("fixture target must exist"))
                .effective_user_id = target.map(str::to_owned);
            assert!(
                DetectionEngine
                    .evaluate(
                        &event,
                        DetectionContext {
                            process_executable: Some("da-effective-root"),
                            ..DetectionContext::default()
                        },
                    )
                    .is_empty()
            );
        }
        assert!(
            DetectionEngine
                .evaluate(
                    &effective_privilege_event("65534", "0"),
                    DetectionContext {
                        process_executable: Some("sudo"),
                        ..DetectionContext::default()
                    },
                )
                .is_empty()
        );
    }

    #[test]
    fn effective_root_rule_does_not_alert_on_root_owned_helper_restoration() {
        for (requesting_real_uid, target_real_uid) in
            [("0", "0"), ("65534", "0"), ("65534", "1000")]
        {
            let mut event = effective_privilege_event("1000", "0");
            let Event::PrivilegeChange(privilege) = &mut event else {
                panic!("fixture must be a privilege event");
            };
            privilege.requesting_identity.user_id = requesting_real_uid.to_owned();
            privilege
                .target_identity
                .as_mut()
                .unwrap_or_else(|| panic!("fixture target must exist"))
                .user_id = target_real_uid.to_owned();
            let findings = DetectionEngine.evaluate(
                &event,
                DetectionContext {
                    process_executable: Some("sshd-session"),
                    ..DetectionContext::default()
                },
            );
            assert!(
                !findings
                    .iter()
                    .any(|finding| { finding.rule_id == EFFECTIVE_ROOT_TRANSITION_RULE_ID })
            );
        }
        // This is an identity-semantic boundary, not an executable-name
        // allowlist. A non-root-real-UID actor is still reported even when
        // its short command label is `sshd-session`.
        let findings = DetectionEngine.evaluate(
            &effective_privilege_event("1000", "0"),
            DetectionContext {
                process_executable: Some("sshd-session"),
                ..DetectionContext::default()
            },
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, EFFECTIVE_ROOT_TRANSITION_RULE_ID);
    }

    #[test]
    fn web_server_shell_rule_rejects_inexact_or_near_match_ancestry() {
        let parent = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 21,
            start_time_monotonic_ns: Some(100),
        };
        let shell = process_event("dash", parent);
        assert!(
            DetectionEngine
                .evaluate(&shell, DetectionContext::default())
                .is_empty()
        );

        for (parent_process, parent_command) in [
            (parent, "nginx-helper"),
            (
                ProcessIdentity {
                    generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                    pid: 21,
                    start_time_monotonic_ns: Some(101),
                },
                "nginx",
            ),
        ] {
            assert!(
                DetectionEngine
                    .evaluate(
                        &shell,
                        DetectionContext {
                            process_executable: None,
                            parent_execution: Some(ParentExecutionEvidence {
                                process: parent_process,
                                event_id: "exec:boot:100:21:21",
                                command: parent_command,
                            }),
                        },
                    )
                    .is_empty()
            );
        }

        let non_shell = process_event("python3", parent);
        assert!(
            DetectionEngine
                .evaluate(
                    &non_shell,
                    DetectionContext {
                        process_executable: None,
                        parent_execution: Some(ParentExecutionEvidence {
                            process: parent,
                            event_id: "exec:boot:100:21:21",
                            command: "nginx",
                        }),
                    },
                )
                .is_empty()
        );
    }

    #[test]
    fn detects_successful_execution_from_each_temporary_root() {
        for path in [
            b"/tmp/controlled".as_slice(),
            b"/var/tmp/nested/controlled".as_slice(),
            b"/dev/shm/controlled-\xff".as_slice(),
        ] {
            let matches =
                DetectionEngine.evaluate(&execution_event(path), DetectionContext::default());
            assert_eq!(matches.len(), 1);
            let finding = &matches[0];
            assert_eq!(finding.rule_id, TEMPORARY_PATH_EXECUTION_RULE_ID);
            assert_eq!(finding.behavior_category, BehaviorCategory::Execution);
            assert_eq!(finding.severity, AlertSeverity::Medium);
            assert_eq!(finding.confidence, AlertConfidence::High);
            assert_eq!(finding.process.start_time_monotonic_ns, Some(100));
            assert_eq!(finding.supporting_event_ids.len(), 1);
            assert_eq!(finding.supporting_event_ids[0], finding.event_id);
            assert!(finding.rationale.contains("successful execution"));
            assert!(finding.rationale.contains("legitimate installers"));
        }
    }

    #[test]
    fn temporary_execution_rule_rejects_near_roots_writes_and_directories() {
        for path in [
            b"/tmpish/controlled".as_slice(),
            b"/var/tmpish/controlled".as_slice(),
            b"/dev/shmemory/controlled".as_slice(),
            b"/opt/controlled".as_slice(),
        ] {
            assert!(
                DetectionEngine
                    .evaluate(&execution_event(path), DetectionContext::default())
                    .is_empty()
            );
        }
        assert!(
            DetectionEngine
                .evaluate(&file_event(b"/tmp/controlled"), DetectionContext::default())
                .is_empty()
        );
        let mut directory = execution_event(b"/tmp/controlled");
        let Event::FileActivity(file_activity) = &mut directory else {
            panic!("fixture must be a file event");
        };
        file_activity.object_type = FileObjectType::Directory;
        assert!(
            DetectionEngine
                .evaluate(&directory, DetectionContext::default())
                .is_empty()
        );
    }

    #[test]
    fn detects_systemd_service_write_with_complete_rule_evidence() {
        let matches = DetectionEngine.evaluate(
            &file_event(b"/etc/systemd/system/example.service"),
            DetectionContext {
                process_executable: Some("installer"),
                ..DetectionContext::default()
            },
        );

        assert_eq!(matches.len(), 1);
        let finding = &matches[0];
        assert_eq!(finding.rule_id, SYSTEMD_SERVICE_WRITE_RULE_ID);
        assert_eq!(finding.behavior_category, BehaviorCategory::Persistence);
        assert_eq!(finding.severity, AlertSeverity::High);
        assert_eq!(finding.confidence, AlertConfidence::High);
        assert_eq!(finding.process.pid, 42);
        assert_eq!(finding.process.start_time_monotonic_ns, Some(100));
        assert_eq!(finding.process_executable.as_deref(), Some("installer"));
        assert_eq!(finding.event_id, "file:boot:123:42:100:1");
        assert_eq!(finding.supporting_event_ids, vec![finding.event_id.clone()]);
        assert_eq!(finding.timestamp_unix_ms, 1_750_000_123_456);
        assert!(
            finding
                .rationale
                .contains("does not prove malicious intent")
        );
    }

    #[test]
    fn distinguishes_systemd_service_creation_from_modification() {
        let mut event = file_event(b"/etc/systemd/system/new-example.service");
        let Event::FileActivity(file_activity) = &mut event else {
            panic!("fixture must be a file event");
        };
        file_activity.operation = FileOperation::Created;

        let matches = DetectionEngine.evaluate(&event, DetectionContext::default());

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, SYSTEMD_SERVICE_CREATED_RULE_ID);
        assert_eq!(matches[0].behavior_category, BehaviorCategory::Persistence);
        assert_eq!(matches[0].rule_name, "Systemd service unit created");
        assert!(matches[0].rationale.contains("does not prove"));

        let modified = DetectionEngine.evaluate(
            &file_event(b"/etc/systemd/system/existing-example.service"),
            DetectionContext::default(),
        );
        assert_eq!(modified.len(), 1);
        assert_eq!(modified[0].rule_id, SYSTEMD_SERVICE_WRITE_RULE_ID);
        assert_eq!(modified[0].rule_name, "Systemd service unit modified");
    }

    #[test]
    fn detects_authorized_keys_and_legacy_authorized_keys2() {
        assert!(!is_authorized_keys_path(b"home/user/.ssh/authorized_keys"));
        for path in [
            b"/root/.ssh/authorized_keys".as_slice(),
            b"/home/user/.ssh/authorized_keys2".as_slice(),
        ] {
            let matches = DetectionEngine.evaluate(&file_event(path), DetectionContext::default());
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].rule_id, AUTHORIZED_KEYS_WRITE_RULE_ID);
            assert_eq!(matches[0].behavior_category, BehaviorCategory::Persistence);
        }
    }

    #[test]
    fn detects_system_and_user_cron_writes() {
        for path in [
            b"/etc/crontab".as_slice(),
            b"/etc/anacrontab".as_slice(),
            b"/etc/cron.d/backup".as_slice(),
            b"/etc/cron.daily/backup".as_slice(),
            b"/etc/anacron.d/backup".as_slice(),
            b"/var/spool/cron/crontabs/user".as_slice(),
        ] {
            let matches = DetectionEngine.evaluate(&file_event(path), DetectionContext::default());
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].rule_id, CRON_WRITE_RULE_ID);
            assert_eq!(matches[0].behavior_category, BehaviorCategory::Persistence);
        }
    }

    #[test]
    fn anacron_run_timestamps_are_not_cron_configuration() {
        for path in [
            b"/var/spool/anacron/cron.daily".as_slice(),
            b"/var/spool/anacron/cron.weekly".as_slice(),
            b"/var/spool/anacron/cron.monthly".as_slice(),
            b"/var/spool/anacron/cron.yearly".as_slice(),
        ] {
            assert!(
                DetectionEngine
                    .evaluate(&file_event(path), DetectionContext::default())
                    .is_empty()
            );
        }
    }

    #[test]
    fn input_access_never_becomes_a_persistence_or_temporary_execution_finding() {
        for path in [
            b"/etc/crontab".as_slice(),
            b"/etc/systemd/system/example.service",
            b"/etc/sudoers",
            b"/tmp/input.py",
        ] {
            let mut event = file_event(path);
            if let Event::FileActivity(file) = &mut event {
                file.operation = FileOperation::Accessed;
                file.schema_version = darkaegis_events::FILE_ACTIVITY_ACCESS_SCHEMA_VERSION;
            }
            event.validate().expect("valid input access");
            assert!(
                DetectionEngine
                    .evaluate(&event, DetectionContext::default())
                    .is_empty()
            );
        }
    }
    #[test]
    fn rejects_near_matches_and_non_write_operations() {
        for path in [
            b"/tmp/example.service".as_slice(),
            b"/etc/systemd/system/example.service.disabled".as_slice(),
            b"/home/user/.ssh/authorized_keys.bak".as_slice(),
            b"/etc/cron.dailyish/job".as_slice(),
        ] {
            assert!(
                DetectionEngine
                    .evaluate(&file_event(path), DetectionContext::default())
                    .is_empty()
            );
        }

        let mut event = file_event(b"/etc/crontab");
        let Event::FileActivity(file_event) = &mut event else {
            panic!("fixture must be a file event");
        };
        file_event.operation = FileOperation::Deleted;
        assert!(
            DetectionEngine
                .evaluate(&event, DetectionContext::default())
                .is_empty()
        );
    }

    #[test]
    fn matches_lossless_non_utf8_paths_without_decoding_them() {
        let matches = DetectionEngine.evaluate(
            &file_event(b"/etc/systemd/system/non-utf8-\xff.service"),
            DetectionContext::default(),
        );

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, SYSTEMD_SERVICE_WRITE_RULE_ID);
    }

    #[test]
    fn correlates_exact_downloader_write_network_and_successful_execution() {
        let writer = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let executor = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 80,
            start_time_monotonic_ns: Some(800),
        };
        let path = b"/tmp/downloaded-\xff";
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();

        assert!(
            correlator
                .observe(&downloader_event("curl", writer), start)
                .is_empty()
        );
        assert!(
            correlator
                .observe(
                    &network_event(writer, NetworkConnectionOutcome::Succeeded),
                    start + Duration::from_millis(1),
                )
                .is_empty()
        );
        assert!(
            correlator
                .observe(
                    &attributed_file_event(
                        path,
                        FileOperation::ContentModified,
                        writer,
                        "file:boot:120:70:700:1",
                    ),
                    start + Duration::from_millis(2),
                )
                .is_empty()
        );
        let findings = correlator.observe(
            &attributed_file_event(
                path,
                FileOperation::Executed,
                executor,
                "file:boot:130:80:800:2",
            ),
            start + Duration::from_millis(3),
        );

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, DOWNLOAD_TO_EXECUTE_RULE_ID);
        assert_eq!(finding.behavior_category, BehaviorCategory::Execution);
        assert_eq!(finding.severity, AlertSeverity::High);
        assert_eq!(finding.confidence, AlertConfidence::High);
        assert_eq!(finding.process, executor);
        assert_eq!(
            finding.supporting_event_ids,
            [
                "file:boot:130:80:800:2",
                "file:boot:120:70:700:1",
                "exec:boot:100:70:700",
                "network:boot:110:70:70",
            ]
        );
        assert_eq!(finding.evidence_steps.len(), 4);
        assert_eq!(
            finding.evidence_steps[0].kind,
            AlertEvidenceStepKind::DownloaderProcessExecuted
        );
        assert_eq!(
            finding.evidence_steps[1].kind,
            AlertEvidenceStepKind::FileWritten
        );
        assert_eq!(
            finding.evidence_steps[2].kind,
            AlertEvidenceStepKind::FileExecuted
        );
        assert_eq!(
            finding.evidence_steps[2].relation,
            AlertEvidenceStepRelation::Trigger
        );
        assert_eq!(
            finding.evidence_steps[3].relation,
            AlertEvidenceStepRelation::ContextOnly
        );
        assert!(finding.rationale.contains("same byte-exact path"));
        assert!(finding.rationale.contains("packet payloads"));
        assert_eq!(correlator.health().pending_downloads, 0);
        assert_eq!(correlator.health().correlation_losses, 0);
    }

    #[test]
    fn download_to_execute_requires_exact_command_generation_path_and_window() {
        let writer = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let executor = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 80,
            start_time_monotonic_ns: Some(800),
        };
        let start = Instant::now();
        for (command, write_process, written_path, executed_path, elapsed) in [
            (
                "curl-helper",
                writer,
                b"/tmp/stage".as_slice(),
                b"/tmp/stage".as_slice(),
                Duration::from_secs(1),
            ),
            (
                "curl",
                ProcessIdentity {
                    generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                    pid: 70,
                    start_time_monotonic_ns: Some(701),
                },
                b"/tmp/stage".as_slice(),
                b"/tmp/stage".as_slice(),
                Duration::from_secs(1),
            ),
            (
                "wget",
                writer,
                b"/tmp/stage-a".as_slice(),
                b"/tmp/stage-b".as_slice(),
                Duration::from_secs(1),
            ),
            (
                "curl",
                writer,
                b"/tmp/stage".as_slice(),
                b"/tmp/stage".as_slice(),
                Duration::from_secs(6),
            ),
        ] {
            let mut correlator = DetectionCorrelator::with_limits(Duration::from_secs(5), 8);
            let _findings = correlator.observe(&downloader_event(command, writer), start);
            let _findings = correlator.observe(
                &attributed_file_event(
                    written_path,
                    FileOperation::ContentModified,
                    write_process,
                    "file:boot:120:70:700:1",
                ),
                start + Duration::from_millis(1),
            );
            assert!(
                correlator
                    .observe(
                        &attributed_file_event(
                            executed_path,
                            FileOperation::Executed,
                            executor,
                            "file:boot:130:80:800:2",
                        ),
                        start + elapsed,
                    )
                    .is_empty()
            );
        }
    }

    #[test]
    fn bounded_correlation_accounts_for_capacity_loss_and_expiry() {
        let first = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let second = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 71,
            start_time_monotonic_ns: Some(710),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::with_limits(Duration::from_secs(5), 1);
        let _findings = correlator.observe(&downloader_event("curl", first), start);
        let _findings = correlator.observe(
            &downloader_event("wget", second),
            start + Duration::from_millis(1),
        );
        assert_eq!(correlator.health().correlation_losses, 1);
        assert_eq!(correlator.health().tracked_downloaders, 1);

        let _findings = correlator.observe(
            &attributed_file_event(
                b"/tmp/stage",
                FileOperation::ContentModified,
                second,
                "file:boot:120:71:710:1",
            ),
            start + Duration::from_millis(2),
        );
        let _findings =
            correlator.observe(&file_event(b"/unrelated"), start + Duration::from_secs(6));
        let health = correlator.health();
        assert_eq!(health.pending_downloads, 0);
        assert_eq!(health.expired_candidates, 1);
    }

    #[test]
    fn correlates_high_signal_executable_memory_with_exact_generation_fault() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let memory = executable_memory_event(
            process,
            "memory:boot:220:90:90",
            MemoryOperation::MappingCreated,
            MemoryBacking::Anonymous,
            MemoryProtection {
                readable: true,
                writable: true,
                executable: true,
            },
            None,
            MemoryEvidenceKind::DirectObservation,
        );
        assert!(correlator.observe(&memory, start).is_empty());

        let fault = process_fault_event(process, "fault:boot:230:90:90");
        let findings = correlator.observe(&fault, start + Duration::from_millis(10));

        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, EXECUTABLE_MEMORY_FAULT_RULE_ID);
        assert_eq!(
            finding.behavior_category,
            BehaviorCategory::ExploitationAndMemoryAbuse
        );
        assert_eq!(finding.severity, AlertSeverity::High);
        assert_eq!(finding.confidence, AlertConfidence::Medium);
        assert_eq!(finding.process, process);
        let Event::ProcessFault(expected_fault) = &fault else {
            panic!("fixture must be a process fault");
        };
        assert_eq!(finding.cited_process_fault(), Some(expected_fault));
        assert_eq!(
            finding.supporting_event_ids,
            ["fault:boot:230:90:90", "memory:boot:220:90:90"]
        );
        assert_eq!(finding.evidence_steps.len(), 2);
        assert_eq!(
            finding.evidence_steps[0].kind,
            AlertEvidenceStepKind::ExecutableMemoryOperation
        );
        assert_eq!(
            finding.evidence_steps[1].kind,
            AlertEvidenceStepKind::FatalProcessFault
        );
        assert!(finding.rationale.contains("direct_observation"));
        assert!(finding.rationale.contains("correlated_inference"));
        assert!(
            finding
                .rationale
                .contains("Missing posture is treated as unavailable")
        );
        assert!(
            finding
                .rationale
                .contains("does not by itself prove exploitation")
        );
        assert_eq!(correlator.health().tracked_executable_memory_precursors, 0);
    }

    #[test]
    fn executable_image_posture_is_context_only_for_the_current_exec() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        assert!(
            correlator
                .observe(&process_exec_for(process, 200), start)
                .is_empty()
        );
        assert!(
            correlator
                .observe(
                    &executable_image_event(process, 200),
                    start + Duration::from_millis(1),
                )
                .is_empty()
        );
        assert_eq!(correlator.health().tracked_executable_image_postures, 1);
        assert!(
            correlator
                .observe(
                    &executable_memory_event(
                        process,
                        "memory:boot:220:90:90",
                        MemoryOperation::MappingCreated,
                        MemoryBacking::Anonymous,
                        MemoryProtection {
                            readable: true,
                            writable: true,
                            executable: true,
                        },
                        None,
                        MemoryEvidenceKind::DirectObservation,
                    ),
                    start + Duration::from_millis(2),
                )
                .is_empty()
        );
        let findings = correlator.observe(
            &process_fault_event(process, "fault:boot:230:90:90"),
            start + Duration::from_millis(3),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AlertSeverity::High);
        assert_eq!(findings[0].confidence, AlertConfidence::Medium);
        assert_eq!(
            findings[0].supporting_event_ids,
            [
                "fault:boot:230:90:90",
                "memory:boot:220:90:90",
                "image:boot:200:90",
            ]
        );
        assert!(findings[0].rationale.contains("position_independent=true"));
        assert!(findings[0].rationale.contains("relro='full'"));
        assert!(findings[0]
            .rationale
            .contains("x86_shadow_stack(declaration=declared,host_capability=available,process_activation=active)"));
        assert!(
            findings[0]
                .rationale
                .contains("did not change severity or confidence")
        );
        assert!(
            findings[0]
                .rationale
                .contains("Runtime classification is unexplained")
        );
    }

    #[test]
    fn recognizes_only_system_managed_runtime_candidates() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let metadata = LinuxExecutableImageMetadata {
            device_id: 45,
            inode: 90,
            mode: 0o100755,
            owner_uid: 0,
            link_count: None,
        };
        for (path, expected) in [
            (
                b"/usr/bin/node".as_slice(),
                RecognizedRuntimeClass::JavaScript,
            ),
            (
                b"/usr/lib/jvm/java-25/bin/java".as_slice(),
                RecognizedRuntimeClass::JavaVirtualMachine,
            ),
            (
                b"/usr/share/dotnet/dotnet".as_slice(),
                RecognizedRuntimeClass::Dotnet,
            ),
            (
                b"/usr/bin/qemu-x86_64".as_slice(),
                RecognizedRuntimeClass::Emulator,
            ),
            (b"/usr/bin/gdb".as_slice(), RecognizedRuntimeClass::Debugger),
            (
                b"/usr/bin/perf".as_slice(),
                RecognizedRuntimeClass::Profiler,
            ),
            (
                b"/usr/lib/wine/wine64".as_slice(),
                RecognizedRuntimeClass::CompatibilityLayer,
            ),
        ] {
            let Event::ExecutableImage(event) =
                executable_image_event_with_identity(process, 200, path, Some(metadata))
            else {
                panic!("fixture must be an executable-image event");
            };
            assert_eq!(recognized_runtime_class(&event), Some(expected));
        }

        for (path, owner_uid, mode) in [
            (b"/tmp/node".as_slice(), 0, 0o100755),
            (b"/usr/bin/node-helper".as_slice(), 0, 0o100755),
            (b"/usr/bin/node".as_slice(), 1000, 0o100755),
            (b"/usr/bin/node".as_slice(), 0, 0o100775),
        ] {
            let Event::ExecutableImage(event) = executable_image_event_with_identity(
                process,
                200,
                path,
                Some(LinuxExecutableImageMetadata {
                    owner_uid,
                    mode,
                    ..metadata
                }),
            ) else {
                panic!("fixture must be an executable-image event");
            };
            assert_eq!(recognized_runtime_class(&event), None);
        }
    }

    #[test]
    fn recognized_runtime_class_is_context_only_for_exploit_alerts() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let _findings = correlator.observe(&process_exec_for(process, 200), start);
        let _findings = correlator.observe(
            &executable_image_event_with_identity(
                process,
                200,
                b"/usr/bin/node",
                Some(LinuxExecutableImageMetadata {
                    device_id: 45,
                    inode: 90,
                    mode: 0o100755,
                    owner_uid: 0,
                    link_count: None,
                }),
            ),
            start + Duration::from_millis(1),
        );
        let _findings = correlator.observe(
            &executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::ProtectionChanged,
                MemoryBacking::Unknown,
                MemoryProtection {
                    readable: true,
                    writable: false,
                    executable: true,
                },
                Some(MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: false,
                }),
                MemoryEvidenceKind::CorrelatedInference,
            ),
            start + Duration::from_millis(2),
        );
        let findings = correlator.observe(
            &process_fault_event(process, "fault:boot:230:90:90"),
            start + Duration::from_millis(3),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AlertSeverity::High);
        assert_eq!(findings[0].confidence, AlertConfidence::Medium);
        assert!(
            findings[0]
                .rationale
                .contains("recognized_system_runtime_candidate")
        );
        assert!(findings[0].rationale.contains("class 'javascript_runtime'"));
        assert!(
            findings[0]
                .rationale
                .contains("does not prove the activity is expected or benign")
        );
        assert!(
            findings[0]
                .rationale
                .contains("did not change severity or confidence")
        );
    }

    #[test]
    fn process_access_write_is_context_only_for_the_exact_target() {
        let actor = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let target = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        assert!(
            correlator
                .observe(
                    &process_access_write_event(
                        actor,
                        target,
                        "process_access:boot:210:70:70:90",
                        210,
                    ),
                    start,
                )
                .is_empty()
        );
        assert_eq!(correlator.health().tracked_process_access_contexts, 1);
        assert!(
            correlator
                .observe(
                    &executable_memory_event(
                        target,
                        "memory:boot:220:90:90",
                        MemoryOperation::MappingCreated,
                        MemoryBacking::Anonymous,
                        MemoryProtection {
                            readable: true,
                            writable: true,
                            executable: true,
                        },
                        None,
                        MemoryEvidenceKind::DirectObservation,
                    ),
                    start + Duration::from_millis(1),
                )
                .is_empty()
        );
        let findings = correlator.observe(
            &process_fault_event(target, "fault:boot:230:90:90"),
            start + Duration::from_millis(2),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AlertSeverity::High);
        assert_eq!(findings[0].confidence, AlertConfidence::Medium);
        assert_eq!(
            findings[0].supporting_event_ids,
            [
                "fault:boot:230:90:90",
                "memory:boot:220:90:90",
                "process_access:boot:210:70:70:90",
            ]
        );
        assert!(findings[0].rationale.contains("process_vm_writev"));
        assert!(findings[0].rationale.contains("exact actor pid 70"));
        assert!(findings[0].rationale.contains("contains no target address"));
        assert!(
            findings[0]
                .rationale
                .contains("did not change severity or confidence")
        );
    }

    #[test]
    fn process_access_context_does_not_cross_exec_or_target_generation() {
        let actor = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let target = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let _findings = correlator.observe(
            &process_access_write_event(
                actor,
                ProcessIdentity {
                    generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                    pid: target.pid,
                    start_time_monotonic_ns: Some(899),
                },
                "process_access:boot:190:70:70:90",
                190,
            ),
            start,
        );
        let _findings = correlator.observe(
            &process_access_write_event(actor, target, "process_access:boot:195:70:70:90", 195),
            start + Duration::from_millis(1),
        );
        let _findings = correlator.observe(
            &process_exec_for(target, 200),
            start + Duration::from_millis(2),
        );
        assert_eq!(correlator.health().tracked_process_access_contexts, 0);
        let _findings = correlator.observe(
            &executable_memory_event(
                target,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            start + Duration::from_millis(3),
        );
        let findings = correlator.observe(
            &process_fault_event(target, "fault:boot:230:90:90"),
            start + Duration::from_millis(4),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].supporting_event_ids.len(), 2);
        assert!(
            findings[0]
                .rationale
                .contains("No successful cross-process write was retained")
        );
    }

    #[test]
    fn process_access_context_state_is_bounded_expiring_and_optional() {
        let actor = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 70,
            start_time_monotonic_ns: Some(700),
        };
        let first = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let second = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 91,
            start_time_monotonic_ns: Some(910),
        };
        let start = Instant::now();
        let mut bounded = DetectionCorrelator::with_limits(Duration::from_secs(5), 1);
        let _findings = bounded.observe(
            &process_access_write_event(actor, first, "process_access:boot:200:70:70:90", 200),
            start,
        );
        let _findings = bounded.observe(
            &process_access_write_event(actor, second, "process_access:boot:201:70:70:91", 201),
            start + Duration::from_millis(1),
        );
        assert_eq!(bounded.health().tracked_process_access_contexts, 1);
        assert_eq!(
            bounded.health().process_access_context_correlation_losses,
            1
        );
        let _findings = bounded.observe(&file_event(b"/unrelated"), start + Duration::from_secs(6));
        assert_eq!(bounded.health().tracked_process_access_contexts, 0);
        assert_eq!(bounded.health().expired_process_access_contexts, 1);

        let mut disabled =
            DetectionCorrelator::with_features(false, true, false, false, false, false, false);
        let _findings = disabled.observe(
            &process_access_write_event(actor, first, "process_access:boot:200:70:70:90", 200),
            start,
        );
        assert_eq!(disabled.health().tracked_process_access_contexts, 0);
    }

    #[test]
    fn cross_domain_context_is_exact_ordered_and_context_only() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();

        let mut network = network_event(process, NetworkConnectionOutcome::Succeeded);
        let Event::NetworkConnect(network_event) = &mut network else {
            panic!("fixture must be a network event");
        };
        network_event.event_id = "network:boot:205:90:90".to_owned();
        network_event.timestamp.source_monotonic_ns = Some(205);
        let _findings = correlator.observe(&network, start);

        let mut privilege = effective_privilege_event("65534", "0");
        let Event::PrivilegeChange(privilege_event) = &mut privilege else {
            panic!("fixture must be a privilege event");
        };
        privilege_event.event_id = "privilege:boot:210:90:90".to_owned();
        privilege_event.process = process;
        privilege_event.timestamp.source_monotonic_ns = Some(210);
        let _findings = correlator.observe(&privilege, start + Duration::from_millis(1));

        let persistence = attributed_file_event(
            b"/etc/systemd/system/darkaegis-controlled.service",
            FileOperation::ContentModified,
            process,
            "file:boot:215:90:900:1",
        );
        let _findings = correlator.observe(&persistence, start + Duration::from_millis(2));

        let _findings = correlator.observe(
            &executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            start + Duration::from_millis(3),
        );
        let findings = correlator.observe(
            &process_fault_event(process, "fault:boot:230:90:90"),
            start + Duration::from_millis(4),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AlertSeverity::High);
        assert_eq!(findings[0].confidence, AlertConfidence::Medium);
        assert_eq!(
            findings[0].supporting_event_ids,
            [
                "fault:boot:230:90:90",
                "memory:boot:220:90:90",
                "network:boot:205:90:90",
                "privilege:boot:210:90:90",
                "file:boot:215:90:900:1",
            ]
        );
        assert!(findings[0].rationale.contains("192.0.2.10:443"));
        assert!(
            findings[0]
                .rationale
                .contains("target 'uid=65534,effective_uid=0'")
        );
        assert!(
            findings[0]
                .rationale
                .contains("/etc/systemd/system/darkaegis-controlled.service")
        );
        assert!(findings[0].rationale.contains("no packet payload"));
        assert!(findings[0].rationale.contains("no file contents"));
        assert!(
            findings[0]
                .rationale
                .matches("did not change severity or confidence")
                .count()
                >= 3
        );
    }

    #[test]
    fn cross_domain_context_rejects_wrong_generation_failure_and_near_match() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let other_generation = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(899),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let _findings = correlator.observe(
            &network_event(other_generation, NetworkConnectionOutcome::Succeeded),
            start,
        );
        let _findings = correlator.observe(
            &network_event(process, NetworkConnectionOutcome::Failed),
            start + Duration::from_millis(1),
        );
        let mut privilege = effective_privilege_event("65534", "0");
        let Event::PrivilegeChange(privilege_event) = &mut privilege else {
            panic!("fixture must be a privilege event");
        };
        privilege_event.process = other_generation;
        privilege_event.timestamp.source_monotonic_ns = Some(210);
        let _findings = correlator.observe(&privilege, start + Duration::from_millis(2));
        let _findings = correlator.observe(
            &attributed_file_event(
                b"/etc/systemd/system/darkaegis-controlled.service.disabled",
                FileOperation::ContentModified,
                process,
                "file:boot:215:90:900:1",
            ),
            start + Duration::from_millis(3),
        );
        let _findings = correlator.observe(
            &executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            start + Duration::from_millis(4),
        );
        let findings = correlator.observe(
            &process_fault_event(process, "fault:boot:230:90:90"),
            start + Duration::from_millis(5),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].supporting_event_ids.len(), 2);
        assert!(findings[0].rationale.contains("No outbound network record"));
        assert!(
            findings[0]
                .rationale
                .contains("No successful credential transition")
        );
        assert!(
            findings[0]
                .rationale
                .contains("No persistence-capable file write")
        );
    }

    #[test]
    fn cross_domain_context_state_is_bounded_expiring_and_optional() {
        let first = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let second = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 91,
            start_time_monotonic_ns: Some(910),
        };
        let start = Instant::now();
        let mut bounded = DetectionCorrelator::with_limits(Duration::from_secs(5), 1);
        for (index, process) in [first, second].into_iter().enumerate() {
            let at = start + Duration::from_millis(u64::try_from(index).unwrap_or_default());
            let _findings = bounded.observe(
                &network_event(process, NetworkConnectionOutcome::Succeeded),
                at,
            );
            let mut privilege = effective_privilege_event("65534", "0");
            let Event::PrivilegeChange(privilege_event) = &mut privilege else {
                panic!("fixture must be a privilege event");
            };
            privilege_event.process = process;
            privilege_event.timestamp.source_monotonic_ns = Some(210);
            let _findings = bounded.observe(&privilege, at);
            let _findings = bounded.observe(
                &attributed_file_event(
                    b"/etc/systemd/system/darkaegis-controlled.service",
                    FileOperation::ContentModified,
                    process,
                    &format!("file:boot:215:{}:900:1", process.pid),
                ),
                at,
            );
        }
        let health = bounded.health();
        assert_eq!(health.tracked_network_contexts, 1);
        assert_eq!(health.tracked_privilege_contexts, 1);
        assert_eq!(health.tracked_persistence_contexts, 1);
        assert_eq!(health.network_context_correlation_losses, 1);
        assert_eq!(health.privilege_context_correlation_losses, 1);
        assert_eq!(health.persistence_context_correlation_losses, 1);

        let _findings = bounded.observe(&file_event(b"/unrelated"), start + Duration::from_secs(6));
        let health = bounded.health();
        assert_eq!(health.tracked_network_contexts, 0);
        assert_eq!(health.tracked_privilege_contexts, 0);
        assert_eq!(health.tracked_persistence_contexts, 0);
        assert_eq!(health.expired_network_contexts, 1);
        assert_eq!(health.expired_privilege_contexts, 1);
        assert_eq!(health.expired_persistence_contexts, 1);

        let mut disabled =
            DetectionCorrelator::with_features(false, true, false, false, false, false, false);
        let _findings = disabled.observe(
            &network_event(first, NetworkConnectionOutcome::Succeeded),
            start,
        );
        let _findings = disabled.observe(&effective_privilege_event("65534", "0"), start);
        let _findings = disabled.observe(
            &attributed_file_event(
                b"/etc/systemd/system/darkaegis-controlled.service",
                FileOperation::ContentModified,
                first,
                "file:boot:215:90:900:1",
            ),
            start,
        );
        let health = disabled.health();
        assert_eq!(health.tracked_network_contexts, 0);
        assert_eq!(health.tracked_privilege_contexts, 0);
        assert_eq!(health.tracked_persistence_contexts, 0);
    }

    #[test]
    fn stale_image_from_an_earlier_exec_is_not_used() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let _findings = correlator.observe(&process_exec_for(process, 200), start);
        let _findings = correlator.observe(
            &executable_image_event(process, 200),
            start + Duration::from_millis(1),
        );
        let _findings = correlator.observe(
            &process_exec_for(process, 210),
            start + Duration::from_millis(2),
        );
        let _findings = correlator.observe(
            &executable_image_event(process, 200),
            start + Duration::from_millis(3),
        );
        assert_eq!(correlator.health().tracked_executable_image_postures, 0);
        let _findings = correlator.observe(
            &executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            start + Duration::from_millis(4),
        );
        let findings = correlator.observe(
            &process_fault_event(process, "fault:boot:230:90:90"),
            start + Duration::from_millis(5),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].supporting_event_ids.len(), 2);
        assert!(
            findings[0]
                .rationale
                .contains("Missing posture is treated as unavailable")
        );
    }

    #[test]
    fn executable_image_posture_state_is_bounded_expiring_and_optional() {
        let first = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let second = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 91,
            start_time_monotonic_ns: Some(910),
        };
        let start = Instant::now();
        let mut bounded = DetectionCorrelator::with_limits(Duration::from_secs(5), 1);
        let _findings = bounded.observe(&process_exec_for(first, 200), start);
        let _findings = bounded.observe(
            &executable_image_event(first, 200),
            start + Duration::from_millis(1),
        );
        let _findings = bounded.observe(
            &process_exec_for(second, 201),
            start + Duration::from_millis(2),
        );
        let _findings = bounded.observe(
            &executable_image_event(second, 201),
            start + Duration::from_millis(3),
        );
        assert_eq!(bounded.health().tracked_executable_image_postures, 1);
        assert_eq!(
            bounded.health().executable_image_posture_correlation_losses,
            2
        );
        let _findings = bounded.observe(&file_event(b"/unrelated"), start + Duration::from_secs(6));
        assert_eq!(bounded.health().tracked_executable_image_postures, 0);
        assert_eq!(bounded.health().expired_executable_image_postures, 1);

        let mut disabled =
            DetectionCorrelator::with_features(false, true, false, false, false, false, false);
        let _findings = disabled.observe(&process_exec_for(first, 200), start);
        let _findings = disabled.observe(
            &executable_image_event(first, 200),
            start + Duration::from_millis(1),
        );
        assert_eq!(disabled.health().tracked_executable_image_postures, 0);
    }

    #[test]
    fn correlates_when_the_fault_is_delivered_before_its_earlier_memory_event() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let fault = process_fault_event_at(process, "fault:boot:230:90:90", 230);
        assert!(correlator.observe(&fault, start).is_empty());
        assert_eq!(correlator.health().tracked_recent_fatal_faults, 1);

        let findings = correlator.observe(
            &executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            start + Duration::from_millis(10),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, EXECUTABLE_MEMORY_FAULT_RULE_ID);
        let Event::ProcessFault(expected_fault) = &fault else {
            panic!("fixture must be a process fault");
        };
        assert_eq!(findings[0].cited_process_fault(), Some(expected_fault));
        assert_eq!(correlator.health().tracked_recent_fatal_faults, 0);
    }

    #[test]
    fn cited_fault_handoff_refuses_mismatched_primary_generation_and_reference() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let start = Instant::now();
        let mut correlator = DetectionCorrelator::default();
        let memory = executable_memory_event(
            process,
            "memory:boot:220:90:90",
            MemoryOperation::MappingCreated,
            MemoryBacking::Anonymous,
            MemoryProtection {
                readable: true,
                writable: true,
                executable: true,
            },
            None,
            MemoryEvidenceKind::DirectObservation,
        );
        assert!(correlator.observe(&memory, start).is_empty());
        let fault = process_fault_event(process, "fault:boot:230:90:90");
        let mut finding = correlator
            .observe(&fault, start + Duration::from_millis(1))
            .remove(0);
        assert!(finding.cited_process_fault().is_some());

        let original_id = finding.event_id.clone();
        finding.event_id = "fault:boot:231:90:90".to_owned();
        assert!(finding.cited_process_fault().is_none());
        finding.event_id = original_id;

        finding.process.start_time_monotonic_ns = Some(901);
        assert!(finding.cited_process_fault().is_none());
        finding.process = process;

        finding.supporting_event_ids.clear();
        assert!(finding.cited_process_fault().is_none());
        finding.supporting_event_ids.push(finding.event_id.clone());

        finding.timestamp_unix_ms += 1;
        assert!(finding.cited_process_fault().is_none());
        finding.timestamp_unix_ms -= 1;
        assert!(finding.cited_process_fault().is_some());
    }

    #[test]
    fn executable_memory_fault_rule_accepts_only_narrow_precursors() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let rx = MemoryProtection {
            readable: true,
            writable: false,
            executable: true,
        };
        let rw = MemoryProtection {
            readable: true,
            writable: true,
            executable: false,
        };
        let rwx = MemoryProtection {
            readable: true,
            writable: true,
            executable: true,
        };

        for event in [
            executable_memory_event(
                process,
                "memory:boot:220:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                rwx,
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            executable_memory_event(
                process,
                "memory:boot:221:90:90",
                MemoryOperation::ProtectionChanged,
                MemoryBacking::Unknown,
                rx,
                Some(rw),
                MemoryEvidenceKind::CorrelatedInference,
            ),
            executable_memory_event(
                process,
                "memory:boot:2211:90:90",
                MemoryOperation::ProtectionChanged,
                MemoryBacking::Unknown,
                rwx,
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            executable_memory_event(
                process,
                "memory:boot:222:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Memfd,
                rx,
                None,
                MemoryEvidenceKind::CorrelatedInference,
            ),
            executable_memory_event(
                process,
                "memory:boot:223:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::DeletedFile,
                rx,
                None,
                MemoryEvidenceKind::CorrelatedInference,
            ),
        ] {
            let Event::MemoryActivity(event) = event else {
                panic!("fixture must be a memory event");
            };
            assert!(is_executable_memory_precursor(&event));
        }

        for event in [
            executable_memory_event(
                process,
                "memory:boot:224:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::FileBacked,
                rx,
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            executable_memory_event(
                process,
                "memory:boot:225:90:90",
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                rw,
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
            executable_memory_event(
                process,
                "memory:boot:226:90:90",
                MemoryOperation::ProtectionChanged,
                MemoryBacking::Unknown,
                rx,
                None,
                MemoryEvidenceKind::DirectObservation,
            ),
        ] {
            let Event::MemoryActivity(event) = event else {
                panic!("fixture must be a memory event");
            };
            assert!(!is_executable_memory_precursor(&event));
        }
    }

    #[test]
    fn executable_memory_fault_rule_requires_generation_order_and_window() {
        let process = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let different_generation = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(901),
        };
        let start = Instant::now();
        let precursor = executable_memory_event(
            process,
            "memory:boot:220:90:90",
            MemoryOperation::MappingCreated,
            MemoryBacking::Anonymous,
            MemoryProtection {
                readable: true,
                writable: true,
                executable: true,
            },
            None,
            MemoryEvidenceKind::DirectObservation,
        );

        let mut correlator = DetectionCorrelator::with_limits(Duration::from_secs(5), 8);
        assert!(
            correlator
                .observe(
                    &process_fault_event_at(process, "fault:boot:210:90:90", 210),
                    start,
                )
                .is_empty()
        );
        assert!(correlator.observe(&precursor, start).is_empty());
        assert!(
            correlator
                .observe(
                    &process_fault_event(different_generation, "fault:boot:230:90:90"),
                    start + Duration::from_secs(1),
                )
                .is_empty()
        );
        assert!(
            correlator
                .observe(
                    &process_fault_event(process, "fault:boot:240:90:90"),
                    start + Duration::from_secs(6),
                )
                .is_empty()
        );
        let health = correlator.health();
        assert_eq!(health.tracked_executable_memory_precursors, 0);
        assert_eq!(health.expired_executable_memory_precursors, 1);
        assert_eq!(health.tracked_recent_fatal_faults, 2);
        assert_eq!(health.expired_recent_fatal_faults, 1);
    }

    #[test]
    fn executable_memory_fault_state_is_bounded_and_feature_gated() {
        let first = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 90,
            start_time_monotonic_ns: Some(900),
        };
        let second = ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: 91,
            start_time_monotonic_ns: Some(910),
        };
        let make_precursor = |process, event_id| {
            executable_memory_event(
                process,
                event_id,
                MemoryOperation::MappingCreated,
                MemoryBacking::Anonymous,
                MemoryProtection {
                    readable: true,
                    writable: true,
                    executable: true,
                },
                None,
                MemoryEvidenceKind::DirectObservation,
            )
        };
        let start = Instant::now();
        let mut bounded = DetectionCorrelator::with_limits(Duration::from_secs(5), 1);
        let _findings = bounded.observe(&make_precursor(first, "memory:boot:220:90:90"), start);
        let _findings = bounded.observe(
            &make_precursor(second, "memory:boot:221:91:91"),
            start + Duration::from_millis(1),
        );
        assert_eq!(
            bounded.health().executable_memory_fault_correlation_losses,
            1
        );
        assert_eq!(bounded.health().tracked_executable_memory_precursors, 1);

        let mut disabled =
            DetectionCorrelator::with_features(false, false, false, false, false, false, false);
        assert!(
            disabled
                .observe(&make_precursor(first, "memory:boot:220:90:90"), start)
                .is_empty()
        );
        assert_eq!(disabled.health(), DetectionCorrelationHealth::default());
    }
}
