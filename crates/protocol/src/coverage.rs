//! Read-only assessment from one agent sample. No collection, probes or policy changes.

use crate::{AgentState, CanonicalExecCoverageScope, CanonicalExecPublisher, StatusResponse};
use darkaegis_events::MonitoringSource;
use serde::{Deserialize, Serialize};

/// State of the selected sources, irrespective of alert volume or enforcement mode.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// No primary sources selected.
    NotConfigured,
    /// At least one expected or requested source is absent.
    Incomplete,
    /// Attached sources report lost observations or degraded attribution.
    Degraded,
    /// Selected sources are attached. No proof of completeness is implied.
    Active,
    /// No usable current sample.
    Unknown,
}

/// Why a source is or is not collecting at this sample.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    /// Optional and disabled.
    Off,
    /// Listed as required but disabled.
    RequiredOff,
    /// The runtime reports this source is unsupported.
    Unsupported,
    /// Requested, but effective collection is unavailable.
    Inactive,
    /// The selected service scope is not yet present.
    Waiting,
    /// Source reports active, with no observed events so far.
    Idle,
    /// Source reports active and has recorded activity during this run.
    Observed,
    /// Active, with observation totals withheld.
    Attached,
    /// The runtime is stopping or presents inconsistent source information.
    Unknown,
}

impl SourceState {
    /// The runtime reports an active primary source, regardless of historical losses.
    pub const fn attached(self) -> bool {
        matches!(self, Self::Idle | Self::Observed | Self::Attached)
    }
}

/// Only typed source state is shared. No paths, identities or event contents.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceCoverage {
    /// Stable configuration name.
    pub source: MonitoringSource,
    /// Explicit independent operator expectation.
    pub required: bool,
    /// Enabled by the configuration the agent loaded at startup.
    pub requested: bool,
    /// Whether the agent can establish support for this source.
    pub supported: Option<bool>,
    /// Current effective collection.
    pub state: SourceState,
    /// Loss or attribution counters are nonzero for this agent run.
    pub loss_reported: bool,
    /// A selected sub-source or identity dependency reports degraded state.
    pub dependency_degraded: bool,
}

/// Local store state at the same instant as the collector check.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RetentionState {
    /// No persistent store is active.
    Off,
    /// Active at sample, only committed data survives.
    Active,
    /// Active, with reported omissions or failed operations.
    Degraded,
    /// A configured writer is unavailable.
    Unavailable,
}

/// Local persistence is separate from permission to transmit events.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestartCoverage {
    /// Checkpointed alert summaries.
    pub summaries: RetentionState,
    /// Separately stored full findings.
    pub findings: RetentionState,
    /// Separately stored canonical observations.
    pub activity: RetentionState,
    /// Earliest retained local activity, by commit time.
    pub oldest_activity_unix_ms: Option<u64>,
    /// Latest retained local activity, by commit time.
    pub newest_activity_unix_ms: Option<u64>,
}

/// Effective status of the four detectors with runtime readiness flags.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleCoverage {
    /// Download followed by execution.
    pub download_to_execute: bool,
    /// Real UID transition to root.
    pub root_real_uid_transition: bool,
    /// Effective UID transition to root.
    pub effective_root_transition: bool,
    /// Fault associated with executable memory.
    pub executable_memory_fault: bool,
}

/// Readiness summary computed from the same status response in every client.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CoverageReport {
    /// Aggregate source state. Storage is reported independently.
    pub state: CoverageState,
    /// Primary sources in fixed order, including those left off.
    pub sources: [SourceCoverage; MonitoringSource::ALL.len()],
    /// Earliest possible coverage at this attachment, never a promise of completeness.
    pub process_not_before_unix_ms: Option<u64>,
    /// Effective rule gates, separate from any recent loss indicators.
    pub rules: RuleCoverage,
    /// Persistence status, independent of the current inbox.
    pub restart: RestartCoverage,
}

impl CoverageReport {
    /// Validate a serialized summary against the source list in the same sample.
    pub fn consistent_with(&self, requested: &[String]) -> bool {
        self.state == aggregate(&self.sources)
            && self
                .sources
                .iter()
                .zip(MonitoringSource::ALL)
                .all(|(s, source)| {
                    s.source == source
                        && s.requested == requested.iter().any(|name| name == source.as_str())
                        && match s.state {
                            SourceState::Off => !s.required && !s.requested,
                            SourceState::RequiredOff => s.required && !s.requested,
                            SourceState::Unknown => true,
                            SourceState::Unsupported => s.requested && s.supported == Some(false),
                            SourceState::Waiting => {
                                s.requested && source == MonitoringSource::PersistenceEvidence
                            }
                            SourceState::Inactive => s.requested,
                            SourceState::Attached | SourceState::Observed | SourceState::Idle => {
                                s.requested && s.supported == Some(true)
                            }
                        }
                })
    }

    /// Use only the running configuration and its current runtime observations.
    pub fn from_status(status: &StatusResponse) -> Self {
        let sources = MonitoringSource::ALL.map(|source| observe(status, source));
        let detection = &status.detection;
        let process = sources[0].state.attached();
        let files = sources[2].state.attached();
        let signals = sources[3].state.attached();
        let capture = &status.signal_context.effective_capture;
        let privilege = process && signals && capture.privilege_changes;
        let state = if status.state == AgentState::Running {
            aggregate(&sources)
        } else {
            CoverageState::Unknown
        };
        Self {
            state,
            sources,
            process_not_before_unix_ms: if process {
                status.canonical_exec_coverage.coverage_not_before_unix_ms
            } else {
                None
            },
            rules: RuleCoverage {
                download_to_execute: process
                    && files
                    && status.filesystem.effective_capture.temporary_execution
                    && detection.download_to_execute_active,
                root_real_uid_transition: privilege && detection.root_real_uid_transition_active,
                effective_root_transition: privilege && detection.effective_root_transition_active,
                executable_memory_fault: process
                    && signals
                    && capture.process_faults
                    && capture.memory_activity
                    && detection.executable_memory_fault_active,
            },
            restart: restart(status),
        }
    }
}

fn aggregate(sources: &[SourceCoverage]) -> CoverageState {
    if sources.iter().any(|s| s.state == SourceState::Unknown) {
        CoverageState::Unknown
    } else if sources
        .iter()
        .any(|s| (s.requested || s.required) && !s.state.attached())
    {
        CoverageState::Incomplete
    } else if !sources.iter().any(|s| s.requested) {
        CoverageState::NotConfigured
    } else if sources
        .iter()
        .any(|s| s.requested && (s.loss_reported || s.dependency_degraded))
    {
        CoverageState::Degraded
    } else {
        CoverageState::Active
    }
}

fn restart(status: &StatusResponse) -> RestartCoverage {
    use RetentionState::{Active, Degraded, Off, Unavailable};
    let summary = &status.alert_history;
    let full = &status.local_alert_store;
    let events = &status.event_history;
    RestartCoverage {
        summaries: if summary.read_error || summary.checkpoint_failures > 0 {
            Degraded
        } else if summary.active {
            Active
        } else {
            Off
        },
        findings: if full.writer_stopped {
            Unavailable
        } else if !full.active {
            Off
        } else if full.queue_drops > 0
            || full.write_failures > 0
            || full.read_failures > 0
            || full.maintenance_failures > 0
        {
            Degraded
        } else {
            Active
        },
        activity: if !events.enabled {
            Off
        } else if !events.active {
            Unavailable
        } else if events.dropped_events > 0
            || events.last_error.is_some()
            || events.unclean_shutdowns > 0
        {
            Degraded
        } else {
            Active
        },
        oldest_activity_unix_ms: events.oldest_unix_ms,
        newest_activity_unix_ms: events.newest_unix_ms,
    }
}

fn observe(s: &StatusResponse, source: MonitoringSource) -> SourceCoverage {
    use MonitoringSource::*;
    let requested = s
        .telemetry_modules
        .iter()
        .any(|name| name == source.as_str());
    let required = s.required_sources.contains(&source);
    // A missing availability flag is not evidence of an unsupported kernel.
    let (supported, active, seen, loss, degraded) = match source {
        Processes => {
            let c = &s.canonical_exec_coverage;
            let attached = c.publisher == CanonicalExecPublisher::ProcessCollector
                && c.scope == CanonicalExecCoverageScope::CurrentAttachmentOnly;
            (
                attached.then_some(true),
                attached,
                s.process_events_normalized > 0 || s.process_exit_events_normalized > 0,
                s.process_events_dropped > 0
                    || c.generation_unavailable_execs_observed.unwrap_or_default() > 0
                    || c.missing_fork_observations.unwrap_or_default() > 0,
                s.process_identity.exact_enabled && !s.process_identity.healthy,
            )
        }
        Network => {
            let n = &s.network;
            let capture = &n.effective_capture;
            (
                Some(n.collector_available),
                n.collector_active
                    && (capture.inbound || capture.outbound)
                    && (capture.tcp || capture.udp),
                n.events_normalized > 0,
                n.kernel_events_dropped > 0
                    || n.queue_events_dropped > 0
                    || n.kernel_correlation_failures > 0,
                false,
            )
        }
        Filesystem => {
            let f = &s.filesystem;
            let i = &f.input_access;
            (
                Some(f.collector_available),
                f.collector_active,
                f.events_normalized > 0 || i.events_normalized > 0,
                f.kernel_queue_overflows > 0
                    || f.path_resolution_losses > 0
                    || f.attribution_losses > 0
                    || f.queue_events_dropped > 0
                    || f.temporary_execution_process_events_dropped > 0
                    || f.temporary_execution_correlation_losses > 0
                    || i.queue_events_dropped > 0
                    || i.attribution_losses > 0
                    || i.kernel_queue_overflows > 0
                    || i.path_resolution_losses > 0,
                i.configured && (!i.active || i.last_error.is_some()),
            )
        }
        SignalContext => {
            let c = &s.signal_context;
            let flags = &c.effective_capture;
            (
                Some(c.collector_available),
                c.collector_active
                    && (flags.process_faults
                        || flags.privilege_changes
                        || flags.memory_activity
                        || flags.executable_images
                        || flags.process_access),
                c.process_faults_normalized > 0
                    || c.privilege_events_normalized > 0
                    || c.memory_events_normalized > 0
                    || c.executable_images_normalized > 0
                    || c.process_access_events_normalized > 0,
                c.kernel_events_dropped > 0
                    || c.attribution_losses > 0
                    || c.signal_correlation_losses > 0
                    || c.privilege_events_dropped > 0
                    || c.privilege_correlation_failures > 0
                    || c.privilege_attribution_losses > 0
                    || c.memory_events_dropped > 0
                    || c.memory_correlation_failures > 0
                    || c.executable_image_queue_events_dropped > 0,
                false,
            )
        }
        IdentityContext => {
            let i = &s.identity_context;
            (
                i.active.then_some(true),
                i.active,
                i.events_normalized > 0,
                i.queue_drops > 0 || i.source_failures > 0,
                i.last_error.is_some(),
            )
        }
        InterpreterEvidence => {
            let i = &s.interpreter_evidence;
            (
                i.active.then_some(true),
                i.active,
                i.events_normalized > 0,
                i.source_failures > 0 || i.ring_drops > 0 || i.queue_events_dropped > 0,
                i.last_error.is_some() || i.runtime_checks.iter().any(|runtime| !runtime.verified),
            )
        }
        PersistenceEvidence => {
            let p = &s.persistence_evidence;
            (
                p.active.then_some(true),
                p.active,
                p.events_normalized > 0,
                p.source_failures > 0 || p.ring_drops > 0 || p.queue_events_dropped > 0,
                p.failure_latched || p.last_error.is_some(),
            )
        }
    };
    let state =
        if s.state != AgentState::Running || (active && (!requested || supported == Some(false))) {
            SourceState::Unknown
        } else if !requested {
            if required {
                SourceState::RequiredOff
            } else {
                SourceState::Off
            }
        } else if supported == Some(false) {
            SourceState::Unsupported
        } else if source == PersistenceEvidence && s.persistence_evidence.waiting_for_scope {
            SourceState::Waiting
        } else if !active {
            SourceState::Inactive
        } else if seen {
            SourceState::Observed
        } else {
            SourceState::Idle
        };
    SourceCoverage {
        source,
        required,
        requested,
        supported,
        state,
        loss_reported: requested && loss,
        dependency_degraded: requested && (degraded || s.interrupted_sources.contains(&source)),
    }
}
