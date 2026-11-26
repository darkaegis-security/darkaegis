//! Startup-fixed ownership contract for canonical process-exec publication.
//!
//! The daemon currently selects the process collector and suppresses graph
//! candidates through this gate. Graph ownership has no daemon publisher.
//! The gate does not attach a collector or authorize fingerprint admission.

use darkaegis_events::{
    Event, PROCESS_EXEC_EVENT_SCHEMA_VERSION, PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION,
    PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION, ProcessExecEvent,
};

/// The one source selected to own process-exec publication for an attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecSourceOwner {
    /// Existing process collector; graph candidates remain observe-only.
    ProcessCollector,
    /// Separately licensed same-hook source; legacy execs must be suppressed.
    GraphKernel,
}

/// Continuity claim made by a selected exec source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecCoverageScope {
    /// Records may be considered only within the current live attachment.
    CurrentAttachmentOnly,
    /// A separately verified production replay policy spans attachments.
    CrossAttachmentReplay,
}

impl ExecCoverageScope {
    /// Stable operator-facing label for the source's continuity claim.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentAttachmentOnly => "current_attachment_only",
            Self::CrossAttachmentReplay => "cross_attachment_replay",
        }
    }
}

/// Attachment state required before a source can be selected.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecSourceReadiness {
    /// Existing process collector is active for fork, exit, and process state.
    pub process_collector_active: bool,
    /// Graph exec collector attached and passed its initial health check.
    pub graph_source_active: bool,
    /// Graph source emits exact exec/file proof when fork history is missing.
    pub graph_missing_fork_supported: bool,
    /// Graph exec and exit evidence is ordered for the selected attachment.
    pub graph_ordered_lifecycle_ready: bool,
    /// Production replay retention is ready for cross-attachment graph claims.
    pub graph_replay_retention_ready: bool,
    /// Restart and provenance gaps are accounted and operator-visible.
    pub graph_gap_reporting_ready: bool,
    /// The active local policy collects inferred memfd exec provenance.
    pub memfd_provenance_required: bool,
    /// The graph source preserves that provenance on its own exec record.
    pub graph_memfd_provenance_supported: bool,
}

/// A routing decision; `Eligible` is not itself daemon publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecSourceRoute {
    /// The selected source supplied a validated candidate.
    Eligible,
    /// An observation from the unselected source was intentionally ignored.
    SuppressedNonOwner,
}

/// Local contract accounting, distinct from production daemon status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecSourceRouteCounters {
    /// Validated records from the selected source.
    pub eligible: u64,
    /// Records intentionally ignored because another source owns execs.
    pub suppressed_nonowner: u64,
    /// Selected-source records refused after failure or failed validation.
    pub refused: u64,
    /// Sticky source or prerequisite failure; never triggers live fallback.
    pub owner_failures: u64,
}

/// Startup-fixed source plan with a sticky stop on selected-source failure.
pub struct ExecSourceOwnerGate {
    owner: ExecSourceOwner,
    coverage_scope: ExecCoverageScope,
    failed: bool,
    counters: ExecSourceRouteCounters,
}

impl ExecSourceOwnerGate {
    /// Preserve the original graph replay prerequisite for existing callers.
    /// The process collector has only current-attachment coverage.
    pub fn new(owner: ExecSourceOwner, readiness: ExecSourceReadiness) -> Result<Self, String> {
        let coverage_scope = match owner {
            ExecSourceOwner::ProcessCollector => ExecCoverageScope::CurrentAttachmentOnly,
            ExecSourceOwner::GraphKernel => ExecCoverageScope::CrossAttachmentReplay,
        };
        Self::new_with_scope(owner, readiness, coverage_scope)
    }

    /// Refuse activation unless the selected source supports its stated scope.
    ///
    /// This is a local source contract. It does not attach a collector, publish
    /// canonical events, or prove that daemon gap reporting is implemented.
    pub fn new_with_scope(
        owner: ExecSourceOwner,
        readiness: ExecSourceReadiness,
        coverage_scope: ExecCoverageScope,
    ) -> Result<Self, String> {
        if !readiness.process_collector_active {
            return Err(
                "process collector must be active before exec ownership is selected".to_owned(),
            );
        }
        if owner == ExecSourceOwner::ProcessCollector
            && coverage_scope == ExecCoverageScope::CrossAttachmentReplay
        {
            return Err("process collector cannot claim cross-attachment replay".to_owned());
        }
        if owner == ExecSourceOwner::GraphKernel
            && (!readiness.graph_source_active || !readiness.graph_missing_fork_supported)
        {
            return Err(
                "graph exec owner requires a ready source with missing-fork coverage".to_owned(),
            );
        }
        if owner == ExecSourceOwner::GraphKernel && !readiness.graph_ordered_lifecycle_ready {
            return Err("graph exec owner requires ordered exec and exit evidence".to_owned());
        }
        if owner == ExecSourceOwner::GraphKernel
            && coverage_scope == ExecCoverageScope::CrossAttachmentReplay
            && !readiness.graph_replay_retention_ready
        {
            return Err(
                "graph exec owner requires a production replay-retention policy".to_owned(),
            );
        }
        if owner == ExecSourceOwner::GraphKernel
            && coverage_scope == ExecCoverageScope::CurrentAttachmentOnly
            && !readiness.graph_gap_reporting_ready
        {
            return Err(
                "attachment-scoped graph exec owner requires visible gap reporting".to_owned(),
            );
        }
        if owner == ExecSourceOwner::GraphKernel
            && readiness.memfd_provenance_required
            && !readiness.graph_memfd_provenance_supported
        {
            return Err(
                "graph exec owner cannot preserve enabled memfd execution provenance".to_owned(),
            );
        }
        Ok(Self {
            owner,
            coverage_scope,
            failed: false,
            counters: ExecSourceRouteCounters::default(),
        })
    }

    /// Return the immutable owner selected at startup.
    pub fn owner(&self) -> ExecSourceOwner {
        self.owner
    }

    /// Return the immutable continuity claim selected at startup.
    pub fn coverage_scope(&self) -> ExecCoverageScope {
        self.coverage_scope
    }

    /// Return local routing counters.
    pub fn counters(&self) -> ExecSourceRouteCounters {
        self.counters
    }

    /// Whether selected-source eligibility has stopped permanently.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Stop eligibility if the shared process/fork/exit collector fails.
    pub fn process_collector_failed(&mut self) {
        self.fail_owner();
    }

    /// Stop eligibility when the selected exec source fails.
    pub fn source_failed(&mut self, source: ExecSourceOwner) {
        if source == self.owner {
            self.fail_owner();
        }
    }

    /// Stop graph eligibility if its ordered lifecycle or replay state fails.
    pub fn graph_lifecycle_failed(&mut self) {
        self.source_failed(ExecSourceOwner::GraphKernel);
    }

    /// Classify one event without publishing it or inferring a cross-source join.
    ///
    /// The caller must pass observations with their actual source identity.
    /// An unhealthy selected source is sticky-failed; a healthy unselected
    /// source never becomes a fallback during this attachment.
    pub fn route(
        &mut self,
        source: ExecSourceOwner,
        event: &ProcessExecEvent,
        source_healthy: bool,
    ) -> Result<ExecSourceRoute, String> {
        if source != self.owner {
            self.counters.suppressed_nonowner = self.counters.suppressed_nonowner.saturating_add(1);
            return Ok(ExecSourceRoute::SuppressedNonOwner);
        }
        if self.failed {
            self.counters.refused = self.counters.refused.saturating_add(1);
            return Err("selected exec source failed; live fallback is forbidden".to_owned());
        }
        if !source_healthy {
            self.fail_owner();
            self.counters.refused = self.counters.refused.saturating_add(1);
            return Err("selected exec source is unhealthy".to_owned());
        }
        let schema_matches = match self.owner {
            ExecSourceOwner::ProcessCollector => {
                event.schema_version == 1
                    || event.schema_version == PROCESS_EXEC_EVENT_SCHEMA_VERSION
                    || event.schema_version
                        == darkaegis_events::EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
            }
            ExecSourceOwner::GraphKernel => {
                event.schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                    || event.schema_version == PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
            }
        };
        if !schema_matches || Event::ProcessExec(event.clone()).validate().is_err() {
            self.fail_owner();
            self.counters.refused = self.counters.refused.saturating_add(1);
            return Err("selected exec source supplied an invalid candidate".to_owned());
        }
        self.counters.eligible = self.counters.eligible.saturating_add(1);
        Ok(ExecSourceRoute::Eligible)
    }

    fn fail_owner(&mut self) {
        if !self.failed {
            self.failed = true;
            self.counters.owner_failures = self.counters.owner_failures.saturating_add(1);
        }
    }
}
