//! Bounded local security-alert emission.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::alert_rate_limit::{
    Decision as RateLimitDecision, RateLimiter, Scope, WINDOW as RATE_LIMIT_WINDOW,
};
use darkaegis_common::config::AlertHistoryConfig;
use darkaegis_detection::DetectionFinding;
use darkaegis_events::{
    ALERT_SCHEMA_VERSION, AlertConfidence, AlertEvidence, AlertEvidenceRole, AlertEvidenceStep,
    AlertEvidenceStepKind, AlertEvidenceStepRelation, AlertProcessIdentity, AlertSeverity,
    BEHAVIOR_TAXONOMY_VERSION, BehaviorCategory, ProcessFaultEvent, SecurityAlert,
};
use darkaegis_protocol::LocalAlertStoreStatus;
use darkaegis_protocol::{
    AlertHistoryStatus, AlertPriorityBand, AlertPriorityResponse, AlertProcessFilter,
    PROTOCOL_VERSION, RecentAlertSummary,
};
use darkaegis_scoring::score_alert;
use darkaegis_storage::{load_protected_json, store_protected_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

#[cfg(feature = "local-alert-sqlite")]
use crate::alert_store::LocalAlertStore;
#[cfg(feature = "local-alert-sqlite")]
use darkaegis_common::config::LocalAlertStoreConfig;
#[cfg(feature = "local-alert-sqlite")]
use darkaegis_storage::sqlite_alerts::StoredAlertQuery;

/// A dedicated target lets security records bypass the configurable operational
/// log threshold while still using the same stdout/journald transport.
pub(crate) const SECURITY_LOG_TARGET: &str = "darkaegis_security";

const SELF_TEST_RULE_ID: &str = "DA-SELF-TEST";
pub(crate) const RECENT_ALERT_CAPACITY: usize = 128;
pub(crate) const ALERT_DETAIL_CAPACITY: usize = 32;
const ALERT_HISTORY_STATE_SCHEMA_VERSION: u32 = 1;
const ALERT_HISTORY_MAX_BYTES: usize = 2 * 1024 * 1024;
const MILLIS_PER_DAY: u64 = 86_400_000;
const MAX_EXECUTABLE_CHARS: usize = 1_024;
const MAX_EXPLANATION_CHARS: usize = 2_048;
const TRUNCATION_MARKER: &str = " [TRUNCATED]";

/// Alert totals used by health status and rate-limit diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AlertCounts {
    pub(crate) emitted: u64,
    pub(crate) suppressed: u64,
}

#[cfg(feature = "local-alert-sqlite")]
fn alert_summary(alert: &SecurityAlert) -> RecentAlertSummary {
    RecentAlertSummary {
        process_generation_domain: alert.process.generation_domain,
        alert_id: alert.alert_id.clone(),
        timestamp_unix_ms: alert.timestamp_unix_ms,
        severity: alert.severity,
        rule_id: alert.rule_id.clone(),
        rule_name: alert.rule_name.clone(),
        process_pid: alert.process.pid,
        process_start_monotonic_ns: alert.process.start_time_monotonic_ns,
        risk_score: alert.risk.score,

        file_activity: file_activity_hint(alert),
        rationale: alert.rationale.clone(),
        source_event_id: alert.event_id.clone(),
        test: alert.test,
    }
}

/// Result returned to the administrator who requested a self-test alert.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TestAlertOutcome {
    pub(crate) emitted: bool,
    pub(crate) alert_id: Option<String>,
    pub(crate) suppressed_in_window: u64,
    pub(crate) totals: AlertCounts,
}

/// Bounded, process-lifetime view of emitted alerts. It is not a journal.
pub(crate) struct RecentAlertsSnapshot {
    pub(crate) alerts: Vec<RecentAlertSummary>,
    pub(crate) evicted: u64,
    pub(crate) persistence_enabled: bool,
    pub(crate) persistence_dirty: bool,
    pub(crate) checkpoint_failures: u64,
}

/// One keyset page computed under a single ring lock. Later appends do not
/// shift an existing cursor; expiry or capacity eviction makes it invalid.
pub(crate) struct AlertSummariesPageSnapshot {
    pub(crate) alerts: Vec<RecentAlertSummary>,
    pub(crate) next_before: Option<String>,
    pub(crate) retained: usize,
    pub(crate) matching_retained: usize,
    pub(crate) evicted: u64,
    pub(crate) persistence_enabled: bool,
    pub(crate) persistence_dirty: bool,
    pub(crate) checkpoint_failures: u64,
}

pub(crate) enum AlertDetailLookup {
    Found(Box<SecurityAlert>),
    SummaryOnly,
    NotRetained,
}

type StoredAlertSummaryPage = (Vec<RecentAlertSummary>, Option<String>);

#[derive(Default)]
struct RecentAlerts {
    alerts: VecDeque<RecentAlertSummary>,
    details: VecDeque<SecurityAlert>,
    file_activity: HashMap<String, darkaegis_events::FileAlertActivityHint>,
    evicted: u64,
    loaded_from_disk: bool,
    generation: u64,
    persisted_generation: u64,
}

fn file_activity_hint(alert: &SecurityAlert) -> Option<darkaegis_events::FileAlertActivityHint> {
    let (repeat, execution) = darkaegis_events::file_alert_activity_scope(alert)?;
    let hash = |value: Vec<u8>| {
        Sha256::digest(value)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    Some(darkaegis_events::FileAlertActivityHint {
        repeat_scope: hash(serde_json::to_vec(&repeat).ok()?),
        execution_scope: hash(serde_json::to_vec(&execution).ok()?),
    })
}

fn with_listing_hints(summary: RecentAlertSummary, recent: &RecentAlerts) -> RecentAlertSummary {
    let mut summary = summary;
    summary.file_activity = recent.file_activity.get(&summary.alert_id).cloned();
    summary
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AlertHistoryState {
    schema_version: u32,
    evicted: u64,
    alerts: Vec<RecentAlertSummary>,
}

struct AlertHistoryPersistence {
    path: PathBuf,
    owner_uid: u32,
    interval: Duration,
    retention_days: u16,
}

/// Serializes rate-limit decisions while keeping lifetime totals lock-free.
pub(crate) struct AlertEmitter {
    limiter: Mutex<RateLimiter>,
    recent: Mutex<RecentAlerts>,
    persistence: Option<AlertHistoryPersistence>,
    #[cfg(feature = "local-alert-sqlite")]
    local_store: Option<LocalAlertStore>,
    persistence_write: Mutex<()>,
    checkpoint_failures: AtomicU64,
    emitted: AtomicU64,
    suppressed: AtomicU64,
    sequence: AtomicU64,
}

impl Default for AlertEmitter {
    fn default() -> Self {
        Self {
            limiter: Mutex::new(RateLimiter::default()),
            recent: Mutex::new(RecentAlerts::default()),
            persistence: None,
            #[cfg(feature = "local-alert-sqlite")]
            local_store: None,
            persistence_write: Mutex::new(()),
            checkpoint_failures: AtomicU64::new(0),
            emitted: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
        }
    }
}

impl AlertEmitter {
    /// Loads an explicitly configured protected history, refusing corrupt or
    /// weakly protected state before the agent begins serving requests.
    pub(crate) fn configured(config: &AlertHistoryConfig, owner_uid: u32) -> Result<Self, String> {
        let Some(path) = &config.state_path else {
            return Ok(Self::default());
        };
        let loaded =
            load_protected_json::<AlertHistoryState>(path, ALERT_HISTORY_MAX_BYTES, owner_uid)
                .map_err(|error| format!("failed to load protected alert history: {error}"))?;
        let mut recent = RecentAlerts::default();
        if let Some(state) = loaded {
            state.validate()?;
            recent.alerts = state.alerts.into();
            recent.evicted = state.evicted;
            recent.loaded_from_disk = true;
            recent.prune_expired(unix_millis()?, config.retention_days);
        }
        Ok(Self {
            recent: Mutex::new(recent),
            persistence: Some(AlertHistoryPersistence {
                path: path.clone(),
                owner_uid,
                interval: Duration::from_secs(config.checkpoint_interval_seconds),
                retention_days: config.retention_days,
            }),
            ..Self::default()
        })
    }

    pub(crate) fn checkpoint_interval(&self) -> Option<Duration> {
        self.persistence
            .as_ref()
            .map(|persistence| persistence.interval)
    }

    #[cfg(feature = "local-alert-sqlite")]
    pub(crate) fn enable_local_store(
        &mut self,
        config: &LocalAlertStoreConfig,
        owner_uid: u32,
    ) -> Result<(), String> {
        self.local_store = Some(LocalAlertStore::start(config, owner_uid)?);
        Ok(())
    }

    pub(crate) fn local_store_status(&self) -> LocalAlertStoreStatus {
        #[cfg(feature = "local-alert-sqlite")]
        {
            if let Some(store) = &self.local_store {
                return store.status();
            }
            LocalAlertStoreStatus {
                available: true,
                fault_evidence_available: cfg!(feature = "local-alert-fault-evidence"),
                ..LocalAlertStoreStatus::default()
            }
        }
        #[cfg(not(feature = "local-alert-sqlite"))]
        {
            LocalAlertStoreStatus::default()
        }
    }

    pub(crate) fn flush_local_store(&self) -> Result<(), String> {
        #[cfg(feature = "local-alert-sqlite")]
        if let Some(store) = &self.local_store {
            return store.flush();
        }
        Ok(())
    }

    pub(crate) fn history_status(&self) -> AlertHistoryStatus {
        let mut status = AlertHistoryStatus {
            active: self.persistence.is_some(),
            detail_capacity: ALERT_DETAIL_CAPACITY,
            retention_days: self.persistence.as_ref().map(|value| value.retention_days),
            checkpoint_interval_seconds: self
                .persistence
                .as_ref()
                .map(|value| value.interval.as_secs()),
            checkpoint_failures: self.checkpoint_failures.load(Ordering::Relaxed),
            ..AlertHistoryStatus::default()
        };
        match self.recent.lock() {
            Ok(recent) => {
                status.loaded_from_disk = recent.loaded_from_disk;
                status.retained = recent.alerts.len();
                status.details_retained = recent.details.len();
                status.evicted = recent.evicted;
                status.dirty = status.active && recent.generation != recent.persisted_generation;
            }
            Err(_) => status.read_error = true,
        }
        status
    }

    /// Atomically checkpoints only when the protected summary ring changed.
    /// A failed write leaves the generation dirty for a later retry.
    pub(crate) fn persist_checkpoint(&self) -> Result<bool, String> {
        let Some(persistence) = &self.persistence else {
            return Ok(false);
        };
        let _write_guard = self
            .persistence_write
            .lock()
            .map_err(|_| "alert-history checkpoint lock is unavailable".to_owned())?;
        let (state, generation) = {
            let mut recent = self
                .recent
                .lock()
                .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
            recent.prune_expired(unix_millis()?, persistence.retention_days);
            if recent.generation == recent.persisted_generation {
                return Ok(false);
            }
            (
                AlertHistoryState {
                    schema_version: ALERT_HISTORY_STATE_SCHEMA_VERSION,
                    evicted: recent.evicted,
                    alerts: recent.alerts.iter().cloned().collect(),
                },
                recent.generation,
            )
        };
        if let Err(error) = store_protected_json(
            &persistence.path,
            &state,
            ALERT_HISTORY_MAX_BYTES,
            persistence.owner_uid,
        ) {
            saturating_increment(&self.checkpoint_failures);
            return Err(format!(
                "failed to persist protected alert history: {error}"
            ));
        }
        self.recent
            .lock()
            .map_err(|_| "recent-alert buffer is unavailable".to_owned())?
            .persisted_generation = generation;
        Ok(true)
    }

    /// Read newest emitted records without adding fields beyond the validated
    /// and sanitized local security-alert record.
    pub(crate) fn recent(&self, limit: usize) -> Result<RecentAlertsSnapshot, String> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
        if let Some(persistence) = &self.persistence {
            recent.prune_expired(unix_millis()?, persistence.retention_days);
        }
        Ok(RecentAlertsSnapshot {
            alerts: recent
                .alerts
                .iter()
                .rev()
                .take(limit)
                .cloned()
                .map(|row| with_listing_hints(row, &recent))
                .collect(),
            evicted: recent.evicted,
            persistence_enabled: self.persistence.is_some(),
            persistence_dirty: recent.generation != recent.persisted_generation,
            checkpoint_failures: self.checkpoint_failures.load(Ordering::Relaxed),
        })
    }

    /// Return one filtered page from the fixed-capacity summary ring. A
    /// missing anchor is refused so callers never mistake a gap for a complete
    /// history. This remains a linear scan over at most 128 records.
    pub(crate) fn page(
        &self,
        before: Option<&str>,
        limit: usize,
        severity: Option<AlertSeverity>,
        rule_id: Option<&str>,
        process: Option<AlertProcessFilter>,
    ) -> Result<AlertSummariesPageSnapshot, String> {
        if process
            .as_ref()
            .is_some_and(|p| !darkaegis_events::valid_boot_session_id(&p.boot_session_id))
        {
            return Err("process boot identity is invalid".to_owned());
        }
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
        if let Some(persistence) = &self.persistence {
            recent.prune_expired(unix_millis()?, persistence.retention_days);
        }
        let ordered: Vec<&RecentAlertSummary> = recent.alerts.iter().rev().collect();
        let start = if let Some(anchor) = before {
            let mut positions = ordered
                .iter()
                .enumerate()
                .filter(|(_, alert)| alert.alert_id == anchor)
                .map(|(index, _)| index);
            let position = positions
                .next()
                .ok_or_else(|| "alert page cursor is no longer retained".to_owned())?;
            if positions.next().is_some() {
                return Err("alert page cursor is ambiguous".to_owned());
            }
            position + 1
        } else {
            0
        };
        let matches_filter = |alert: &&RecentAlertSummary| {
            severity.is_none_or(|value| alert.severity == value)
                && rule_id.is_none_or(|value| alert.rule_id == value)
                && process.as_ref().is_none_or(|value| {
                    alert.process_generation_domain == value.generation_domain
                        && alert.process_pid == value.pid
                        && alert.process_start_monotonic_ns == Some(value.start_time_monotonic_ns)
                        && darkaegis_events::source_event_boot_session_id(&alert.source_event_id)
                            == Some(value.boot_session_id.as_str())
                })
        };
        if before.is_some() && !matches_filter(&ordered[start - 1]) {
            return Err("alert page cursor does not match the filters".to_owned());
        }
        let matching_retained = ordered.iter().filter(|alert| matches_filter(alert)).count();
        let mut matching_older = ordered
            .iter()
            .skip(start)
            .filter(|alert| matches_filter(alert));
        let alerts: Vec<_> = matching_older
            .by_ref()
            .take(limit)
            .map(|alert| with_listing_hints((*alert).clone(), &recent))
            .collect();
        let next_before = if matching_older.next().is_some() {
            alerts.last().map(|alert| alert.alert_id.clone())
        } else {
            None
        };
        Ok(AlertSummariesPageSnapshot {
            alerts,
            next_before,
            retained: recent.alerts.len(),
            matching_retained,
            evicted: recent.evicted,
            persistence_enabled: self.persistence.is_some(),
            persistence_dirty: recent.generation != recent.persisted_generation,
            checkpoint_failures: self.checkpoint_failures.load(Ordering::Relaxed),
        })
    }

    /// Return a full alert only while this agent process retains it. Protected
    /// summary checkpoints intentionally do not contain full detail records.
    pub(crate) fn detail(&self, alert_id: &str) -> Result<AlertDetailLookup, String> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
        if let Some(persistence) = &self.persistence {
            recent.prune_expired(unix_millis()?, persistence.retention_days);
        }
        if let Some(alert) = recent
            .details
            .iter()
            .find(|alert| alert.alert_id == alert_id)
        {
            return Ok(AlertDetailLookup::Found(Box::new(alert.clone())));
        }
        if recent.alerts.iter().any(|alert| alert.alert_id == alert_id) {
            Ok(AlertDetailLookup::SummaryOnly)
        } else {
            Ok(AlertDetailLookup::NotRetained)
        }
    }

    /// Optional persisted exact-ID lookup. This may wait for the store worker,
    /// so the IPC handler must invoke it through a blocking task.
    pub(crate) fn stored_detail(&self, alert_id: &str) -> Result<Option<SecurityAlert>, String> {
        #[cfg(feature = "local-alert-sqlite")]
        if let Some(store) = &self.local_store {
            return store.get(alert_id);
        }
        let _ = alert_id;
        Ok(None)
    }

    /// Exact cited-fault read; the caller must first verify the runtime opt-in
    /// and run this worker-queued operation off the async IPC executor.
    #[cfg(feature = "local-alert-fault-evidence")]
    pub(crate) fn stored_fault_evidence(
        &self,
        alert_id: &str,
        event_id: &str,
    ) -> Result<Option<darkaegis_storage::fault_evidence::FaultEvidenceCandidate>, String> {
        self.local_store
            .as_ref()
            .ok_or_else(|| "fault evidence retention is not active".to_owned())?
            .get_fault_evidence(alert_id, event_id)
    }

    /// Join only exact source events within the same process lifetime.
    pub(crate) fn digest_findings(
        &self,
        hit: &mut darkaegis_protocol::DigestHit,
    ) -> Result<(), String> {
        let (Some(process), Some(exec), Some(boot)) =
            (hit.process, hit.exec_event_id.as_ref(), hit.boot.as_ref())
        else {
            return Ok(());
        };
        let Some(start) = process.start_time_monotonic_ns else {
            return Ok(());
        };
        let scope = AlertProcessFilter {
            boot_session_id: boot.clone(),
            generation_domain: process.generation_domain,
            pid: process.pid,
            start_time_monotonic_ns: start,
        };
        let sources = [&hit.cursor.source, exec];
        let mut rows = {
            let mut recent = self
                .recent
                .lock()
                .map_err(|_| "recent alerts unavailable".to_owned())?;
            if let Some(config) = &self.persistence {
                recent.prune_expired(unix_millis()?, config.retention_days);
            }
            recent
                .alerts
                .iter()
                .rev()
                .filter(|r| sources.contains(&&r.source_event_id))
                .cloned()
                .collect::<Vec<_>>()
        };
        let mut failed = false;
        for source in sources {
            match self.stored_page(
                None,
                4,
                None,
                None,
                Some(scope.clone()),
                Some(source.clone()),
            ) {
                Ok(Some((stored, more))) => {
                    rows.extend(stored);
                    hit.more_findings |= more.is_some();
                }
                Ok(None) => {}
                Err(_) => failed = true,
            }
        }
        for r in rows {
            if r.test
                || r.process_pid != scope.pid
                || r.process_generation_domain != scope.generation_domain
                || r.process_start_monotonic_ns != Some(start)
                || !sources.contains(&&r.source_event_id)
                || darkaegis_events::source_event_boot_session_id(&r.source_event_id)
                    != Some(boot.as_str())
                || hit.findings.iter().any(|a| a.alert_id == r.alert_id)
            {
                continue;
            }
            if hit.findings.len() == 4 {
                hit.more_findings = true;
                break;
            }
            hit.findings.push(darkaegis_protocol::DigestFinding {
                alert_id: r.alert_id,
                rule: r.rule_name,
            });
        }
        if failed {
            Err("retained findings unavailable".into())
        } else {
            Ok(())
        }
    }

    /// Optional full-alert history, mapped back to the compact local summary
    /// projection. The IPC handler must run this worker read off the executor.
    pub(crate) fn stored_page(
        &self,
        before: Option<String>,
        limit: u16,
        severity: Option<AlertSeverity>,
        rule_id: Option<String>,
        process: Option<AlertProcessFilter>,
        source_event_id: Option<String>,
    ) -> Result<Option<StoredAlertSummaryPage>, String> {
        #[cfg(feature = "local-alert-sqlite")]
        if let Some(store) = &self.local_store {
            let page = store.page(StoredAlertQuery {
                before,
                limit,
                severity,
                rule_id,
                process: process.map(|value| {
                    (
                        value.generation_domain,
                        value.boot_session_id,
                        value.pid,
                        value.start_time_monotonic_ns,
                    )
                }),
                source_event_id,
            })?;
            return Ok(Some((
                page.alerts.iter().map(alert_summary).collect(),
                page.next_before,
            )));
        }
        let _ = (before, limit, severity, rule_id, process, source_event_id);
        Ok(None)
    }

    /// Current retained severity bands; this is not an unread/acknowledged state.
    /// The opt-in full store takes precedence over the process-lifetime ring.
    pub(crate) fn priority(&self) -> Result<AlertPriorityResponse, String> {
        #[cfg(feature = "local-alert-sqlite")]
        if let Some(store) = &self.local_store {
            let snapshot = store.priority()?;
            return Ok(AlertPriorityResponse {
                protocol_version: PROTOCOL_VERSION,
                scope: "stored_history".to_owned(),
                retention_days: self.local_store_status().retention_days,
                evicted: None,
                diagnostic_count: snapshot.diagnostic_count,
                bands: snapshot
                    .bands
                    .into_iter()
                    .map(|(severity, count, latest)| AlertPriorityBand {
                        severity,
                        count,
                        latest: latest.as_ref().map(alert_summary),
                    })
                    .collect(),
            });
        }
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
        if let Some(persistence) = &self.persistence {
            recent.prune_expired(unix_millis()?, persistence.retention_days);
        }
        let severities = [
            AlertSeverity::Critical,
            AlertSeverity::High,
            AlertSeverity::Medium,
            AlertSeverity::Low,
            AlertSeverity::Informational,
        ];
        let diagnostic_count = recent.alerts.iter().filter(|alert| alert.test).count() as u64;
        let bands = severities
            .into_iter()
            .map(|severity| {
                let mut matching = recent
                    .alerts
                    .iter()
                    .rev()
                    .filter(|alert| !alert.test && alert.severity == severity);
                let latest = matching.next().cloned();
                let count = u64::try_from(matching.count())
                    .unwrap_or(u64::MAX)
                    .saturating_add(u64::from(latest.is_some()));
                AlertPriorityBand {
                    severity,
                    count,
                    latest,
                }
            })
            .collect();
        Ok(AlertPriorityResponse {
            protocol_version: PROTOCOL_VERSION,
            scope: "summary_ring".to_owned(),
            retention_days: self.persistence.as_ref().map(|value| value.retention_days),
            evicted: Some(recent.evicted),
            diagnostic_count,
            bands,
        })
    }

    /// Returns process-lifetime totals without waiting on the rate limiter.
    pub(crate) fn counts(&self) -> AlertCounts {
        AlertCounts {
            emitted: self.emitted.load(Ordering::Relaxed),
            suppressed: self.suppressed.load(Ordering::Relaxed),
        }
    }

    /// Bounded current-window quotas and lifetime recording omissions. Missing
    /// status means an unavailable limiter, never zero omitted findings.
    pub(crate) fn rate_limit_status(&self) -> Option<darkaegis_protocol::AlertRateLimitStatus> {
        self.limiter
            .lock()
            .ok()
            .map(|mut limiter| limiter.status(Instant::now()))
    }

    /// Emits a fixed diagnostic record. No caller-controlled journal text is
    /// accepted by this administrative endpoint.
    pub(crate) fn emit_self_test(&self) -> Result<TestAlertOutcome, String> {
        self.emit_self_test_with_severity(AlertSeverity::Informational)
    }

    /// Emits a severity-display diagnostic. The record remains `test=true`
    /// and never claims to be a detection from canonical telemetry.
    pub(crate) fn emit_self_test_with_severity(
        &self,
        severity: AlertSeverity,
    ) -> Result<TestAlertOutcome, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock is before the Unix epoch".to_owned())?;
        let timestamp_unix_ms = u64::try_from(now.as_millis())
            .map_err(|_| "system clock exceeds the supported timestamp range".to_owned())?;
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let executable = match std::env::current_exe() {
            Ok(path) => Some(path.to_string_lossy().into_owned()),
            Err(_) => Some("darkaegis-agent".to_owned()),
        };
        let suffix = format!("{timestamp_unix_ms:016x}-{pid:08x}-{sequence:016x}");

        let alert = SecurityAlert {
            file_context: None,
            schema_version: ALERT_SCHEMA_VERSION,
            alert_id: format!("da-alert-{suffix}"),
            event_id: format!("da-self-test-{suffix}"),
            timestamp_unix_ms,
            severity,
            confidence: AlertConfidence::High,
            rule_id: SELF_TEST_RULE_ID.to_owned(),
            rule_name: if severity == AlertSeverity::Informational {
                "Local alert pipeline self-test".to_owned()
            } else {
                format!("Local {severity} alert pipeline self-test (not a detection)")
            },
            description: if severity == AlertSeverity::Informational {
                "Verifies local alert creation, validation, rate limiting, and logging".to_owned()
            } else {
                "Administrator-requested diagnostic; no threat was detected. Verifies local alert creation, validation, rate limiting, and logging".to_owned()
            },
            behavior_category: BehaviorCategory::Diagnostic,
            process: AlertProcessIdentity {
                generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
                pid,
                start_time_monotonic_ns: None,
                executable,
            },
            evidence: vec![AlertEvidence {
                event_id: format!("da-self-test-{suffix}"),
                role: AlertEvidenceRole::Primary,
            }],
            evidence_steps: vec![AlertEvidenceStep {
                event_id: format!("da-self-test-{suffix}"),
                kind: AlertEvidenceStepKind::DiagnosticTest,
                relation: AlertEvidenceStepRelation::Trigger,
            }],
            risk: score_alert(
                severity,
                AlertConfidence::High,
                BehaviorCategory::Diagnostic,
                0,
            ),
            rationale: if severity == AlertSeverity::Informational {
                "An administrator explicitly requested a diagnostic security alert".to_owned()
            } else {
                format!(
                    "An administrator explicitly requested a {severity} diagnostic alert. This is a display and pipeline test, not evidence of a threat."
                )
            },
            test: true,
        };

        self.emit(alert, Instant::now())
    }

    pub(crate) fn emit_detection_with_file_context(
        &self,
        finding: DetectionFinding,
        file_context: Option<darkaegis_events::AlertFileContext>,
    ) -> Result<Option<SecurityAlert>, String> {
        #[cfg(feature = "local-alert-fault-evidence")]
        let source_fault = self
            .local_store
            .as_ref()
            .filter(|store| store.fault_evidence_enabled())
            .and_then(|_| finding.cited_process_fault().cloned());
        #[cfg(not(feature = "local-alert-fault-evidence"))]
        let source_fault = None;
        let suffix = if finding.rule_id == "DA-FILE-WRITE-BLOCKED" {
            use sha2::{Digest, Sha256};
            Sha256::digest(finding.event_id.as_bytes()).iter().fold(
                String::from("fw-"),
                |mut id, byte| {
                    use std::fmt::Write;
                    write!(id, "{byte:02x}").expect("writing to String");
                    id
                },
            )
        } else {
            let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
            format!(
                "{:016x}-{:08x}-{sequence:016x}",
                finding.timestamp_unix_ms, finding.process.pid
            )
        };

        let supporting_evidence_count = finding.supporting_event_ids.len().saturating_sub(1);
        let risk = score_alert(
            finding.severity,
            finding.confidence,
            finding.behavior_category,
            supporting_evidence_count,
        );
        let evidence = finding
            .supporting_event_ids
            .into_iter()
            .map(|event_id| AlertEvidence {
                role: if event_id == finding.event_id {
                    AlertEvidenceRole::Primary
                } else {
                    AlertEvidenceRole::Supporting
                },
                event_id,
            })
            .collect();
        let alert = SecurityAlert {
            file_context,
            schema_version: if finding.process.generation_domain.is_legacy() {
                ALERT_SCHEMA_VERSION
            } else {
                darkaegis_events::EXACT_ALERT_IDENTITY_SCHEMA_VERSION
            },
            alert_id: format!("da-alert-{suffix}"),
            event_id: finding.event_id,
            timestamp_unix_ms: finding.timestamp_unix_ms,
            severity: finding.severity,
            confidence: finding.confidence,
            rule_id: finding.rule_id.to_owned(),
            rule_name: finding.rule_name.to_owned(),
            description: finding.description.to_owned(),
            behavior_category: finding.behavior_category,
            process: AlertProcessIdentity {
                generation_domain: finding.process.generation_domain,
                pid: finding.process.pid,
                start_time_monotonic_ns: finding.process.start_time_monotonic_ns,
                executable: finding.process_executable,
            },
            evidence,
            evidence_steps: finding.evidence_steps,
            risk,
            rationale: finding.rationale,
            test: false,
        };

        self.emit_with_source_and_alert(alert, Instant::now(), source_fault)
            .map(|(_outcome, emitted_alert)| emitted_alert)
    }

    fn emit(&self, alert: SecurityAlert, now: Instant) -> Result<TestAlertOutcome, String> {
        self.emit_with_source(alert, now, None)
    }

    fn emit_with_source(
        &self,
        alert: SecurityAlert,
        now: Instant,
        source_fault: Option<ProcessFaultEvent>,
    ) -> Result<TestAlertOutcome, String> {
        self.emit_with_source_and_alert(alert, now, source_fault)
            .map(|(outcome, _)| outcome)
    }

    fn emit_with_source_and_alert(
        &self,
        mut alert: SecurityAlert,
        now: Instant,
        source_fault: Option<ProcessFaultEvent>,
    ) -> Result<(TestAlertOutcome, Option<SecurityAlert>), String> {
        #[cfg(not(feature = "local-alert-sqlite"))]
        let _ = source_fault;
        // Text is sanitized at the sink even when it currently originates from a
        // trusted detector. Future telemetry must not bypass this boundary.
        alert.process.executable = alert
            .process
            .executable
            .as_deref()
            .map(|value| sanitize_log_text(value, MAX_EXECUTABLE_CHARS));
        alert.rule_name = sanitize_log_text(&alert.rule_name, 256);
        alert.description = sanitize_log_text(&alert.description, 1_024);
        alert.rationale = sanitize_log_text(&alert.rationale, MAX_EXPLANATION_CHARS);
        // The optional full-alert store's existing 32-KiB ceiling also bounds
        // this attachment. Prefer the exact target over optional ancestry and
        // image labels; never truncate a path or lose the original finding.
        while alert.file_context.is_some()
            && serde_json::to_vec(&alert).map_err(|e| e.to_string())?.len() > 32 * 1024
        {
            let context = alert.file_context.as_mut().expect("context present");
            if context.ancestry.pop().is_some() {
                context.ancestry_status = darkaegis_events::AlertFileAncestryStatus::LimitReached;
                continue;
            }
            if context
                .observed_execution
                .as_mut()
                .and_then(|e| e.image.take())
                .is_some()
            {
                continue;
            }
            if context.observed_execution.take().is_some() {
                context.ancestry_status = darkaegis_events::AlertFileAncestryStatus::Unavailable;
                continue;
            }
            alert.file_context = None;
        }
        alert.validate().map_err(|error| error.to_string())?;

        let confirmed_write = alert.rule_id == "DA-FILE-WRITE-BLOCKED";
        let scope = Scope::from_alert(&alert)?;
        let decision = if confirmed_write {
            // The kernel already denied this particular request. Every distinct
            // denial needs a receipt, even during a burst from one process.
            #[cfg(feature = "local-alert-sqlite")]
            if let Some(store) = &self.local_store {
                store.commit_file_denial(&alert)?;
            }
            let recent = self
                .recent
                .lock()
                .map_err(|_| "recent alerts unavailable")?;
            if recent.alerts.iter().any(|r| r.alert_id == alert.alert_id) {
                return Ok((
                    TestAlertOutcome {
                        emitted: false,
                        alert_id: Some(alert.alert_id.clone()),
                        suppressed_in_window: 0,
                        totals: self.counts(),
                    },
                    None,
                ));
            }
            RateLimitDecision::Emit
        } else {
            self.limiter
                .lock()
                .map_err(|_| "security-alert rate limiter is unavailable")?
                .evaluate(&scope, &alert, now, unix_millis().unwrap_or(0))
        };

        match decision {
            RateLimitDecision::Emit => {
                let process_executable =
                    alert.process.executable.as_deref().unwrap_or("unavailable");
                let process_start_monotonic_ns = alert
                    .process
                    .start_time_monotonic_ns
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "unavailable".to_owned());
                let supporting_event_ids = alert
                    .evidence
                    .iter()
                    .map(|evidence| evidence.event_id.as_str())
                    .collect::<Vec<_>>();
                let supporting_event_ids = serde_json::to_string(&supporting_event_ids)
                    .map_err(|error| format!("failed to serialize alert evidence: {error}"))?;
                let evidence = serde_json::to_string(&alert.evidence).map_err(|error| {
                    format!("failed to serialize structured alert evidence: {error}")
                })?;
                let risk_factors = serde_json::to_string(&alert.risk.factors)
                    .map_err(|error| format!("failed to serialize risk factors: {error}"))?;

                warn!(
                    target: SECURITY_LOG_TARGET,
                    event = "security_alert",
                    alert_schema_version = alert.schema_version,
                    behavior_taxonomy_version = BEHAVIOR_TAXONOMY_VERSION,
                    behavior_category = %alert.behavior_category,
                    alert_id = %alert.alert_id,
                    source_event_id = %alert.event_id,
                    alert_timestamp_unix_ms = alert.timestamp_unix_ms,
                    severity = %alert.severity,
                    confidence = %alert.confidence,
                    rule_id = %alert.rule_id,
                    rule_name = %alert.rule_name,
                    rule_description = %alert.description,
                    process_pid = alert.process.pid,
                    process_start_monotonic_ns = %process_start_monotonic_ns,
                    process_executable = %process_executable,
                    supporting_event_ids = %supporting_event_ids,
                    evidence = %evidence,
                    risk_model_version = alert.risk.model_version,
                    risk_score = alert.risk.score,
                    risk_band = %alert.risk.band,
                    risk_factors = %risk_factors,
                    test = alert.test,
                    rationale = %alert.rationale,
                    explanation = %alert.rationale,
                    "DarkAegis security alert"
                );

                #[cfg(feature = "local-alert-sqlite")]
                if let Some(store) = self.local_store.as_ref().filter(|_| !confirmed_write) {
                    store.enqueue(alert.clone(), source_fault);
                }

                let mut recent = self
                    .recent
                    .lock()
                    .map_err(|_| "recent-alert buffer is unavailable".to_owned())?;
                if recent.alerts.len() == RECENT_ALERT_CAPACITY {
                    if let Some(evicted) = recent.alerts.pop_front() {
                        recent.file_activity.remove(&evicted.alert_id);
                    }
                    recent.evicted = recent.evicted.saturating_add(1);
                }
                recent.alerts.push_back(RecentAlertSummary {
                    process_generation_domain: alert.process.generation_domain,
                    alert_id: alert.alert_id.clone(),
                    timestamp_unix_ms: alert.timestamp_unix_ms,
                    severity: alert.severity,
                    rule_id: alert.rule_id.clone(),
                    rule_name: alert.rule_name.clone(),
                    process_pid: alert.process.pid,
                    process_start_monotonic_ns: alert.process.start_time_monotonic_ns,
                    risk_score: alert.risk.score,

                    file_activity: None,
                    rationale: alert.rationale.clone(),
                    source_event_id: alert.event_id.clone(),
                    test: alert.test,
                });
                if recent.details.len() == ALERT_DETAIL_CAPACITY {
                    recent.details.pop_front();
                }
                let alert_id = alert.alert_id.clone();
                if let Some(hint) = file_activity_hint(&alert) {
                    recent.file_activity.insert(alert_id.clone(), hint);
                }
                let emitted_alert = alert.clone();
                recent.details.push_back(alert);
                recent.generation = recent.generation.saturating_add(1);
                drop(recent);
                saturating_increment(&self.emitted);

                Ok((
                    TestAlertOutcome {
                        emitted: true,
                        alert_id: Some(alert_id),
                        suppressed_in_window: 0,
                        totals: self.counts(),
                    },
                    Some(emitted_alert),
                ))
            }
            RateLimitDecision::Suppress {
                cause,
                suppressed_in_window,
                announce,
            } => {
                saturating_increment(&self.suppressed);
                let totals = self.counts();
                if announce {
                    warn!(
                        target: SECURITY_LOG_TARGET,
                        event = "security_alert_rate_limited",
                        rule_id = %alert.rule_id,
                        cause = ?cause,
                        window_seconds = RATE_LIMIT_WINDOW.as_secs(),
                        suppressed_in_window,
                        total_suppressed = totals.suppressed,
                        "alert recording allowance exhausted; findings withheld, canonical collection and prevention are independent"
                    );
                }

                Ok((
                    TestAlertOutcome {
                        emitted: false,
                        alert_id: None,
                        suppressed_in_window,
                        totals,
                    },
                    None,
                ))
            }
        }
    }
}

impl RecentAlerts {
    fn prune_expired(&mut self, now_unix_ms: u64, retention_days: u16) {
        let cutoff = now_unix_ms.saturating_sub(u64::from(retention_days) * MILLIS_PER_DAY);
        let latest_plausible = now_unix_ms.saturating_add(300_000);
        let before = self.alerts.len();
        self.alerts
            .retain(|alert| (cutoff..=latest_plausible).contains(&alert.timestamp_unix_ms));
        self.details
            .retain(|alert| (cutoff..=latest_plausible).contains(&alert.timestamp_unix_ms));
        let summaries: HashSet<&str> = self.alerts.iter().map(|a| a.alert_id.as_str()).collect();
        self.file_activity
            .retain(|id, _| summaries.contains(id.as_str()));
        let removed = before.saturating_sub(self.alerts.len());
        if removed > 0 {
            self.evicted = self.evicted.saturating_add(removed as u64);
            self.generation = self.generation.saturating_add(1);
        }
    }
}

impl AlertHistoryState {
    fn validate(&self) -> Result<(), String> {
        if self.schema_version != ALERT_HISTORY_STATE_SCHEMA_VERSION {
            return Err("unsupported protected alert-history schema".to_owned());
        }
        if self.alerts.len() > RECENT_ALERT_CAPACITY {
            return Err("protected alert history exceeds its record capacity".to_owned());
        }
        let mut identifiers = HashSet::with_capacity(self.alerts.len());
        for alert in &self.alerts {
            let valid_identifier = |value: &str, maximum: usize| {
                !value.is_empty()
                    && value.len() <= maximum
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                    })
            };
            let valid_text = |value: &str, maximum: usize| {
                !value.is_empty()
                    && value.chars().count() <= maximum
                    && !value.chars().any(char::is_control)
            };
            if !valid_identifier(&alert.alert_id, 128)
                || !valid_identifier(&alert.rule_id, 128)
                || !valid_identifier(&alert.source_event_id, 192)
                || !valid_text(&alert.rule_name, 256)
                || !valid_text(&alert.rationale, 2_048)
                || alert.timestamp_unix_ms == 0
                || alert.process_pid == 0
                || alert.process_start_monotonic_ns == Some(0)
                || alert.risk_score > 100
                || alert.file_activity.is_some()
                || !identifiers.insert(&alert.alert_id)
            {
                return Err("protected alert history contains an invalid summary".to_owned());
            }
        }
        Ok(())
    }
}

fn unix_millis() -> Result<u64, String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch".to_owned())?;
    u64::try_from(elapsed.as_millis())
        .map_err(|_| "system clock exceeds the supported timestamp range".to_owned())
}

fn saturating_increment(counter: &AtomicU64) {
    // Saturation preserves the invariant that an overflow can never make a
    // dropped-alert counter appear smaller than an earlier observation.
    let _result = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

/// Applies the initial local-log privacy policy: bound field size, remove
/// controls, and redact common credential-bearing command-line forms.
fn sanitize_log_text(input: &str, maximum_chars: usize) -> String {
    let was_truncated = input.chars().count() > maximum_chars;
    let content_limit = if was_truncated {
        maximum_chars.saturating_sub(TRUNCATION_MARKER.chars().count())
    } else {
        maximum_chars
    };
    let normalized = input
        .chars()
        .take(content_limit)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();

    let mut output = Vec::new();
    let mut redact_values = 0_u8;
    for token in normalized.split_whitespace() {
        if redact_values > 0 {
            output.push("[REDACTED]".to_owned());
            redact_values -= 1;
            continue;
        }
        if contains_uri_credentials(token) {
            output.push("[REDACTED_URI_CREDENTIALS]".to_owned());
            continue;
        }
        if let Some((key, _value)) = token.split_once('=') {
            if is_sensitive_key(key) {
                output.push(format!("{key}=[REDACTED]"));
                continue;
            }
        }
        if is_standalone_sensitive_key(token) {
            output.push(token.to_owned());
            redact_values = if normalized_key(token) == "authorization" {
                2
            } else {
                1
            };
            continue;
        }
        output.push(token.to_owned());
    }

    let mut sanitized = output.join(" ");
    if was_truncated {
        sanitized.push_str(TRUNCATION_MARKER);
    }
    sanitized
}

fn normalized_key(value: &str) -> String {
    value
        .trim_start_matches('-')
        .trim_end_matches(':')
        .to_ascii_lowercase()
        .replace('-', "_")
}

fn is_sensitive_key(value: &str) -> bool {
    let key = normalized_key(value);
    matches!(
        key.as_str(),
        "authorization"
            | "cookie"
            | "password"
            | "passwd"
            | "token"
            | "api_key"
            | "apikey"
            | "secret"
            | "access_key"
            | "private_key"
            | "credential"
            | "credentials"
    ) || key.ends_with("_password")
        || key.ends_with("_token")
        || key.ends_with("_secret")
        || key.ends_with("_api_key")
        || key.ends_with("_credential")
        || key.ends_with("_credentials")
}

fn is_standalone_sensitive_key(value: &str) -> bool {
    let option_or_header = value.starts_with('-') || value.ends_with(':');
    let environment_style = value
        .chars()
        .any(|character| character.is_ascii_uppercase())
        && value.chars().all(|character| {
            character.is_ascii_uppercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-')
        });
    (option_or_header || environment_style) && is_sensitive_key(value)
}

fn contains_uri_credentials(value: &str) -> bool {
    value
        .split_once("://")
        .and_then(|(_scheme, remainder)| remainder.split_once('@'))
        .is_some_and(|(user_info, _host)| user_info.contains(':'))
}
