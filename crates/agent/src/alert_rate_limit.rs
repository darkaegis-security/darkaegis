//! Finite alert admission. This module cannot authorize or prevent an action.
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use darkaegis_events::{AlertSeverity, ProcessGenerationDomain, SecurityAlert};
use darkaegis_protocol::{
    AlertLimitActor, AlertLimitCause as Cause, AlertLimitCounts, AlertLimitSample,
    AlertProcessFilter, AlertRateLimitStatus,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub(crate) const WINDOW: Duration = Duration::from_secs(60);
const REPEAT_LIMIT: u32 = 5;
const ACTOR_LIMIT: u32 = 64;
const ACTOR_ABSOLUTE: u32 = 68;
const HOST_REGULAR: u32 = 192;
const HOST_ABSOLUTE: u32 = 256;
const UNKNOWN_LIMIT: u32 = 32;
const DIAGNOSTIC_LIMIT: u32 = 5;
const MAX_SCOPES: usize = 1_024;
const MAX_ACTORS: usize = 512;
const MAX_SAMPLES: usize = 4;
type Key = [u8; 32];

fn hash(value: &impl Serialize) -> Result<Key, String> {
    let bytes =
        serde_json::to_vec(value).map_err(|e| format!("alert scope serialization failed: {e}"))?;
    Ok(Sha256::digest(bytes).into())
}

/// Identity is computed from validated original evidence, never display strings.
pub(crate) struct Scope {
    key: Key,
    actor: Option<(Key, AlertProcessFilter)>,
}
impl Scope {
    pub(crate) fn from_alert(alert: &SecurityAlert) -> Result<Self, String> {
        let actor = if alert.process.generation_domain
            == ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            && alert.process.pid != 0
        {
            darkaegis_events::source_event_boot_session_id(&alert.event_id)
                .zip(alert.process.start_time_monotonic_ns.filter(|v| *v != 0))
                .map(|(boot, birth)| AlertProcessFilter {
                    boot_session_id: boot.into(),
                    generation_domain: alert.process.generation_domain,
                    pid: alert.process.pid,
                    start_time_monotonic_ns: birth,
                })
        } else {
            None
        };
        let actor = actor.map(|p| hash(&p).map(|key| (key, p))).transpose()?;
        // Reuse the conservative eligibility predicate, but do not use its wall
        // clock presentation bucket as a rate-limit clock. Different rules and
        // severities remain distinct.
        let key = if darkaegis_events::file_alert_activity_scope(alert).is_some() {
            let context = alert
                .file_context
                .as_ref()
                .ok_or("missing validated file context")?;
            let execution = context
                .observed_execution
                .as_ref()
                .ok_or("missing validated execution")?;
            hash(&(
                1_u8,
                "file",
                &actor.as_ref().map(|v| &v.1),
                &alert.rule_id,
                alert.severity,
                &context.path,
                &context.device_id,
                &context.inode,
                &execution.event_id,
                &execution.execution_user,
            ))?
        } else {
            hash(&(
                1_u8,
                "observation",
                &actor.as_ref().map(|v| &v.1),
                &alert.rule_id,
                alert.severity,
                &alert.event_id,
            ))?
        };
        Ok(Self { key, actor })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Emit,
    Suppress {
        cause: Cause,
        suppressed_in_window: u64,
        announce: bool,
    },
}
struct Actor {
    emitted: u32,
    highest_severity: u8,
}
struct Sample {
    key: Key,
    value: AlertLimitSample,
}

pub(crate) struct RateLimiter {
    started: Option<Instant>,
    scopes: HashMap<Key, u32>,
    actors: HashMap<Key, Actor>,
    admitted: u32,
    diagnostics: u32,
    diagnostic_withheld: u64,
    unknown: u32,
    withheld: u64,
    announced: u8,
    omissions: AlertLimitCounts,
    samples: VecDeque<Sample>,
    maximum_scopes: usize,
    maximum_actors: usize,
}
impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            started: None,
            scopes: HashMap::new(),
            actors: HashMap::new(),
            admitted: 0,
            diagnostics: 0,
            diagnostic_withheld: 0,
            unknown: 0,
            withheld: 0,
            announced: 0,
            omissions: AlertLimitCounts::default(),
            samples: VecDeque::new(),
            maximum_scopes: MAX_SCOPES,
            maximum_actors: MAX_ACTORS,
        }
    }
}
impl RateLimiter {
    fn advance(&mut self, now: Instant) {
        if self
            .started
            .is_none_or(|start| now.saturating_duration_since(start) >= WINDOW)
        {
            self.started = Some(now);
            self.scopes.clear();
            self.actors.clear();
            self.admitted = 0;
            self.diagnostics = 0;
            self.diagnostic_withheld = 0;
            self.unknown = 0;
            self.withheld = 0;
            self.announced = 0;
        }
    }

    pub(crate) fn evaluate(
        &mut self,
        scope: &Scope,
        alert: &SecurityAlert,
        now: Instant,
        observed_unix_ms: u64,
    ) -> Decision {
        self.advance(now);
        let severity = severity_rank(alert.severity);
        let actor = scope
            .actor
            .as_ref()
            .and_then(|(key, _)| self.actors.get(key));
        let escalation = actor.is_some_and(|a| severity > a.highest_severity);
        let reserved = scope.actor.is_some() && (actor.is_none() || escalation);
        let cause = if alert.test {
            (self.diagnostics >= DIAGNOSTIC_LIMIT).then_some(Cause::DiagnosticQuota)
        } else if self
            .scopes
            .get(&scope.key)
            .is_some_and(|v| *v >= REPEAT_LIMIT)
        {
            Some(Cause::RepeatScope)
        } else if actor.is_some_and(|a| {
            a.emitted >= ACTOR_LIMIT && (!escalation || a.emitted >= ACTOR_ABSOLUTE)
        }) {
            Some(Cause::ActorQuota)
        } else if scope.actor.is_none() && self.unknown >= UNKNOWN_LIMIT {
            Some(Cause::UnattributedBudget)
        } else if self.admitted >= HOST_ABSOLUTE || (self.admitted >= HOST_REGULAR && !reserved) {
            Some(Cause::HostBudget)
        } else if (!self.scopes.contains_key(&scope.key)
            && self.scopes.len() >= self.maximum_scopes)
            || (scope
                .actor
                .as_ref()
                .is_some_and(|(key, _)| !self.actors.contains_key(key))
                && self.actors.len() >= self.maximum_actors)
        {
            Some(Cause::TrackingCapacity)
        } else {
            None
        };
        if let Some(cause) = cause {
            return self.suppress(scope, alert, cause, observed_unix_ms);
        }
        if alert.test {
            self.diagnostics += 1;
            return Decision::Emit;
        }
        self.admitted += 1;
        *self.scopes.entry(scope.key).or_default() += 1;
        if let Some((key, _)) = &scope.actor {
            let actor = self.actors.entry(*key).or_insert(Actor {
                emitted: 0,
                highest_severity: severity,
            });
            actor.emitted += 1;
            actor.highest_severity = actor.highest_severity.max(severity);
        } else {
            self.unknown += 1;
        }
        Decision::Emit
    }

    fn suppress(
        &mut self,
        scope: &Scope,
        alert: &SecurityAlert,
        cause: Cause,
        wall: u64,
    ) -> Decision {
        let (counter, bit) = match cause {
            Cause::RepeatScope => (&mut self.omissions.repeat_scope, 1),
            Cause::ActorQuota => (&mut self.omissions.actor_quota, 2),
            Cause::HostBudget => (&mut self.omissions.host_budget, 4),
            Cause::UnattributedBudget => (&mut self.omissions.unattributed_budget, 8),
            Cause::TrackingCapacity => (&mut self.omissions.tracking_capacity, 16),
            Cause::DiagnosticQuota => (&mut self.omissions.diagnostic_quota, 32),
        };
        *counter = counter.saturating_add(1);
        self.withheld = self.withheld.saturating_add(1);
        if cause == Cause::DiagnosticQuota {
            self.diagnostic_withheld = self.diagnostic_withheld.saturating_add(1);
        }
        let announce = self.announced & bit == 0;
        self.announced |= bit;
        if let Some(index) = self
            .samples
            .iter()
            .position(|s| s.key == scope.key && s.value.cause == cause)
        {
            if let Some(mut sample) = self.samples.remove(index) {
                sample.value.last_observed_unix_ms = wall;
                sample.value.sampled_omissions = sample.value.sampled_omissions.saturating_add(1);
                self.samples.push_back(sample);
            }
        } else {
            let target = alert
                .file_context
                .as_ref()
                .map(|c| c.path.escaped_display());
            let target_truncated = target.as_ref().is_some_and(|v| v.chars().count() > 160);
            let target = target.map(|v| v.chars().take(160).collect());
            if self.samples.len() == MAX_SAMPLES {
                self.samples.pop_front();
            }
            self.samples.push_back(Sample {
                key: scope.key,
                value: AlertLimitSample {
                    cause,
                    rule_id: alert.rule_id.clone(),
                    severity: alert.severity,
                    process: scope.actor.as_ref().map(|(_, p)| AlertLimitActor {
                        boot_session_id: p.boot_session_id.clone(),
                        generation_domain: p.generation_domain,
                        pid: p.pid,
                        start_time_monotonic_ns: p.start_time_monotonic_ns.to_string(),
                    }),
                    source_event_id: Some(alert.event_id.clone()),
                    target,
                    target_truncated,

                    first_observed_unix_ms: wall,
                    last_observed_unix_ms: wall,
                    sampled_omissions: 1,
                },
            });
        }
        Decision::Suppress {
            cause,
            suppressed_in_window: if cause == Cause::DiagnosticQuota {
                self.diagnostic_withheld
            } else {
                self.withheld
            },
            announce,
        }
    }

    pub(crate) fn status(&mut self, now: Instant) -> AlertRateLimitStatus {
        self.advance(now);
        let elapsed = self
            .started
            .map_or(Duration::ZERO, |start| now.saturating_duration_since(start));
        AlertRateLimitStatus {
            window_seconds: 60,
            remaining_ms: WINDOW.saturating_sub(elapsed).as_millis() as u64,
            repeat_limit: REPEAT_LIMIT,
            actor_limit: ACTOR_LIMIT,
            actor_absolute_limit: ACTOR_ABSOLUTE,
            host_regular_limit: HOST_REGULAR,
            host_absolute_limit: HOST_ABSOLUTE,
            unattributed_limit: UNKNOWN_LIMIT,
            diagnostic_limit: DIAGNOSTIC_LIMIT,
            admitted: self.admitted,
            diagnostics_admitted: self.diagnostics,
            withheld: self.withheld,
            omissions: self.omissions.clone(),
            recent_samples: self.samples.iter().map(|s| s.value.clone()).collect(),
        }
    }
}

fn severity_rank(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Informational => 0,
        AlertSeverity::Low => 1,
        AlertSeverity::Medium => 2,
        AlertSeverity::High => 3,
        AlertSeverity::Critical => 4,
    }
}
