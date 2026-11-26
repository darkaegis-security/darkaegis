//! Explicit operator containment. Restrictions are leased in the kernel.
mod nft;

use darkaegis_common::config::NetworkIsolationConfig;
use darkaegis_protocol::{
    NetworkIsolationAction as Action, NetworkIsolationPreview as Preview,
    NetworkIsolationRecord as Record, NetworkIsolationRequest as Request,
    NetworkIsolationResponse as Response, NetworkIsolationStatus as Status,
    NetworkIsolationTarget as Target, PROTOCOL_VERSION, ProcessResponseOrigin,
};
use darkaegis_storage::{load_protected_json, store_protected_json};
use nft::Firewall;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::Read,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECORDS: usize = 128;
fn now() -> u64 {
    crate::process::now_ms()
}
fn random_token() -> Result<String, String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| "isolation_randomness_unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
/// Shared configuration revision, including permission and management exceptions.
pub fn policy_sha256(config: &NetworkIsolationConfig) -> String {
    darkaegis_common::config::network_isolation_policy_sha256(config).unwrap_or_default()
}
fn code(reason: &str) -> String {
    reason
        .split(':')
        .next()
        .unwrap_or("isolation_backend_unavailable")
        .chars()
        .take(150)
        .collect()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    kind: String,
    table: String,
    tag: String,
    owner_target: Target,
    generation: u64,
    shape: Option<Value>,
    applied_policy: Option<String>,
    management_allow: Vec<String>,
    records: Vec<Record>,
}
impl Journal {
    fn fresh(target: Target) -> Result<Self, String> {
        let nonce = random_token()?;
        Ok(Self {
            schema_version: 1,
            kind: "darkaegis_network_isolation".into(),
            table: format!("da_i_{nonce}"),
            tag: format!("darkaegis:isolation:{}:{nonce}", target.boot_session_id),
            owner_target: target,
            generation: 0,
            shape: None,
            applied_policy: None,
            management_allow: vec![],
            records: vec![],
        })
    }
    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.kind == "darkaegis_network_isolation"
            && self.table.len() == 37
            && self.table.starts_with("da_i_")
            && self.table[5..].bytes().all(|b| b.is_ascii_hexdigit())
            && self.tag
                == format!(
                    "darkaegis:isolation:{}:{}",
                    self.owner_target.boot_session_id,
                    &self.table[5..]
                )
            && darkaegis_events::valid_boot_session_id(&self.owner_target.boot_session_id)
            && self.records.len() <= MAX_RECORDS
            && self.records.iter().all(|r| {
                valid_request(&r.request).is_ok()
                    && r.generation <= self.generation
                    && r.requested_unix_ms > 0
                    && r.updated_unix_ms >= r.requested_unix_ms
            })
            && self.records.iter().enumerate().all(|(i, r)| {
                self.records[..i]
                    .iter()
                    .all(|p| p.request.id != r.request.id)
            })
    }
}
struct Live {
    active: Option<bool>,
    owned: bool,
    lease_id: Option<String>,
    remaining: Option<u32>,
    at: Instant,
    verified: Option<u64>,
    counts: Option<darkaegis_protocol::IsolationPacketCounts>,
}
impl Live {
    fn unknown() -> Self {
        Self {
            active: None,
            owned: false,
            lease_id: None,
            remaining: None,
            at: Instant::now(),
            verified: None,
            counts: None,
        }
    }
}
struct State {
    journal: Option<Journal>,
    backend: Option<Box<dyn Firewall>>,
    lock: Option<File>,
    error: Option<String>,
    storage_error: bool,
    live: Live,
}
/// All kernel mutations are serialized. Cached status never launches helpers.
pub struct NetworkIsolator {
    config: NetworkIsolationConfig,
    uid: u32,
    sha: String,
    state: Mutex<State>,
    view: Mutex<(Instant, Response)>,
}

impl NetworkIsolator {
    /// Failure disables only this optional capability; detection stays independent.
    pub fn new(config: &NetworkIsolationConfig, uid: u32) -> Arc<Self> {
        let mut state = State {
            journal: None,
            backend: None,
            lock: None,
            error: None,
            storage_error: false,
            live: Live::unknown(),
        };
        let existing = fs::symlink_metadata(&config.state_path).is_ok();
        if config.enabled || existing {
            let loaded = (|| {
                state.lock = Some(
                    crate::behavior_policy::journal_lock(&config.state_path, uid)
                        .map_err(|_| "isolation_journal_unavailable")?,
                );
                state.journal = load_protected_json::<Journal>(&config.state_path, MAX_BYTES, uid)
                    .map_err(|_| "isolation_journal_unavailable")?;
                if state.journal.as_ref().is_some_and(|j| !j.valid()) {
                    return Err("isolation_journal_invalid".into());
                }
                let backend = nft::Nft::open(config)?;
                if state.journal.is_none() {
                    let j = Journal::fresh(backend.target()?)?;
                    store_protected_json(&config.state_path, &j, MAX_BYTES, uid)
                        .map_err(|_| "isolation_journal_unavailable")?;
                    state.journal = Some(j);
                }
                state.backend = Some(Box::new(backend));
                Ok::<(), String>(())
            })();
            if let Err(error) = loaded {
                state.error = Some(error);
            }
        } else {
            state.live.active = Some(false);
        }
        let status = Status {
            enabled: config.enabled,
            active: state.live.active,
            state: if config.enabled || existing {
                "unavailable"
            } else {
                "disabled"
            }
            .into(),
            default_lease_seconds: config.default_lease_seconds,
            max_lease_seconds: config.max_lease_seconds,
            management_rule_count: config.management_allow.len() as u32,
            ..Default::default()
        };
        let this = Arc::new(Self {
            config: config.clone(),
            uid,
            sha: policy_sha256(config),
            state: Mutex::new(state),
            view: Mutex::new((
                Instant::now(),
                Response {
                    diagnostic: None,
                    protocol_version: PROTOCOL_VERSION,
                    status,
                    preview: None,
                    record: None,
                    history: vec![],
                },
            )),
        });
        if let Ok(mut state) = this.state.lock() {
            if state.backend.is_some() {
                let _ = this.refresh_locked(&mut state);
            }
            this.publish(&state);
        }
        let weak = Arc::downgrade(&this);
        if config.enabled || existing {
            let _ = thread::Builder::new()
                .name("network-isolation".into())
                .spawn(move || {
                    loop {
                        thread::sleep(Duration::from_secs(1));
                        let Some(this) = weak.upgrade() else { break };
                        if let Ok(mut state) = this.state.try_lock() {
                            let due = state.live.active != Some(false)
                                && state.live.at.elapsed()
                                    >= Duration::from_secs(
                                        state.live.remaining.unwrap_or(15).clamp(1, 15).into(),
                                    );
                            if due {
                                let _ = this.refresh_locked(&mut state);
                                this.publish(&state);
                            }
                        }
                    }
                });
        }
        this
    }
    fn publish(&self, state: &State) {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.0 = Instant::now();
        let view = &mut view.1;
        let remaining = state.live.remaining.map(|s| {
            s.saturating_sub(state.live.at.elapsed().as_secs().min(u64::from(u32::MAX)) as u32)
        });
        let mut active = state.live.active;
        if active == Some(true) && remaining == Some(0) {
            active = None;
        }
        let available = self.config.enabled
            && state.backend.is_some()
            && state.lock.is_some()
            && state.error.is_none()
            && !state.storage_error;
        let last = state.journal.as_ref().and_then(|j| j.records.last());
        view.diagnostic = state.error.clone();
        view.status = Status {
            enabled: self.config.enabled,
            available,
            release_available: state.backend.is_some() && state.live.owned,
            active,
            state: if active == Some(true) {
                "isolated"
            } else if active.is_none() {
                "unconfirmed"
            } else if state.error.is_some() || state.storage_error {
                "unavailable"
            } else if !self.config.enabled {
                "disabled"
            } else if last.is_some_and(|r| r.outcome == "expired") {
                "expired"
            } else {
                "ready"
            }
            .into(),
            degraded_reason: state.error.as_ref().map(|s| code(s)).or_else(|| {
                state
                    .storage_error
                    .then(|| "isolation_receipt_not_durable".into())
            }),
            verified_unix_ms: state.live.verified,
            lease_expires_unix_ms: state
                .live
                .verified
                .zip(state.live.remaining)
                .map(|(at, s)| at.saturating_add(u64::from(s) * 1000)),
            remaining_seconds: remaining,
            default_lease_seconds: self.config.default_lease_seconds,
            max_lease_seconds: self.config.max_lease_seconds,
            management_rule_count: self.config.management_allow.len() as u32,
            generation: state.journal.as_ref().map_or(0, |j| j.generation),
            last_outcome: last.map(|r| r.outcome.clone()),
            policy_sha256: self.sha.clone(),
        };
        view.history = state
            .journal
            .as_ref()
            .map(|j| j.records.iter().rev().take(12).cloned().collect())
            .unwrap_or_default();
    }
    /// Cached health, fingerprint and history.
    pub fn snapshot(&self) -> Response {
        let view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let mut r = view.1.clone();
        if let Some(seconds) = r.status.remaining_seconds {
            r.status.remaining_seconds = Some(
                seconds.saturating_sub(view.0.elapsed().as_secs().min(u64::from(u32::MAX)) as u32),
            );
        }
        if r.status.active == Some(true) && r.status.remaining_seconds == Some(0) {
            r.status.active = None;
            r.status.state = "unconfirmed".into();
        }

        while serde_json::to_vec(&r).is_ok_and(|v| v.len() > 48_000) {
            if r.history.pop().is_none() {
                break;
            }
        }
        r
    }
    /// Page the retained journal without running a firewall helper.
    pub fn evidence(&self, before: Option<u64>) -> Result<Response, String> {
        let state = self.state.try_lock().map_err(|_| "isolation_busy")?;
        let mut response = self.snapshot();
        response.status.policy_sha256.clear();
        response.diagnostic = None;
        response.history = state
            .journal
            .iter()
            .flat_map(|j| j.records.iter().rev())
            .filter(|r| before.is_none_or(|end| r.generation < end))
            .take(12)
            .cloned()
            .collect();
        while serde_json::to_vec(&response).is_ok_and(|v| v.len() > 48_000) {
            response.history.pop();
        }
        Ok(response)
    }
    fn store(&self, state: &mut State) -> Result<(), String> {
        let journal = state
            .journal
            .as_ref()
            .ok_or("isolation_journal_unavailable")?;
        if !journal.valid() {
            state.storage_error = true;
            return Err("isolation_journal_invalid".into());
        }
        let mut committed = journal.clone();
        for record in &mut committed.records {
            record.outcome_durable = true;
        }
        match store_protected_json(&self.config.state_path, &committed, MAX_BYTES, self.uid) {
            Ok(_) => {
                state.journal = Some(committed);
                state.storage_error = false;
                Ok(())
            }
            Err(_) => {
                state.storage_error = true;
                Err("isolation_receipt_not_durable".into())
            }
        }
    }
    fn refresh_locked(&self, state: &mut State) -> Result<(), String> {
        self.refresh_kernel(state, true)
    }
    fn refresh_kernel(&self, state: &mut State, update_history: bool) -> Result<(), String> {
        state.live.at = Instant::now();
        state.live.owned = false;
        let observed = (|| {
            let j = state
                .journal
                .as_ref()
                .ok_or("isolation_journal_unavailable")?;
            let backend = state
                .backend
                .as_mut()
                .ok_or("isolation_backend_unavailable")?;
            let current = backend.target()?;
            let listed = backend.list(&j.table)?;
            let Some(listed) = listed else {
                return Ok((None, false, None));
            };
            if !nft::owned(&listed, &j.table, &j.tag) {
                return Err("isolation_table_not_owned".into());
            }
            state.live.owned = true;
            let expected = j.shape.as_ref().ok_or("isolation_rules_changed")?;
            if current != j.owner_target {
                return Err("isolation_owned_namespace_changed".into());
            }
            let lease = nft::inspect(&listed, expected, &j.table, &j.tag, 900)?;
            if let Some(lease) = &lease {
                if !j.records.iter().any(|r| {
                    r.request.id == lease.id
                        && r.request.action == Action::Isolate
                        && r.request.preview.target == current
                        && r.request.lease_seconds == lease.duration
                }) {
                    return Err("isolation_lease_not_in_journal".into());
                }
            }
            Ok::<_, String>((lease, true, nft::packet_counts(&listed, now())))
        })();
        match observed {
            Ok((lease, owned, counts)) => {
                let mut changed = false;
                let previous = state.live.lease_id.clone();
                let active = lease.is_some();
                state.live = Live {
                    active: Some(active),
                    owned,
                    lease_id: lease.as_ref().map(|v| v.id.clone()),
                    remaining: lease.as_ref().map(|v| v.remaining),
                    at: Instant::now(),
                    verified: Some(now()),
                    counts,
                };
                state.error = None;
                if let Some(j) = state.journal.as_mut().filter(|_| update_history) {
                    let last = j.records.last().map(|r| r.generation);
                    for r in &mut j.records {
                        let mut row_changed = false;
                        if r.outcome == "requested" || r.outcome == "unconfirmed" {
                            if lease.as_ref().is_some_and(|v| v.id == r.request.id) {
                                r.outcome = "isolated".into();
                                r.active = Some(true);
                                r.attempted = Some(true);
                                r.detail = Some("kernel_lease_verified_after_interruption".into());
                                row_changed = true;
                            } else if r.request.action == Action::Release && !owned {
                                r.outcome = "released".into();
                                r.active = Some(false);
                                r.detail = Some("owned_table_absent_verified".into());
                                row_changed = true;
                            } else if r.outcome == "requested" {
                                r.outcome = "unconfirmed".into();
                                r.active = Some(active);
                                r.detail = Some("interrupted_intent_not_replayed".into());
                                row_changed = true;
                            }
                        }
                        if owned
                            && !active
                            && (previous.as_ref() == Some(&r.request.id)
                                || previous.is_none() && last == Some(r.generation))
                            && matches!(r.outcome.as_str(), "isolated" | "renewed")
                        {
                            r.confirmation = Some(darkaegis_protocol::IsolationConfirmation {
                                renewed: r.outcome == "renewed",
                                observed_unix_ms: r.updated_unix_ms,
                                detail: r.detail.clone(),
                                outcome_durable: r.outcome_durable,
                                packet_counts: r.packet_counts.clone(),
                            });
                            r.outcome = "expired".into();
                            r.active = Some(false);
                            r.detail = Some("kernel_lease_expired".into());
                            row_changed = true;
                        }
                        if row_changed {
                            if r.request.action == Action::Isolate
                                && matches!(r.outcome.as_str(), "isolated" | "renewed" | "expired")
                            {
                                r.packet_counts = state.live.counts.clone();
                            }
                            r.updated_unix_ms = now();
                            r.outcome_durable = false;
                            changed = true;
                        }
                    }
                }
                if update_history && (changed || state.storage_error) {
                    let _ = self.store(state);
                }
                Ok(())
            }
            Err(error) => {
                state.live.active = None;
                state.live.counts = None;
                state.error = Some(error.clone());
                Err(error)
            }
        }
    }
    /// Explicit inspection verifies the kernel and validates the staged transaction.
    pub fn inspect(&self) -> Result<Response, String> {
        let mut state = self.state.try_lock().map_err(|_| "isolation_busy")?;
        if state.backend.is_some() {
            let _ = self.refresh_locked(&mut state);
        }
        self.publish(&state);
        let target = if let Some(backend) = &state.backend {
            backend.target()?
        } else {
            nft::current_target()?
        };
        if self.config.enabled && state.error.is_none() {
            let checked = (|| {
                let j = state
                    .journal
                    .as_ref()
                    .ok_or("isolation_journal_unavailable")?;
                let (table, tag, policy) =
                    (j.table.clone(), j.tag.clone(), j.applied_policy.clone());
                if state.live.active == Some(true) && policy.as_ref() != Some(&self.sha) {
                    return Err("isolation_policy_changed_release_first".into());
                }
                state
                    .backend
                    .as_mut()
                    .ok_or("isolation_backend_unavailable")?
                    .compatible()?;
                let commands = if state.live.owned
                    && state.live.active == Some(true)
                    && policy.as_ref() == Some(&self.sha)
                {
                    nft::renew(&table, true, "preview", self.config.default_lease_seconds)
                } else {
                    let mut plan = nft::plan(
                        &table,
                        &tag,
                        &self.config.management_allow,
                        "preview",
                        self.config.default_lease_seconds,
                    )?;
                    if state.live.owned {
                        plan["nftables"]
                            .as_array_mut()
                            .ok_or("isolation_plan_invalid")?
                            .insert(0, nft::delete(&table));
                    }
                    plan
                };
                state
                    .backend
                    .as_mut()
                    .ok_or("isolation_backend_unavailable")?
                    .transact(commands, true)
            })();
            if let Err(error) = checked {
                state.error = Some(error);
            }
        }
        self.publish(&state);
        let mut response = self.snapshot();
        let at = now();
        response.preview = Some(Preview {
            target,
            generation: response.status.generation,
            policy_sha256: self.sha.clone(),
            ready: response.status.available,
            refusal: if !self.config.enabled {
                Some("isolation_disabled".into())
            } else {
                response.status.degraded_reason.clone()
            },
            lease_id: state.live.lease_id.clone(),
            management_allow: canonical_rules(&self.config.management_allow),
            active_management_allow: if state.live.owned {
                state
                    .journal
                    .as_ref()
                    .map(|j| j.management_allow.clone())
                    .unwrap_or_default()
            } else {
                vec![]
            },
            observed_unix_ms: at,
            expires_unix_ms: at.saturating_add(60_000),
        });
        Ok(response)
    }
    /// No automatic retry or escalation; release may recover connectivity despite a receipt-store failure.
    pub fn apply(&self, request: Request, actor_uid: u32) -> Result<Response, String> {
        valid_request(&request)?;
        let mut state = self.state.try_lock().map_err(|_| "isolation_busy")?;
        if let Some(old) = state
            .journal
            .as_ref()
            .and_then(|j| j.records.iter().find(|r| r.request.id == request.id))
        {
            if old.request != request || old.actor_uid != actor_uid {
                return Err("isolation_id_conflict".into());
            }
            let mut response = self.snapshot();
            response.record = Some(old.clone());
            return Ok(response);
        }
        if actor_uid != 0 && actor_uid != self.uid {
            return Err("isolation_peer_not_authorized".into());
        }
        if request.origin == ProcessResponseOrigin::BehaviorPolicy {
            return Err("isolation_policy_origin_forbidden".into());
        }
        let at = now();
        if request.expires_unix_ms <= at
            || request.expires_unix_ms > request.preview.expires_unix_ms
            || request.preview.expires_unix_ms <= at
            || at
                .checked_sub(request.preview.observed_unix_ms)
                .is_none_or(|age| age > 60_000)
        {
            return Err("isolation_preview_expired_or_clock_changed".into());
        }
        let _ = self.refresh_locked(&mut state);
        self.publish(&state);
        let target = state
            .backend
            .as_ref()
            .ok_or("isolation_backend_unavailable")?
            .target()?;
        let j = state
            .journal
            .as_ref()
            .ok_or("isolation_journal_unavailable")?;
        if request.preview.target != target
            || request.preview.generation != j.generation
            || request.preview.lease_id != state.live.lease_id
        {
            return Err("isolation_preview_stale".into());
        }
        if state.live.owned && request.preview.active_management_allow != j.management_allow {
            return Err("isolation_preview_stale".into());
        }
        let restrictive = request.action == Action::Isolate;
        if restrictive {
            if !self.config.enabled {
                return Err("isolation_disabled".into());
            }
            if !request.preview.ready
                || request.preview.policy_sha256 != self.sha
                || request.preview.management_allow
                    != canonical_rules(&self.config.management_allow)
                || state.error.is_some()
                || state.storage_error
            {
                return Err("isolation_preflight_unavailable".into());
            }
            if !(5..=self.config.max_lease_seconds).contains(&request.lease_seconds) {
                return Err("isolation_lease_out_of_range".into());
            }
            if state.live.active == Some(true) && j.applied_policy.as_ref() != Some(&self.sha) {
                return Err("isolation_policy_changed_release_first".into());
            }
            state
                .backend
                .as_mut()
                .ok_or("isolation_backend_unavailable")?
                .compatible()?;
        } else if state.live.owned == false && state.live.active != Some(false) {
            return Err("isolation_ownership_unconfirmed".into());
        }
        let prior_active = state.live.active == Some(true);
        let was_owned = state.live.owned;
        let mut previous = state
            .journal
            .as_ref()
            .ok_or("isolation_journal_unavailable")?
            .clone();
        let cutoff = at.saturating_sub(u64::from(self.config.history_retention_days) * 86_400_000);
        let active_id = state.live.lease_id.clone();
        previous
            .records
            .retain(|r| r.updated_unix_ms >= cutoff || active_id.as_ref() == Some(&r.request.id));
        if restrictive && previous.records.len() >= MAX_RECORDS - 1 {
            return Err("isolation_history_capacity".into());
        }
        let mut next = previous.clone();
        if restrictive && !was_owned && next.owner_target != target {
            let replacement = Journal::fresh(target.clone())?;
            next.table = replacement.table;
            next.tag = replacement.tag;
            next.owner_target = target.clone();
            next.shape = None;
            next.applied_policy = None;
        }
        let commands = if restrictive {
            if was_owned && prior_active && next.applied_policy.as_ref() == Some(&self.sha) {
                nft::renew(&next.table, true, &request.id, request.lease_seconds)
            } else {
                let mut plan = nft::plan(
                    &next.table,
                    &next.tag,
                    &self.config.management_allow,
                    &request.id,
                    request.lease_seconds,
                )?;
                next.shape = Some(nft::expected_shape(&plan)?);
                next.applied_policy = Some(self.sha.clone());
                next.management_allow = canonical_rules(&self.config.management_allow);
                if was_owned {
                    plan["nftables"]
                        .as_array_mut()
                        .ok_or("isolation_plan_invalid")?
                        .insert(0, nft::delete(&next.table));
                }
                plan
            }
        } else {
            nft::delete_plan(&next.table)
        };
        if restrictive {
            state
                .backend
                .as_mut()
                .ok_or("isolation_backend_unavailable")?
                .transact(commands.clone(), true)?;
        }
        next.generation = next
            .generation
            .checked_add(1)
            .ok_or("isolation_generation_exhausted")?;
        let before_release = if !restrictive {
            state.live.counts.clone()
        } else {
            None
        };
        let mut record = Record {
            confirmation: None,
            packet_counts: before_release.clone(),
            outcome_durable: true,
            attempted: None,
            request: request.clone(),
            actor_uid,
            outcome: "requested".into(),
            detail: Some("durable_intent_before_kernel_change".into()),
            active: None,
            generation: next.generation,
            lease_expires_unix_ms: None,
            requested_unix_ms: at,
            updated_unix_ms: now(),
        };
        let room = next.records.len() < MAX_RECORDS;
        if room {
            next.records.push(record.clone());
        }
        state.journal = Some(next);
        let intent = self.store(&mut state);
        if restrictive && intent.is_err() {
            state.journal = Some(previous);
            self.publish(&state);
            return Err("isolation_intent_not_durable".into());
        }
        record.outcome_durable = intent.is_ok() && room;
        state.live.active = None;
        self.publish(&state);
        record.attempted = Some(false);
        let outcome = if !restrictive && !was_owned {
            Ok(())
        } else {
            state
                .backend
                .as_mut()
                .ok_or("isolation_backend_unavailable")?
                .target()
                .and_then(|t| {
                    if t == target {
                        Ok(())
                    } else {
                        Err("isolation_namespace_changed".into())
                    }
                })
                .and_then(|()| {
                    if now() >= request.expires_unix_ms {
                        Err("isolation_request_expired_before_dispatch".into())
                    } else {
                        Ok(())
                    }
                })
                .and_then(|()| {
                    record.attempted = Some(true);
                    state
                        .backend
                        .as_mut()
                        .ok_or("isolation_backend_unavailable")?
                        .transact(commands, false)
                })
        };
        let refresh = self.refresh_kernel(&mut state, false);
        record.updated_unix_ms = now();
        record.active = state.live.active;
        record.lease_expires_unix_ms = state
            .live
            .verified
            .zip(state.live.remaining)
            .map(|(at, s)| at.saturating_add(u64::from(s) * 1000));
        if refresh.is_ok()
            && restrictive
            && state.live.active == Some(true)
            && state.live.lease_id.as_ref() == Some(&request.id)
        {
            record.outcome = if prior_active { "renewed" } else { "isolated" }.into();
            record.detail = Some("owned_kernel_rules_and_lease_verified".into());
        } else if refresh.is_ok()
            && !restrictive
            && !state.live.owned
            && state.live.active == Some(false)
        {
            record.outcome = "released".into();
            record.detail = Some("owned_table_absent_verified".into());
        } else {
            record.outcome = if record.attempted == Some(true) {
                "unconfirmed"
            } else {
                "refused"
            }
            .into();
            record.detail = Some(
                outcome
                    .err()
                    .or_else(|| refresh.err())
                    .map(|e| code(&e))
                    .unwrap_or_else(|| "isolation_kernel_outcome_unconfirmed".into()),
            );
        }
        record.packet_counts = if !restrictive {
            before_release
        } else if matches!(record.outcome.as_str(), "isolated" | "renewed") {
            state.live.counts.clone()
        } else {
            None
        };
        record.outcome_durable = true;
        if let Some(j) = state.journal.as_mut() {
            if let Some(row) = j.records.iter_mut().find(|r| r.request.id == request.id) {
                *row = record.clone();
            } else {
                record.outcome_durable = false;
            }
        }
        if !record.outcome_durable || self.store(&mut state).is_err() {
            record.outcome_durable = false;
            state.storage_error = true;
            if let Some(row) = state
                .journal
                .as_mut()
                .and_then(|j| j.records.iter_mut().find(|r| r.request.id == request.id))
            {
                row.outcome_durable = false;
            }
        }
        self.publish(&state);
        let mut response = self.snapshot();
        response.record = Some(record);
        Ok(response)
    }
}

fn valid_request(request: &Request) -> Result<(), String> {
    if !(16..=128).contains(&request.id.len())
        || !request
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || request.reason.trim().is_empty()
        || request.reason.len() > 500
        || request.reason.chars().any(char::is_control)
        || !darkaegis_events::valid_boot_session_id(&request.preview.target.boot_session_id)
        || request.preview.target.namespace_id.len() > 64
        || request.preview.management_allow.len() > 16
        || request
            .preview
            .management_allow
            .iter()
            .any(|s| s.len() > 128)
        || request.preview.active_management_allow.len() > 16
        || request
            .preview
            .active_management_allow
            .iter()
            .any(|s| s.len() > 128)
        || request
            .preview
            .management_allow
            .iter()
            .chain(&request.preview.active_management_allow)
            .any(|s| darkaegis_common::config::parse_network_management_rule(s).is_err())
        || request.preview.policy_sha256.len() != 64
        || !request
            .preview
            .policy_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || request.preview.expires_unix_ms < request.preview.observed_unix_ms
        || request.preview.expires_unix_ms - request.preview.observed_unix_ms > 60_000
        || request.action == Action::Release && request.lease_seconds != 0
        || request.action == Action::Isolate && !(5..=900).contains(&request.lease_seconds)
    {
        return Err("isolation_request_invalid".into());
    }
    Ok(())
}
fn canonical_rules(rules: &[String]) -> Vec<String> {
    rules
        .iter()
        .filter_map(|s| darkaegis_common::config::parse_network_management_rule(s).ok())
        .map(|r| {
            format!(
                "{} {} {} {}",
                if r.inbound { "in" } else { "out" },
                if r.udp { "udp" } else { "tcp" },
                r.peer,
                r.port
            )
        })
        .collect()
}
