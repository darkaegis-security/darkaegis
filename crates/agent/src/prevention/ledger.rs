//! Bounded local outcomes, persisted away from the permission-response thread.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use darkaegis_protocol::{
    ExecutionBlockContext, ProtectionDecision, ProtectionDecisionStore, ProtectionResponse,
};
use darkaegis_storage::{load_protected_json, store_protected_json};
use serde::{Deserialize, Serialize};

const RETENTION: usize = 256;
const MAX_BYTES: usize = 1024 * 1024;
// 256 pairs of full-length hex-encoded paths plus credentials and receipt IDs.
const MAX_CONTEXT_BYTES: usize = 5 * 1024 * 1024;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    session_open: bool,
    unclean_shutdowns: u64,
    sequence: u64,
    allowed: u64,
    would_block: u64,
    blocked: u64,
    unavailable: u64,
    max_latency_us: u64,
    recent: Vec<ProtectionDecision>,
}

type Contexts = BTreeMap<String, ExecutionBlockContext>;

struct State {
    contexts: Contexts,
    context_generation: u64,
    journal: Journal,
    status: ProtectionDecisionStore,
}

pub(super) struct DecisionLedger {
    state: Mutex<State>,
    notify: Option<mpsc::SyncSender<()>>,
    stop: AtomicBool,
    done: Mutex<Option<mpsc::Receiver<()>>>,
    instance_id: String,
}

impl DecisionLedger {
    pub(super) fn start(path: Option<PathBuf>, owner_uid: u32, instance_id: String) -> Arc<Self> {
        let loaded = path
            .as_ref()
            .map(|path| load_protected_json::<Journal>(path, MAX_BYTES, owner_uid));
        let (mut journal, mut error) = match loaded {
            Some(Ok(Some(journal))) if valid(&journal) => (journal, None),
            Some(Ok(Some(_))) | Some(Err(_)) => (
                Journal::default(),
                Some("decision_store_load_failed".to_owned()),
            ),
            _ => (Journal::default(), None),
        };
        // Refuse to replace corrupt or untrusted evidence. Local detection and
        // permission responses still work; the operator sees degraded storage.
        let writable = path.is_some() && error.is_none();
        if let Some(path) = path.as_ref().filter(|_| writable) {
            if journal.session_open {
                journal.unclean_shutdowns = journal.unclean_shutdowns.saturating_add(1);
            }
            journal.schema_version = 1;
            journal.session_open = true;
            // This precedes permission-hook attachment. An interrupted session
            // is visible on recovery, including possible loss of its final tail.
            if store_protected_json(path, &journal, MAX_BYTES, owner_uid).is_err() {
                error = Some("decision_store_write_failed".to_owned());
            }
        }
        // Keep the original journal readable by prior releases and link the optional
        // sidecar strictly by immutable native decision ID, including across restarts.
        let context_path = path.as_ref().map(|p| {
            let mut name = p.as_os_str().to_owned();
            name.push(".block-context");
            PathBuf::from(name)
        });
        let mut contexts = Contexts::new();
        let mut context_error = false;
        if let Some(p) = &context_path {
            match load_protected_json::<Contexts>(p, MAX_CONTEXT_BYTES, owner_uid) {
                Ok(Some(mut saved))
                    if saved.len() <= RETENTION
                        && saved.values().all(ExecutionBlockContext::valid) =>
                {
                    for decision in &journal.recent {
                        if let Some(c) = saved.remove(&decision.decision_id) {
                            contexts.insert(decision.decision_id.clone(), c);
                        }
                    }
                }
                Ok(None) => {}
                _ => {
                    context_error = true;
                    error = Some("decision_context_store_load_failed".into());
                }
            }
        }
        // Older readers strictly validate .block-context. Keep optional operator
        // text in its own bounded, protected file keyed by the same decision ID.
        let reason_path = context_path
            .as_ref()
            .map(|p| p.with_extension("block-reasons"));
        let mut saved_reasons = BTreeMap::<String, String>::new();
        let mut reason_error = false;
        if let Some(p) = &reason_path {
            match load_protected_json::<BTreeMap<String, String>>(p, MAX_BYTES, owner_uid) {
                Ok(Some(reasons))
                    if reasons.len() <= RETENTION
                        && reasons
                            .values()
                            .all(|v| darkaegis_events::valid_execution_block_reason(v)) =>
                {
                    for (id, c) in &mut contexts {
                        c.policy_reason = reasons.get(id).cloned();
                    }
                    saved_reasons = reasons;
                }
                Ok(None) => {}
                _ => {
                    reason_error = true;
                    error = Some("decision_reason_store_load_failed".into());
                }
            }
        }
        let pin_path = context_path
            .as_ref()
            .map(|p| p.with_extension("path-approvals"));
        let mut saved_pins = BTreeMap::<String, darkaegis_events::ExecutionPathApproval>::new();
        let mut pin_error = false;
        if let Some(p) = &pin_path {
            match load_protected_json::<BTreeMap<String, darkaegis_events::ExecutionPathApproval>>(
                p, MAX_BYTES, owner_uid,
            ) {
                Ok(Some(pins)) if pins.len() <= RETENTION && pins.values().all(|v| v.valid()) => {
                    for (id, c) in &mut contexts {
                        c.path_approval = pins.get(id).cloned();
                    }
                    saved_pins = pins;
                }
                Ok(None) => {}
                _ => {
                    pin_error = true;
                    error = Some("decision_pin_store_load_failed".into());
                }
            }
        }
        let (notify, receiver) = mpsc::sync_channel(1);
        let (finished, done) = mpsc::channel();
        let ledger = Arc::new(Self {
            state: Mutex::new(State {
                contexts,
                context_generation: 0,
                status: ProtectionDecisionStore {
                    configured: path.is_some(),
                    error,
                    latest_sequence: journal.sequence,
                    persisted_sequence: journal.sequence,
                    retention_limit: RETENTION as u32,
                    unclean_shutdowns: journal.unclean_shutdowns,
                },
                journal,
            }),
            notify: writable.then_some(notify),
            stop: AtomicBool::new(false),
            done: Mutex::new(None),
            instance_id,
        });
        if let Some(path) = path.filter(|_| writable) {
            let writer = Arc::clone(&ledger);
            let spawned = thread::Builder::new()
                .name("darkaegis-decision-store".to_owned())
                .spawn(move || {
                    let mut saved_generation = 0;
                    loop {
                        if !writer.stop.load(Ordering::Acquire) {
                            let _ = receiver.recv_timeout(Duration::from_secs(1));
                        }
                        let closing = writer.stop.load(Ordering::Acquire);
                        let snapshot = {
                            let state = writer
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            (closing
                                || state.journal.sequence > state.status.persisted_sequence
                                || state.status.error.as_deref().is_some_and(|e| {
                                    !matches!(
                                        e,
                                        "decision_context_store_load_failed"
                                            | "decision_reason_store_load_failed"
                                            | "decision_pin_store_load_failed"
                                    )
                                }))
                            .then(|| {
                                let mut snapshot = state.journal.clone();
                                snapshot.session_open = !closing;
                                let contexts = (state.context_generation != saved_generation
                                    && !context_error)
                                    .then(|| (state.context_generation, state.contexts.clone()));
                                (snapshot, contexts)
                            })
                        };
                        if let Some((snapshot, contexts)) = snapshot {
                            let result =
                                store_protected_json(&path, &snapshot, MAX_BYTES, owner_uid);
                            let context_written = match (contexts, context_path.as_deref()) {
                                (Some((generation, mut values)), Some(p)) if result.is_ok() => {
                                    let pins: BTreeMap<_, _> = values
                                        .iter_mut()
                                        .filter_map(|(id, c)| {
                                            c.path_approval.take().map(|pin| (id.clone(), pin))
                                        })
                                        .collect();
                                    let reasons = values
                                        .iter_mut()
                                        .filter_map(|(id, c)| {
                                            c.policy_reason.take().map(|text| (id.clone(), text))
                                        })
                                        .collect::<BTreeMap<_, _>>();
                                    let written = store_protected_json(
                                        p,
                                        &values,
                                        MAX_CONTEXT_BYTES,
                                        owner_uid,
                                    )
                                    .is_ok();
                                    let reasons_written =
                                        if written && !reason_error && reasons != saved_reasons {
                                            reason_path.as_ref().is_some_and(|path| {
                                                store_protected_json(
                                                    path, &reasons, MAX_BYTES, owner_uid,
                                                )
                                                .is_ok()
                                            })
                                        } else {
                                            true
                                        };
                                    let pins_written = pin_error
                                        || pins == saved_pins
                                        || (written
                                            && pin_path.as_ref().is_some_and(|path| {
                                                store_protected_json(
                                                    path, &pins, MAX_BYTES, owner_uid,
                                                )
                                                .is_ok()
                                            }));
                                    let written = written && reasons_written && pins_written;
                                    if written {
                                        if !reason_error {
                                            saved_reasons = reasons;
                                        }
                                        if !pin_error {
                                            saved_pins = pins;
                                        }
                                        saved_generation = generation;
                                    }
                                    written
                                }
                                _ => true,
                            };
                            let mut state = writer
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if result.is_ok() {
                                state.status.persisted_sequence = snapshot.sequence;
                                state.status.error = if context_error {
                                    Some("decision_context_store_load_failed".into())
                                } else if pin_error {
                                    Some("decision_pin_store_load_failed".into())
                                } else if reason_error {
                                    Some("decision_reason_store_load_failed".into())
                                } else if !context_written {
                                    Some("decision_context_store_write_failed".into())
                                } else {
                                    None
                                };
                            } else {
                                state.status.error = Some("decision_store_write_failed".to_owned());
                            }
                        }
                        if closing {
                            break;
                        }
                    }
                    let _ = finished.send(());
                });
            if spawned.is_ok() {
                *ledger
                    .done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(done);
            } else {
                ledger
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .status
                    .error = Some("decision_store_worker_unavailable".to_owned());
            }
        }
        ledger
    }

    pub(super) fn record(&self, mut decision: ProtectionDecision) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let journal = &mut state.journal;
            // No wrapping identities. This is unreachable at realistic rates.
            let Some(sequence) = journal.sequence.checked_add(1) else {
                state.status.error = Some("decision_sequence_exhausted".to_owned());
                return;
            };
            journal.schema_version = 1;
            journal.sequence = sequence;
            decision.sequence = sequence;
            decision.decision_id = format!("{}:{sequence}", self.instance_id);
            match decision.disposition.as_str() {
                "allowed" => journal.allowed = journal.allowed.saturating_add(1),
                "would_block" => journal.would_block = journal.would_block.saturating_add(1),
                "blocked" => journal.blocked = journal.blocked.saturating_add(1),
                _ => journal.unavailable = journal.unavailable.saturating_add(1),
            }
            journal.max_latency_us = journal.max_latency_us.max(decision.latency_us);
            let context = decision
                .context
                .take()
                .map(|c| (decision.decision_id.clone(), c));
            journal.recent.push(decision);
            let expired =
                (journal.recent.len() > RETENTION).then(|| journal.recent.remove(0).decision_id);
            let evicted = expired.is_some_and(|id| state.contexts.remove(&id).is_some());
            if evicted || context.is_some() {
                state.context_generation = sequence;
            }
            if let Some((id, c)) = context {
                state.contexts.insert(id, c);
            }
            state.status.latest_sequence = sequence;
        }
        if let Some(notify) = &self.notify {
            // Conflate updates: one pending notification snapshots all current
            // records. Disk stalls never grow a queue or delay a kernel reply.
            if matches!(
                notify.try_send(()),
                Err(mpsc::TrySendError::Disconnected(_))
            ) {
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .status
                    .error = Some("decision_store_worker_unavailable".to_owned());
            }
        }
    }

    pub(super) fn apply(&self, response: &mut ProtectionResponse) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        response.decision_store = state.status.clone();
        response.allowed = state.journal.allowed;
        response.would_block = state.journal.would_block;
        response.blocked = state.journal.blocked;
        response.unavailable = state.journal.unavailable;
        response.max_decision_latency_us = state.journal.max_latency_us;
        response.recent = state
            .journal
            .recent
            .iter()
            .rev()
            .take(16)
            .cloned()
            .collect();
        response.recent.reverse();
    }

    /// Copy only matching file evidence. Release the permission ledger lock
    /// before formatting paths, finding related alerts or doing any I/O.
    pub(super) fn digests(
        &self,
        query: &darkaegis_protocol::DigestQuery,
    ) -> (Vec<darkaegis_protocol::ProtectionDecision>, u32, u32, bool) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut decisions = Vec::new();
        let mut measured = 0;
        let mut missing = 0;
        let mut comparable = false;
        for d in &state.journal.recent {
            if let Some(digest) = d
                .sha256
                .as_ref()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                measured += 1;
                if !(query.from_ms..=query.through_ms).contains(&d.observed_unix_ms)
                    || query
                        .kind
                        .is_some_and(|k| k != darkaegis_protocol::DigestHit::permission_kind(d))
                    || query.uid.is_some_and(|u| {
                        state
                            .contexts
                            .get(&d.decision_id)
                            .and_then(|c| c.actor.as_ref())
                            .map(|a| a.user.id)
                            != Some(u)
                    })
                {
                    continue;
                }
                comparable = true;
                if digest.eq_ignore_ascii_case(&query.sha256) {
                    let mut decision = d.clone();
                    decision.context = state.contexts.get(&d.decision_id).cloned();
                    decisions.push(decision);
                }
            } else {
                missing += 1;
            }
        }
        (decisions, measured, missing, comparable)
    }

    pub(super) fn add_context(&self, recent: &mut [ProtectionDecision]) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for decision in recent {
            decision.context = state.contexts.get(&decision.decision_id).cloned();
        }
    }

    pub(super) fn stop(&self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        if let Some(notify) = &self.notify {
            let _ = notify.try_send(());
        }
        if let Some(done) = self
            .done
            .lock()
            .map_err(|_| "decision store lock poisoned")?
            .take()
        {
            done.recv_timeout(Duration::from_secs(2)).map_err(|_| {
                "decision store did not finish; recent outcomes may not be durable".to_owned()
            })?;
        }
        let state = self
            .state
            .lock()
            .map_err(|_| "decision store lock poisoned")?;
        if state.status.configured
            && (state.status.error.is_some()
                || state.status.latest_sequence != state.status.persisted_sequence)
        {
            return Err(
                "decision store is degraded; recent outcomes may not be durable".to_owned(),
            );
        }
        Ok(())
    }
}

fn valid(journal: &Journal) -> bool {
    journal.schema_version == 1
        && journal.recent.len() <= RETENTION
        && journal
            .recent
            .windows(2)
            .all(|pair| pair[0].sequence < pair[1].sequence)
        && (journal
            .recent
            .last()
            .is_some_and(|last| last.sequence == journal.sequence)
            || (journal.sequence == 0 && journal.recent.is_empty()))
        && journal
            .recent
            .iter()
            .all(|decision| decision.schema_version == 1 && decision.sequence > 0)
}
