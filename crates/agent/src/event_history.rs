//! Optional local evidence journal. Capture never waits for disk or a query.
#![cfg_attr(not(feature = "local-alert-sqlite"), allow(dead_code, unused_imports))]
use darkaegis_common::config::EventHistoryConfig;
use darkaegis_events::Event;
use darkaegis_protocol::{
    AlertProcessFilter, EventHistoryLosses, EventHistoryResponse, EventHistoryStatus, HistoryEvent,
    HistorySession, PROTOCOL_VERSION,
};
use std::{
    sync::{
        Arc, Mutex,
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

// Include in-flight batches in both limits. Count alone poorly represents the
// memory required by small versus large canonical metadata observations.
const MAX_PENDING_EVENTS: u64 = 4096;
const MAX_PENDING_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PENDING_QUERIES: usize = 4;
// Reserve bounded query, loss-notification and close capacity independently of
// record admission. An investigation request cannot consume a record's slot.
const QUEUE_EVENTS: usize = MAX_PENDING_EVENTS as usize + MAX_PENDING_QUERIES + 2;
const WORKER_BATCH_EVENTS: usize = 128;
const QUEUE_FULL: usize = 0;
const TOO_LARGE: usize = 1;
const INVALID_RECORD: usize = 2;
const WRITER_FAILURE: usize = 3;
const WRITER_UNAVAILABLE: usize = 4;

enum Command {
    #[cfg(feature = "local-alert-sqlite")]
    Event(Box<darkaegis_storage::event_history::PreparedEvent>),
    Query(
        Option<AlertProcessFilter>,
        Option<u64>,
        u16,
        mpsc::Sender<Result<EventHistoryResponse, String>>,
        QueryPermit,
    ),
    LossesChanged,
    Close(mpsc::Sender<Result<(), String>>),
}
#[derive(Default)]
struct Accounting {
    active: bool,
    closing: bool,
    pending: u64,
    pending_bytes: u64,
    pending_queries: usize,
    loss_notice: bool,
    total: u64,
    causes: [u64; 5],
}
struct QueryPermit(Arc<Mutex<Accounting>>);
impl Drop for QueryPermit {
    fn drop(&mut self) {
        let mut a = self.0.lock().unwrap_or_else(|e| e.into_inner());
        a.pending_queries = a.pending_queries.saturating_sub(1);
    }
}
impl Accounting {
    fn omit(&mut self, reason: usize, count: u64) {
        self.total = self.total.saturating_add(count);
        self.causes[reason] = self.causes[reason].saturating_add(count);
    }
    fn losses(&self, persisted: u64) -> EventHistoryLosses {
        EventHistoryLosses {
            queue_full: self.causes[QUEUE_FULL],
            record_too_large: self.causes[TOO_LARGE],
            invalid_record: self.causes[INVALID_RECORD],
            writer_failure: self.causes[WRITER_FAILURE],
            writer_unavailable: self.causes[WRITER_UNAVAILABLE],
            unclassified: self
                .total
                .saturating_sub(self.causes.iter().copied().fold(0u64, u64::saturating_add)),
            persisted_total: persisted,
        }
    }
}
pub(crate) struct History {
    configured: bool,
    sender: Option<SyncSender<Command>>,
    view: Arc<Mutex<EventHistoryStatus>>,
    // Only short admission/accounting operations hold this lock. Serialization,
    // database work and blocking channel operations never hold it.
    accounting: Arc<Mutex<Accounting>>,
    worker: Mutex<Option<thread::JoinHandle<()>>>,
}
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl History {
    pub(crate) fn open(config: &EventHistoryConfig, uid: u32) -> Result<Self, String> {
        let view = Arc::new(Mutex::new(EventHistoryStatus {
            enabled: config.enabled,
            max_bytes: config.max_bytes,
            retention_hours: config.retention_hours,
            ..Default::default()
        }));
        let accounting = Arc::new(Mutex::new(Accounting::default()));
        let mut history = Self {
            configured: config.enabled,
            sender: None,
            view: view.clone(),
            accounting: accounting.clone(),
            worker: Mutex::new(None),
        };
        if !config.enabled {
            return Ok(history);
        }
        #[cfg(not(feature = "local-alert-sqlite"))]
        {
            let _ = uid;
            view.lock().unwrap_or_else(|e| e.into_inner()).last_error =
                Some("event_history_unavailable_in_build".into());
            Ok(history)
        }
        #[cfg(feature = "local-alert-sqlite")]
        {
            use darkaegis_storage::event_history::Journal;
            let (journal, stats) = match Journal::open(
                &config.path,
                uid,
                config.max_bytes,
                config.retention_hours,
                now_ms(),
            )
            .and_then(|journal| {
                let stats = journal.stats(now_ms())?;
                Ok((journal, stats))
            }) {
                Ok(opened) => opened,
                Err(error) => {
                    tracing::warn!(event="event_history_open_failed",error=%error,"local history unavailable; detection continues");
                    view.lock().unwrap_or_else(|e| e.into_inner()).last_error =
                        Some("event_history_open_failed".into());
                    return Ok(history);
                }
            };
            {
                let mut a = accounting.lock().unwrap_or_else(|e| e.into_inner());
                a.active = true;
                a.total = stats.dropped;
                a.causes = stats.drop_causes;
            }
            view.lock()
                .unwrap_or_else(|e| e.into_inner())
                .losses
                .persisted_total = stats.dropped;
            let (sender, receiver) = mpsc::sync_channel(QUEUE_EVENTS);
            let recovery = config.clone();
            let handle = thread::Builder::new()
                .name("event-history".into())
                .spawn(move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_worker(journal, &receiver, &view, &accounting)
                    }));
                    if !matches!(result, Ok(Ok(()))) {
                        {
                            let mut a = accounting.lock().unwrap_or_else(|e| e.into_inner());
                            a.active = false;
                            let lost = std::mem::take(&mut a.pending);
                            a.pending_bytes = 0;
                            a.omit(WRITER_FAILURE, lost);
                        }
                        {
                            let mut status = view.lock().unwrap_or_else(|e| e.into_inner());
                            status.active = false;
                            status.last_error = Some("event_history_storage_failure".into());
                        }
                        let retained = Journal::read_only(
                            &recovery.path,
                            uid,
                            recovery.max_bytes,
                            recovery.retention_hours,
                        )
                        .ok();
                        let mut loss_writer = Journal::loss_writer(
                            &recovery.path,
                            uid,
                            recovery.max_bytes,
                            recovery.retention_hours,
                        )
                        .ok();
                        let mut persisted = None;
                        loop {
                            let counts = {
                                let a = accounting.lock().unwrap_or_else(|e| e.into_inner());
                                (a.total, a.causes)
                            };
                            if persisted != Some(counts) {
                                if let Some(writer) = &mut loss_writer {
                                    if writer.record(counts.0, &counts.1).is_ok() {
                                        view.lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .losses
                                            .persisted_total = counts.0;
                                        persisted = Some(counts);
                                    }
                                }
                            }
                            let command = match receiver.recv_timeout(Duration::from_secs(1)) {
                                Ok(command) => command,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            };
                            match command {
                                Command::Query(process, before, limit, reply, _permit) => {
                                    let result = retained
                                        .as_ref()
                                        .ok_or_else(|| "history reader unavailable".to_owned())
                                        .and_then(|j| {
                                            read_history(j, &view, process, before, limit)
                                        });
                                    let _ = reply.send(result);
                                }
                                Command::Close(reply) => {
                                    let counts = {
                                        let a =
                                            accounting.lock().unwrap_or_else(|e| e.into_inner());
                                        (a.total, a.causes)
                                    };
                                    if let Some(writer) = &mut loss_writer {
                                        if writer.record(counts.0, &counts.1).is_ok() {
                                            view.lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .losses
                                                .persisted_total = counts.0;
                                        }
                                    }
                                    let _ = reply.send(Ok(()));
                                    break;
                                }
                                Command::Event(_) => {} // Counted atomically when admission stopped.
                                Command::LossesChanged => {
                                    accounting
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .loss_notice = false;
                                }
                            }
                        }
                    }
                })
                .map_err(|_| "cannot start event history worker")?;
            history.sender = Some(sender);
            *history.worker.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
            Ok(history)
        }
    }
    pub(crate) fn observe(&self, event: &Event) {
        if !self.configured {
            return;
        }
        if self.sender.is_none() {
            self.accounting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .omit(WRITER_UNAVAILABLE, 1);
            return;
        }
        #[cfg(feature = "local-alert-sqlite")]
        {
            {
                let mut a = self.accounting.lock().unwrap_or_else(|e| e.into_inner());

                if !a.active {
                    a.omit(WRITER_UNAVAILABLE, 1);
                    return;
                }
            }
            // Encode once outside the admission lock and writer. Only minimized,
            // validated owned metadata enters the byte-bounded queue.
            let mut metadata = event.clone();
            if let Event::ProcessExec(e) = &mut metadata {
                e.executable.arguments = None;
            }

            let prepared = darkaegis_storage::event_history::prepare(metadata).map(Box::new);
            let mut a = self.accounting.lock().unwrap_or_else(|e| e.into_inner());

            if !a.active {
                a.omit(WRITER_UNAVAILABLE, 1);
                return;
            }
            let event = match prepared {
                Ok(event) => event,
                Err(error) => {
                    a.omit(
                        if error == "canonical event exceeds history record budget" {
                            TOO_LARGE
                        } else {
                            INVALID_RECORD
                        },
                        1,
                    );
                    self.notify_losses(&mut a);
                    return;
                }
            };
            let cost = event.queued_bytes() as u64;
            if a.pending >= MAX_PENDING_EVENTS
                || cost > MAX_PENDING_BYTES.saturating_sub(a.pending_bytes)
            {
                a.omit(QUEUE_FULL, 1);
                self.notify_losses(&mut a);
                drop(a);
                drop(event);
                return;
            }
            let sent = self
                .sender
                .as_ref()
                .unwrap()
                .try_send(Command::Event(event));
            match &sent {
                Ok(()) => {
                    a.pending += 1;
                    a.pending_bytes += cost;
                }
                Err(mpsc::TrySendError::Full(_)) => {
                    a.omit(QUEUE_FULL, 1);
                    self.notify_losses(&mut a);
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    a.active = false;
                    a.omit(WRITER_UNAVAILABLE, 1);
                }
            }
            drop(a);
            drop(sent);
        }
    }
    fn notify_losses(&self, a: &mut Accounting) {
        if !a.closing && !a.loss_notice {
            if let Some(sender) = &self.sender {
                if sender.try_send(Command::LossesChanged).is_ok() {
                    a.loss_notice = true;
                }
            }
        }
    }
    pub(crate) fn status(&self) -> EventHistoryStatus {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let a = self.accounting.lock().unwrap_or_else(|e| e.into_inner());
        view.active = a.active;
        view.pending_events = a.pending;
        view.dropped_events = a.total;
        view.losses = a.losses(view.losses.persisted_total);
        view
    }

    pub(crate) fn query(
        &self,
        process: Option<AlertProcessFilter>,
        before: Option<u64>,
        limit: u16,
    ) -> Result<EventHistoryResponse, String> {
        let status = self.status();
        if !status.enabled || self.sender.is_none() {
            return Ok(EventHistoryResponse {
                protocol_version: PROTOCOL_VERSION,
                status,
                process,
                events: vec![],
                next_before: None,
                sessions: vec![],
            });
        }
        let sender = self.sender.as_ref().ok_or("event history unavailable")?;
        let (reply, receive) = mpsc::channel();
        let mut a = self.accounting.lock().unwrap_or_else(|e| e.into_inner());
        if a.closing || a.pending_queries >= MAX_PENDING_QUERIES {
            return Err("event history busy; retry".into());
        }
        a.pending_queries += 1;
        let permit = QueryPermit(self.accounting.clone());
        let sent = sender.try_send(Command::Query(process, before, limit, reply, permit));
        // Failed messages own their permit; drop them only after releasing the
        // same accounting mutex. Timeouts keep the queued permit until handled.
        drop(a);
        sent.map_err(|_| "event history busy; retry")?;
        let mut result = receive
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "event history query timed out")??;
        result.status = self.status();
        Ok(result)
    }
    pub(crate) fn close(&self) -> Result<(), String> {
        // Stop admission before enqueueing the drain marker. A producer which
        // already holds the gate sends before this marker; later observations
        // are explicitly unavailable rather than stranded behind Close.
        {
            let mut a = self.accounting.lock().unwrap_or_else(|e| e.into_inner());
            if a.closing {
                return Err("event history already closing".into());
            }
            a.active = false;
            a.closing = true;
        }
        if let Some(sender) = &self.sender {
            let (reply, receive) = mpsc::channel();
            sender
                .send(Command::Close(reply))
                .map_err(|_| "event history worker stopped")?;
            receive
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| "event history close timed out")??;
            if let Some(worker) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
                worker.join().map_err(|_| "event history worker panicked")?;
            }
        }
        self.accounting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active = false;
        Ok(())
    }
}
#[cfg(feature = "local-alert-sqlite")]
fn run_worker(
    mut journal: darkaegis_storage::event_history::Journal,
    receiver: &mpsc::Receiver<Command>,
    view: &Mutex<EventHistoryStatus>,
    accounting: &Mutex<Accounting>,
) -> Result<(), String> {
    use darkaegis_storage::event_history::PreparedEvent;
    let mut batch: Vec<PreparedEvent> = Vec::new();
    let mut bytes = 0;
    let mut batch_limit = 64;
    let mut deadline = Instant::now() + Duration::from_secs(1);
    let mut save_due = Instant::now() + Duration::from_secs(1);
    // Do optional index maintenance on the existing writer. Stop waking for
    // it once complete, and defer it when the capture queue is under pressure.
    let mut index_due = journal
        .digest_progress()
        .map_or(true, |p| p.0)
        .then(Instant::now);
    let refresh = |journal: &darkaegis_storage::event_history::Journal| -> Result<(), String> {
        let stats = journal.stats(now_ms())?;
        let mut v = view.lock().unwrap_or_else(|e| e.into_inner());
        v.active = true;
        v.disk_bytes = stats.disk_bytes;
        v.retained_events = stats.retained;
        v.oldest_unix_ms = stats.oldest;
        v.newest_unix_ms = stats.newest;
        v.evicted_events = stats.evicted;
        v.unclean_shutdowns = stats.unclean;
        v.losses.persisted_total = stats.dropped;

        Ok(())
    };
    refresh(&journal)?;
    let snapshot = || {
        let a = accounting.lock().unwrap_or_else(|e| e.into_inner());
        (a.total, a.causes)
    };
    let stored = journal.stats(now_ms())?;
    let mut saved = (stored.dropped, stored.drop_causes);
    let save = |journal: &mut darkaegis_storage::event_history::Journal,
                total: u64,
                causes: &[u64; 5]|
     -> Result<(), String> {
        journal.record_losses(total, causes)?;

        view.lock()
            .unwrap_or_else(|e| e.into_inner())
            .losses
            .persisted_total = total;
        Ok(())
    };
    let flush = |journal: &mut darkaegis_storage::event_history::Journal,
                 batch: &mut Vec<PreparedEvent>,
                 bytes: &mut usize|
     -> Result<(), String> {
        if !batch.is_empty() {
            let started = Instant::now();

            let result = journal.append_prepared(batch, now_ms());

            {
                let mut v = view.lock().unwrap_or_else(|e| e.into_inner());
                v.last_write_ms = started.elapsed().as_millis() as u64;
                v.max_write_ms = v.max_write_ms.max(v.last_write_ms);
            }
            if journal.last_append_committed() {
                let mut a = accounting.lock().unwrap_or_else(|e| e.into_inner());
                a.pending = a.pending.saturating_sub(batch.len() as u64);
                a.pending_bytes = a
                    .pending_bytes
                    .saturating_sub(batch.iter().map(|e| e.queued_bytes() as u64).sum::<u64>());

                drop(a);
                batch.clear();
                *bytes = 0;
            }
            result?;
            refresh(journal)?;
        }
        Ok(())
    };
    loop {
        let mut timeout = if batch.is_empty() {
            Duration::from_secs(60)
        } else {
            deadline.saturating_duration_since(Instant::now())
        };
        if batch.is_empty() && snapshot() != saved {
            timeout = timeout.min(save_due.saturating_duration_since(Instant::now()));
        }
        if let Some(due) = index_due {
            timeout = timeout.min(due.saturating_duration_since(Instant::now()));
        }
        match receiver.recv_timeout(timeout) {
            Ok(Command::Event(event)) => {
                let event = *event;
                let size = event.bytes();
                if batch.len() >= batch_limit || bytes + size > 256 * 1024 {
                    flush(&mut journal, &mut batch, &mut bytes)?;
                    batch_limit =
                        if accounting.lock().unwrap_or_else(|e| e.into_inner()).pending > 192 {
                            WORKER_BATCH_EVENTS
                        } else {
                            64
                        };
                }
                if batch.is_empty() {
                    deadline = Instant::now() + Duration::from_secs(1);
                }
                bytes += size;
                batch.push(event);
                if Instant::now() >= deadline {
                    flush(&mut journal, &mut batch, &mut bytes)?;
                }
            }
            Ok(Command::Query(process, before, limit, reply, _permit)) => {
                flush(&mut journal, &mut batch, &mut bytes)?;

                let result = (|| {
                    let result = read_history(&journal, view, process, before, limit)?;
                    refresh(&journal)?;
                    Ok(result)
                })();
                let _ = reply.send(result);
            }
            Ok(Command::LossesChanged) => {
                accounting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .loss_notice = false;
            }
            Ok(Command::Close(reply)) => {
                let result = flush(&mut journal, &mut batch, &mut bytes)
                    .and_then(|()| {
                        let (total, causes) = snapshot();
                        save(&mut journal, total, &causes)
                    })
                    .and_then(|()| {
                        let result = journal.close(now_ms());

                        result
                    });
                let failed = result.is_err();
                let _ = reply.send(result);
                return if failed {
                    Err("history close failed".into())
                } else {
                    Ok(())
                };
            }

            Err(mpsc::RecvTimeoutError::Timeout) => {
                flush(&mut journal, &mut batch, &mut bytes)?;
                let due = {
                    let v = view.lock().unwrap_or_else(|e| e.into_inner());
                    v.oldest_unix_ms.is_some_and(|at| {
                        at.saturating_add(v.retention_hours * 3_600_000) < now_ms()
                    })
                };
                if due {
                    journal.maintain(now_ms())?;

                    refresh(&journal)?;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                flush(&mut journal, &mut batch, &mut bytes)?;
                let (total, causes) = snapshot();
                save(&mut journal, total, &causes)?;
                return journal.close(now_ms());
            }
        }
        if index_due.is_some_and(|due| Instant::now() >= due) {
            let busy = accounting.lock().unwrap_or_else(|e| e.into_inner()).pending
                > WORKER_BATCH_EVENTS as u64;
            index_due = match if busy {
                Ok(true)
            } else {
                journal.index_legacy_digests(now_ms())
            } {
                Ok(false) => None,
                Ok(true) => Some(Instant::now() + Duration::from_secs(1)),
                Err(_) => {
                    tracing::warn!(
                        event = "digest_upgrade_delayed",
                        "historical digest indexing deferred"
                    );
                    Some(Instant::now() + Duration::from_secs(60))
                }
            };
        }
        if Instant::now() >= save_due {
            let current = snapshot();
            if current != saved {
                save(&mut journal, current.0, &current.1)?;
                saved = current;
            }
            save_due = Instant::now() + Duration::from_secs(1);
        }
    }
}

#[cfg(feature = "local-alert-sqlite")]
fn read_history(
    journal: &darkaegis_storage::event_history::Journal,
    view: &Mutex<EventHistoryStatus>,
    process: Option<AlertProcessFilter>,
    before: Option<u64>,
    limit: u16,
) -> Result<EventHistoryResponse, String> {
    let page = if let Some(p) = &process {
        Some(journal.page(
            darkaegis_storage::event_history::Scope {
                boot: &p.boot_session_id,
                domain: p.generation_domain.as_str(),
                pid: p.pid,
                birth: p.start_time_monotonic_ns,
            },
            before,
            usize::from(limit),
            now_ms(),
        )?)
    } else {
        None
    };
    let sessions = journal
        .sessions()?
        .into_iter()
        .map(|(started_unix_ms, ended_unix_ms, clean)| HistorySession {
            started_unix_ms,
            ended_unix_ms,
            clean,
        })
        .collect();
    Ok(EventHistoryResponse {
        protocol_version: PROTOCOL_VERSION,
        status: view.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        process,
        events: page
            .as_ref()
            .map(|p| {
                p.events
                    .iter()
                    .map(|(sequence, event)| HistoryEvent {
                        sequence: *sequence,
                        event: event.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        next_before: page.and_then(|p| p.next),
        sessions,
    })
}
