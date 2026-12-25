//! Preview full-alert writer. Disk work never runs in the alert emission path.

#[cfg(feature = "local-alert-fault-evidence")]
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use darkaegis_common::config::LocalAlertStoreConfig;
use darkaegis_detection::EXECUTABLE_MEMORY_FAULT_RULE_ID;
use darkaegis_events::{ProcessFaultEvent, SecurityAlert};
use darkaegis_protocol::LocalAlertStoreStatus;
#[cfg(feature = "local-alert-fault-evidence")]
use darkaegis_storage::fault_evidence::{FaultEvidenceCandidate, FaultEvidencePolicy};
use darkaegis_storage::sqlite_alerts::{
    AlertStoreLimits, SqliteAlertStore, StoredAlertPage, StoredAlertPriority, StoredAlertQuery,
};
use tracing::warn;

const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(2);

enum Work {
    Alert(Box<SecurityAlert>, Option<Box<ProcessFaultEvent>>),
    CommitFileDenial(Box<SecurityAlert>, SyncSender<Result<(), String>>),
    Flush(SyncSender<()>),
    Get {
        alert_id: String,
        reply: SyncSender<Result<Option<SecurityAlert>, String>>,
    },
    #[cfg(feature = "local-alert-fault-evidence")]
    Fault {
        alert_id: String,
        event_id: String,
        reply: SyncSender<Result<Option<FaultEvidenceCandidate>, String>>,
    },
    Page {
        query: StoredAlertQuery,
        reply: SyncSender<Result<StoredAlertPage, String>>,
    },
    Priority(SyncSender<Result<StoredAlertPriority, String>>),
}

#[derive(Default)]
struct Health {
    retained: AtomicU64,
    committed: AtomicU64,
    queue_drops: AtomicU64,
    write_failures: AtomicU64,
    read_failures: AtomicU64,
    maintenance_runs: AtomicU64,
    maintenance_failures: AtomicU64,
    records_pruned: AtomicU64,
    fault_evidence_pairs_committed: AtomicU64,
    fault_evidence_missing_source: AtomicU64,
    fault_evidence_queue_drops: AtomicU64,
    fault_evidence_write_failures: AtomicU64,
    stopped: AtomicBool,
}

struct StopMarker(Arc<Health>);

impl Drop for StopMarker {
    fn drop(&mut self) {
        self.0.stopped.store(true, Ordering::Release);
    }
}

pub(crate) struct LocalAlertStore {
    sender: SyncSender<Work>,
    health: Arc<Health>,
    queue_capacity: usize,
    retention_days: u16,
    maintenance_interval_seconds: u64,
    fault_evidence_enabled: bool,
}

impl LocalAlertStore {
    #[cfg(feature = "local-alert-fault-evidence")]
    pub(crate) fn fault_evidence_enabled(&self) -> bool {
        self.fault_evidence_enabled
    }

    pub(crate) fn start(config: &LocalAlertStoreConfig, owner_uid: u32) -> Result<Self, String> {
        let path = config
            .path
            .as_ref()
            .ok_or("local alert store path is missing")?;
        let limits = AlertStoreLimits {
            max_records: config.max_records,
            retention_days: config.retention_days,
            max_database_bytes: config.max_database_bytes,
        };
        #[cfg(not(feature = "local-alert-fault-evidence"))]
        if config.fault_evidence.enabled {
            return Err("local_alert_store.fault_evidence.enabled requires an agent built with local-alert-fault-evidence".to_owned());
        }
        #[cfg(feature = "local-alert-fault-evidence")]
        let fault_policy = config
            .fault_evidence
            .enabled
            .then_some(FaultEvidencePolicy {
                retain_process_faults: true,
                retention_days: config.fault_evidence.retention_days,
            });
        #[cfg(feature = "local-alert-fault-evidence")]
        let expected_boot = if fault_policy.is_some() {
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|error| {
                format!("cannot read current boot ID for fault evidence: {error}")
            })?;
            let boot = boot.trim().to_owned();
            if boot.is_empty() || boot.len() > 128 || boot.chars().any(char::is_control) {
                return Err("current boot ID is unavailable for fault evidence".to_owned());
            }
            boot
        } else {
            String::new()
        };
        #[cfg(feature = "local-alert-fault-evidence")]
        let mut store = if let Some(policy) = fault_policy {
            SqliteAlertStore::open_new_or_fault_evidence(path, owner_uid, limits, policy)
        } else {
            SqliteAlertStore::open(path, owner_uid, limits)
        }
        .map_err(|error| format!("cannot start local alert store: {error}"))?;
        #[cfg(not(feature = "local-alert-fault-evidence"))]
        let mut store = SqliteAlertStore::open(path, owner_uid, limits)
            .map_err(|error| format!("cannot start local alert store: {error}"))?;
        let retained = store
            .retained_rows()
            .map_err(|error| format!("cannot count local alerts: {error}"))?;
        let health = Arc::new(Health {
            retained: AtomicU64::new(retained),
            ..Health::default()
        });
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity);
        let worker_health = Arc::clone(&health);
        let maintenance_interval = Duration::from_secs(config.maintenance_interval_seconds);
        thread::Builder::new()
            .name("darkaegis-alert-store".to_owned())
            .spawn(move || {
                let _stop_marker = StopMarker(Arc::clone(&worker_health));
                let mut next_maintenance = Instant::now() + maintenance_interval;
                loop {
                    if Instant::now() >= next_maintenance {
                        maintain_retention(&mut store, &worker_health);
                        next_maintenance = Instant::now() + maintenance_interval;
                    }
                    let work = match receiver
                        .recv_timeout(next_maintenance.saturating_duration_since(Instant::now()))
                    {
                        Ok(work) => work,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    match work {
                        Work::Alert(alert, source_fault) => {
                            #[cfg(feature = "local-alert-fault-evidence")]
                            let paired = fault_policy.is_some()
                                && alert.rule_id == EXECUTABLE_MEMORY_FAULT_RULE_ID
                                && source_fault.is_some();
                            #[cfg(feature = "local-alert-fault-evidence")]
                            let result = match (fault_policy, source_fault.as_deref()) {
                                (Some(policy), Some(fault))
                                    if alert.rule_id == EXECUTABLE_MEMORY_FAULT_RULE_ID =>
                                {
                                    store.insert_with_fault_evidence(
                                        &alert,
                                        fault,
                                        policy,
                                        &expected_boot,
                                    )
                                }
                                _ => store.insert(&alert),
                            };
                            #[cfg(not(feature = "local-alert-fault-evidence"))]
                            let result = {
                                let _ = source_fault;
                                store.insert(&alert)
                            };
                            match result {
                                Ok(()) => {
                                    worker_health.committed.fetch_add(1, Ordering::Relaxed);
                                    #[cfg(feature = "local-alert-fault-evidence")]
                                    if paired {
                                        worker_health
                                            .fault_evidence_pairs_committed
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    match store.retained_rows() {
                                        Ok(count) => {
                                            worker_health.retained.store(count, Ordering::Relaxed)
                                        }
                                        Err(error) => {
                                            record_write_failure(
                                                &worker_health,
                                                &error.to_string(),
                                            );
                                        }
                                    }
                                }
                                Err(error) => {
                                    #[cfg(feature = "local-alert-fault-evidence")]
                                    if paired {
                                        worker_health
                                            .fault_evidence_write_failures
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                    record_write_failure(&worker_health, &error.to_string());
                                }
                            }
                        }
                        Work::CommitFileDenial(alert, reply) => {
                            let result = (|| -> Result<(), String> {
                                if let Some(existing) = store.get(&alert.alert_id).map_err(|e| e.to_string())? {
                                    if existing.event_id == alert.event_id && existing.rule_id == alert.rule_id {
                                        return Ok(());
                                    }
                                    return Err("file denial identity collision".into());
                                }
                                store.insert(&alert).map_err(|e| e.to_string())?;
                                worker_health.committed.fetch_add(1, Ordering::Relaxed);
                                if let Ok(rows) = store.retained_rows() {
                                    worker_health.retained.store(rows, Ordering::Relaxed);
                                }
                                Ok(())
                            })();
                            if let Err(e) = &result {
                                record_write_failure(&worker_health, e);
                            }
                            let _ = reply.send(result);
                        }
                        Work::Flush(reply) => {
                            let _ = reply.send(());
                        }
                        Work::Get { alert_id, reply } => {
                            let result = store.get(&alert_id).map_err(|error| {
                                worker_health.read_failures.fetch_add(1, Ordering::Relaxed);
                                error.to_string()
                            });
                            let _ = reply.send(result);
                        }
                        #[cfg(feature = "local-alert-fault-evidence")]
                        Work::Fault {
                            alert_id,
                            event_id,
                            reply,
                        } => {
                            let result = match fault_policy {
                                Some(policy) => store
                                    .get_fault_evidence(
                                        &alert_id,
                                        &event_id,
                                        policy,
                                        &expected_boot,
                                    )
                                    .map_err(|error| error.to_string()),
                                None => Err("fault evidence retention is not active".to_owned()),
                            };
                            if result.is_err() {
                                worker_health.read_failures.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = reply.send(result);
                        }
                        Work::Page { query, reply } => {
                            let result = store.page(&query).map_err(|error| {
                                worker_health.read_failures.fetch_add(1, Ordering::Relaxed);
                                error.to_string()
                            });
                            let _ = reply.send(result);
                        }
                        Work::Priority(reply) => {
                            let result = store.priority().map_err(|error| {
                                worker_health.read_failures.fetch_add(1, Ordering::Relaxed);
                                error.to_string()
                            });
                            let _ = reply.send(result);
                        }
                    }
                }
            })
            .map_err(|error| format!("cannot start local alert writer: {error}"))?;
        Ok(Self {
            sender,
            health,
            queue_capacity: config.queue_capacity,
            retention_days: config.retention_days,
            maintenance_interval_seconds: config.maintenance_interval_seconds,
            fault_evidence_enabled: config.fault_evidence.enabled,
        })
    }

    pub(crate) fn commit_file_denial(&self, alert: &SecurityAlert) -> Result<(), String> {
        // An outage replay must not acknowledge an item that is only queued in RAM.
        if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            && alert.timestamp_unix_ms
                < (now.as_millis() as u64)
                    .saturating_sub(u64::from(self.retention_days) * 86_400_000)
        {
            return Ok(());
        }
        let (reply, rx) = mpsc::sync_channel(1);
        self.sender
            .try_send(Work::CommitFileDenial(Box::new(alert.clone()), reply))
            .map_err(|e| e.to_string())?;
        rx.recv_timeout(FLUSH_TIMEOUT).map_err(|e| e.to_string())?
    }

    pub(crate) fn enqueue(&self, alert: SecurityAlert, source_fault: Option<ProcessFaultEvent>) {
        let fault_rule =
            self.fault_evidence_enabled && alert.rule_id == EXECUTABLE_MEMORY_FAULT_RULE_ID;
        if fault_rule && source_fault.is_none() {
            self.health
                .fault_evidence_missing_source
                .fetch_add(1, Ordering::Relaxed);
        }
        let paired = fault_rule && source_fault.is_some();
        let source_fault = if fault_rule {
            source_fault.map(Box::new)
        } else {
            None
        };
        if let Err(error) = self
            .sender
            .try_send(Work::Alert(Box::new(alert), source_fault))
        {
            if paired {
                self.health
                    .fault_evidence_queue_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            let count = self.health.queue_drops.fetch_add(1, Ordering::Relaxed) + 1;
            if count.is_power_of_two() {
                warn!(
                    event = "local_alert_store_queue_drop",
                    count,
                    disconnected = matches!(error, TrySendError::Disconnected(_)),
                    "full alert was not retained in local SQLite store"
                );
            }
        }
    }

    pub(crate) fn status(&self) -> LocalAlertStoreStatus {
        let stopped = self.health.stopped.load(Ordering::Acquire);
        LocalAlertStoreStatus {
            available: true,
            active: !stopped,
            records_retained: self.health.retained.load(Ordering::Relaxed),
            writes_committed: self.health.committed.load(Ordering::Relaxed),
            queue_drops: self.health.queue_drops.load(Ordering::Relaxed),
            write_failures: self.health.write_failures.load(Ordering::Relaxed),
            read_failures: self.health.read_failures.load(Ordering::Relaxed),
            writer_stopped: stopped,
            queue_capacity: Some(self.queue_capacity),
            retention_days: Some(self.retention_days),
            maintenance_interval_seconds: Some(self.maintenance_interval_seconds),
            maintenance_runs: self.health.maintenance_runs.load(Ordering::Relaxed),
            maintenance_failures: self.health.maintenance_failures.load(Ordering::Relaxed),
            records_pruned: self.health.records_pruned.load(Ordering::Relaxed),
            fault_evidence_available: cfg!(feature = "local-alert-fault-evidence"),
            fault_evidence_active: self.fault_evidence_enabled && !stopped,
            fault_evidence_pairs_committed: self
                .health
                .fault_evidence_pairs_committed
                .load(Ordering::Relaxed),
            fault_evidence_missing_source: self
                .health
                .fault_evidence_missing_source
                .load(Ordering::Relaxed),
            fault_evidence_queue_drops: self
                .health
                .fault_evidence_queue_drops
                .load(Ordering::Relaxed),
            fault_evidence_write_failures: self
                .health
                .fault_evidence_write_failures
                .load(Ordering::Relaxed),
        }
    }

    /// Exact primary-key read. Queue admission and reply wait are finite, and
    /// callers must run this method off the async IPC executor.
    pub(crate) fn get(&self, alert_id: &str) -> Result<Option<SecurityAlert>, String> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Work::Get {
                alert_id: alert_id.to_owned(),
                reply,
            })
            .map_err(|error| {
                self.health.read_failures.fetch_add(1, Ordering::Relaxed);
                match error {
                    TrySendError::Full(_) => "local alert-store query queue is full".to_owned(),
                    TrySendError::Disconnected(_) => {
                        "local alert-store writer is disconnected".to_owned()
                    }
                }
            })?;
        receiver.recv_timeout(READ_TIMEOUT).map_err(|_| {
            self.health.read_failures.fetch_add(1, Ordering::Relaxed);
            "local alert-store query timed out".to_owned()
        })?
    }

    /// Exact, opt-in fault projection read on the same finite worker queue.
    #[cfg(feature = "local-alert-fault-evidence")]
    pub(crate) fn get_fault_evidence(
        &self,
        alert_id: &str,
        event_id: &str,
    ) -> Result<Option<FaultEvidenceCandidate>, String> {
        if !self.fault_evidence_enabled {
            return Err("fault evidence retention is not active".to_owned());
        }
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Work::Fault {
                alert_id: alert_id.to_owned(),
                event_id: event_id.to_owned(),
                reply,
            })
            .map_err(|error| {
                self.health.read_failures.fetch_add(1, Ordering::Relaxed);
                match error {
                    TrySendError::Full(_) => "local alert-store query queue is full".to_owned(),
                    TrySendError::Disconnected(_) => {
                        "local alert-store writer is disconnected".to_owned()
                    }
                }
            })?;
        receiver.recv_timeout(READ_TIMEOUT).map_err(|_| {
            self.health.read_failures.fetch_add(1, Ordering::Relaxed);
            "local alert-store query timed out".to_owned()
        })?
    }

    /// Finite worker-queued read; callers must invoke off the IPC executor.
    pub(crate) fn page(&self, query: StoredAlertQuery) -> Result<StoredAlertPage, String> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Work::Page { query, reply })
            .map_err(|error| {
                self.health.read_failures.fetch_add(1, Ordering::Relaxed);
                match error {
                    TrySendError::Full(_) => "local alert-store query queue is full".to_owned(),
                    TrySendError::Disconnected(_) => {
                        "local alert-store writer is disconnected".to_owned()
                    }
                }
            })?;
        receiver.recv_timeout(READ_TIMEOUT).map_err(|_| {
            self.health.read_failures.fetch_add(1, Ordering::Relaxed);
            "local alert-store query timed out".to_owned()
        })?
    }

    pub(crate) fn priority(&self) -> Result<StoredAlertPriority, String> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Work::Priority(reply))
            .map_err(|error| {
                self.health.read_failures.fetch_add(1, Ordering::Relaxed);
                match error {
                    TrySendError::Full(_) => "local alert-store query queue is full".to_owned(),
                    TrySendError::Disconnected(_) => {
                        "local alert-store writer is disconnected".to_owned()
                    }
                }
            })?;
        receiver.recv_timeout(READ_TIMEOUT).map_err(|_| {
            self.health.read_failures.fetch_add(1, Ordering::Relaxed);
            "local alert-store query timed out".to_owned()
        })?
    }

    /// Waits only for previously queued writes to be attempted, not for every
    /// alert to have succeeded. Health counters retain individual failures.
    pub(crate) fn flush(&self) -> Result<(), String> {
        let (reply_sender, reply_receiver) = mpsc::sync_channel(1);
        let mut work = Work::Flush(reply_sender);
        let deadline = Instant::now() + FLUSH_TIMEOUT;
        loop {
            match self.sender.try_send(work) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => {
                    return Err("local alert writer is disconnected".to_owned());
                }
                Err(TrySendError::Full(returned)) => {
                    work = returned;
                    if Instant::now() >= deadline {
                        return Err(
                            "local alert writer queue did not drain before shutdown".to_owned()
                        );
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        reply_receiver
            .recv_timeout(FLUSH_TIMEOUT)
            .map_err(|_| "local alert writer did not confirm drain before shutdown".to_owned())
    }
}

fn maintain_retention(store: &mut SqliteAlertStore, health: &Health) {
    let result = store
        .maintain_retention()
        .and_then(|deleted| store.retained_rows().map(|retained| (deleted, retained)));
    match result {
        Ok((deleted, retained)) => {
            health.retained.store(retained, Ordering::Relaxed);
            health.records_pruned.fetch_add(deleted, Ordering::Relaxed);
            health.maintenance_runs.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            let count = health.maintenance_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if count.is_power_of_two() {
                warn!(event = "local_alert_store_maintenance_failed", count, error = %error,
                      "local alert retention cleanup failed");
            }
        }
    }
}

fn record_write_failure(health: &Health, error: &str) {
    let count = health.write_failures.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        warn!(
            event = "local_alert_store_write_failed",
            count, error, "full alert was not retained in local SQLite store"
        );
    }
}
