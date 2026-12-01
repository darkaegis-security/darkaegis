//! Bounded cgroup lifecycle recovery. Loss and changed selections never auto-recover.
use super::*;
use darkaegis_common::config::PersistenceEvidenceConfig;
use darkaegis_protocol::PersistenceEvidenceStatus;
use darkaegis_telemetry::linux::{
    persistence_evidence::{MutationCandidate, PersistenceCollector, PersistenceSelectionLease},
    persistence_experiment::{MutationHealth, MutationSourceGuard, mutation_cgroups_ready},
};
const RETRY: Duration = Duration::from_secs(5);
pub(super) struct Delivery {
    pub generation: u64,
    pub candidate: MutationCandidate,
}
pub(super) struct Prepared {
    pub config: PersistenceEvidenceConfig,
    pub lease: Option<PersistenceSelectionLease>,
    pub source: Option<PersistenceCollector>,
    pub health: PersistenceEvidenceStatus,
}
impl Prepared {
    pub(super) fn new(config: &PersistenceEvidenceConfig) -> Self {
        let mut result = Self {
            config: config.clone(),
            lease: None,
            source: None,
            health: PersistenceEvidenceStatus {
                configured: config.enabled,
                scopes: if config.enabled {
                    config.cgroup_paths.len()
                } else {
                    0
                },
                targets: if config.enabled {
                    config.directories.len() + config.files.len()
                } else {
                    0
                },
                ..Default::default()
            },
        };
        if !config.enabled {
            return result;
        }
        let prepared = (|| {
            let lease = PersistenceSelectionLease::open(config)?;
            let ready = mutation_cgroups_ready(&config.cgroup_paths)?;
            if !ready && config.recover_cgroup_scopes {
                return Ok((lease, None));
            }
            let source = PersistenceCollector::attach(config)?;
            if !lease.matches(&source.guard()) {
                return Err("persistence selection changed during attach".to_owned());
            }
            Ok((lease, Some(source)))
        })();
        match prepared {
            Ok((lease, source)) => {
                result.lease = Some(lease);
                result.source = source;
                if result.source.is_some() {
                    result.health.active = true;
                    result.health.source_generation = 1;
                } else {
                    result.health.waiting_for_scope = true;
                    result.health.source_failures = 1;
                    result.health.last_gap = Some("persistence_scope_missing".into());
                    result.health.last_error = Some("persistence_scope_waiting".into());
                }
            }
            Err(reason) => {
                result.health.failure_latched = true;
                result.health.source_failures = 1;
                result.health.last_gap = Some("persistence_attach_failed".into());
                result.health.last_error = Some("persistence_attach_failed".into());
                warn!(event="persistence_attach_failed",%reason,"optional mutation source unavailable");
            }
        }
        result
    }
}
fn add_counts(
    h: &mut PersistenceEvidenceStatus,
    next: MutationHealth,
    previous: &mut MutationHealth,
) {
    macro_rules! add {
        ($field:ident,$source:ident) => {
            h.$field = h
                .$field
                .saturating_add(next.$source.saturating_sub(previous.$source));
        };
    }
    add!(source_failures, failures);
    add!(ring_drops, ring_drops);
    add!(changed_actor_or_location, changed_actor_or_location);
    add!(failed_or_zero, failed_or_zero);
    add!(namespace_refusals, namespace_refusals);
    add!(unsupported_or_noop_rename, unsupported_or_noop_rename);
    *previous = next;
}
fn counts(
    status: &RuntimeStatus,
    guard: &MutationSourceGuard,
    previous: &mut MutationHealth,
) -> Result<MutationHealth, String> {
    let value = guard.counters()?;
    let mut h = status
        .persistence_health
        .lock()
        .map_err(|_| "persistence_health_unavailable")?;
    add_counts(&mut h, value, previous);
    Ok(value)
}
fn recoverable_reason(reason: &str) -> bool {
    matches!(reason, "mutation_scope_changed" | "mutation_source_stopped")
}
fn may_recover(
    enabled: bool,
    reason: &str,
    selected_current: bool,
    cgroups_current: bool,
    loss_free: bool,
    binding_failed: bool,
) -> bool {
    enabled
        && recoverable_reason(reason)
        && selected_current
        && !cgroups_current
        && loss_free
        && !binding_failed
}
fn latch(status: &RuntimeStatus, code: &str) {
    status.stop_persistence_source(code);
}
fn install(status: &RuntimeStatus, guard: Arc<MutationSourceGuard>) -> Result<u64, String> {
    guard.current()?;
    let generation = status
        .persistence_health
        .lock()
        .map_err(|_| "persistence_health_unavailable")?
        .source_generation
        .checked_add(1)
        .ok_or("persistence_generation_exhausted")?;
    {
        let mut lock = status
            .persistence_runtime
            .lock()
            .map_err(|_| "persistence_runtime_unavailable")?;
        if let Some(runtime) = lock.as_mut() {
            if runtime.generation().checked_add(1) != Some(generation) {
                return Err("persistence_recovery_boundary_invalid".into());
            }
            runtime.resume_source(guard, generation)?;
        } else {
            if generation != 1 {
                return Err("persistence_recovery_boundary_invalid".into());
            }
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|e| e.to_string())?
                .trim()
                .to_owned();
            let capacity = status.persistence_process_capacity;
            *lock = Some(crate::persistence_evidence::Runtime::new(
                boot, guard, capacity,
            ));
        }
    }
    let mut h = status
        .persistence_health
        .lock()
        .map_err(|_| "persistence_health_unavailable")?;
    h.source_generation = generation;
    h.recoveries = generation.saturating_sub(1);
    h.waiting_for_scope = false;
    h.failure_latched = false;
    h.last_error = None;
    h.active = true;
    h.pending_bindings = 0;
    h.retained_proofs = 0;
    info!(
        event = "persistence_source_attached",
        generation,
        recoveries = h.recoveries,
        "fresh mutation attachment; historical proof is not replayed"
    );
    Ok(generation)
}
// A notification only wakes the existing descriptor and lease checks. It never
// supplies a cgroup ID or authorizes a mutation. Keep the timed fallback for
// kernels/mounts that cannot report directory creation.
async fn wait_for_scope(paths: &[std::path::PathBuf]) {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
    use std::{io, mem::MaybeUninit};
    use tokio::io::unix::AsyncFd;

    let deadline = tokio::time::Instant::now() + RETRY;
    let wait = async {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
        let mut names = Vec::with_capacity(paths.len());
        for path in paths {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            if let Ok(wd) = inotify::add_watch(
                &fd,
                parent,
                WatchFlags::CREATE
                    | WatchFlags::MOVED_TO
                    | WatchFlags::ONLYDIR
                    | WatchFlags::DONT_FOLLOW,
            ) {
                names.push((wd, name.as_encoded_bytes()));
            }
        }
        // Close the race between the first path check and watch registration.
        if mutation_cgroups_ready(paths) != Ok(false) {
            return Ok(());
        }
        let fd = AsyncFd::new(fd)?;
        loop {
            let mut ready = fd.readable().await?;
            let result = ready.try_io(|fd| -> io::Result<bool> {
                let mut buf = [MaybeUninit::uninit(); 4096];
                let mut reader = inotify::Reader::new(fd.get_ref(), &mut buf);
                loop {
                    let event = reader.next()?;
                    if event
                        .file_name()
                        .is_some_and(|n| names.contains(&(event.wd(), n.to_bytes())))
                    {
                        return Ok(true);
                    }
                    if reader.is_buffer_empty() {
                        return Ok(false);
                    }
                }
            });
            if let Ok(found) = result {
                if found? {
                    return Ok::<(), io::Error>(());
                }
            }
        }
    };
    if matches!(tokio::time::timeout_at(deadline, wait).await, Ok(Err(_))) {
        tokio::time::sleep_until(deadline).await;
    }
}

pub(super) async fn run(
    mut prepared: Prepared,
    status: Arc<RuntimeStatus>,
    sender: mpsc::Sender<Delivery>,
) -> Result<(), String> {
    let lease = prepared.lease.take().ok_or("persistence_attach_failed")?;
    let mut generation = prepared.health.source_generation;
    loop {
        if prepared.source.is_none() {
            if !lease.current() {
                latch(&status, "persistence_selection_changed");
                return Err("persistence_selection_changed".into());
            }
            match mutation_cgroups_ready(&prepared.config.cgroup_paths) {
                Ok(false) => {
                    wait_for_scope(&prepared.config.cgroup_paths).await;
                    continue;
                }
                Err(reason) => {
                    latch(&status, "persistence_attach_failed");
                    return Err(reason);
                }
                Ok(true) => {}
            }
            let source = match PersistenceCollector::attach(&prepared.config) {
                Ok(source) => source,
                Err(reason) => {
                    latch(&status, "persistence_attach_failed");
                    return Err(reason);
                }
            };
            if !lease.matches(&source.guard()) {
                latch(&status, "persistence_selection_changed");
                return Err("persistence_selection_changed".into());
            }
            generation = match install(&status, source.guard()) {
                Ok(g) => g,
                Err(reason) => {
                    latch(&status, "persistence_binding_stopped");
                    return Err(reason);
                }
            };
            prepared.source = Some(source);
        }
        let mut source = prepared
            .source
            .take()
            .ok_or("persistence_source_unavailable")?;
        let guard = source.guard();
        let mut previous = MutationHealth::default();
        let mut health_at = Instant::now();
        let outcome: Result<(), String> = async {
            loop {
                let candidate = match timeout(Duration::from_secs(1), source.next_candidate()).await
                {
                    Ok(result) => Some(result?),
                    Err(_) => {
                        source.health()?;
                        None
                    }
                };
                if let Some(candidate) = candidate {
                    match sender.try_send(Delivery {
                        candidate,
                        generation,
                    }) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            guard.invalidate();
                            if let Ok(mut h) = status.persistence_health.lock() {
                                h.queue_events_dropped = h.queue_events_dropped.saturating_add(1);
                            }
                            return Err("persistence_queue_overflow".into());
                        }
                        Err(TrySendError::Closed(_)) => return Ok(()),
                    }
                }
                if health_at.elapsed() >= Duration::from_secs(1) {
                    counts(&status, &guard, &mut previous)?;
                    status.refresh_persistence_health()?;
                    health_at = Instant::now();
                }
            }
        }
        .await;
        let reason = match outcome {
            Ok(()) => {
                status.stop_persistence_source("persistence_source_stopped");
                return Ok(());
            }
            Err(reason) => reason,
        };
        let counter = counts(&status, &guard, &mut previous);
        let binding_failed = status
            .persistence_runtime
            .lock()
            .map_or(true, |r| r.as_ref().is_none_or(|r| r.failed));
        let recover = may_recover(
            prepared.config.recover_cgroup_scopes,
            &reason,
            lease.current(),
            guard.cgroups_current(),
            counter.is_ok_and(|c| c.failures == 0 && c.ring_drops == 0),
            binding_failed,
        );
        let code = if recover {
            "persistence_cgroup_replaced"
        } else if !lease.current() {
            "persistence_selection_changed"
        } else {
            "persistence_source_stopped"
        };
        status.stop_persistence_source(code);
        drop(source); // Links detach before any replacement scope is attached.
        if !recover {
            return Err(reason);
        }
        {
            let mut h = status
                .persistence_health
                .lock()
                .map_err(|_| "persistence_health_unavailable")?;
            h.waiting_for_scope = true;
            h.failure_latched = false;
            h.last_error = Some("persistence_scope_waiting".into());
        }
        warn!(
            event = "persistence_cgroup_replaced",
            generation, "old proof revoked; waiting for a fresh selected scope attachment"
        );
    }
}

pub(super) fn snapshot(lock: &Mutex<PersistenceEvidenceStatus>) -> PersistenceEvidenceStatus {
    lock.lock().map(|h| h.clone()).unwrap_or_else(|poisoned| {
        let mut h = poisoned.into_inner().clone();
        h.active = false;
        h.waiting_for_scope = false;
        h.failure_latched = true;
        h.last_error = Some("persistence_health_unavailable".into());
        h
    })
}
