//! Bounded input-file access evidence. No interpretation/execution claim or response authority.
use super::{LinuxEventNormalizer, current_unix_time_ns};
use darkaegis_events::{
    EVENT_SCHEMA_VERSION, Event, EventTimestamp, FileActivityEvent, FileActivityPlatformMetadata,
    FileObjectType, FileOperation, FilePath, HostIdentity, LinuxFileActivityMetadata,
    OperatingSystem, ProcessIdentity,
};
use darkaegis_linux_fanotify::{AccessEvent, FanotifyAccessWatcher, FanotifyEvent};
use std::{
    collections::VecDeque,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::io::unix::AsyncFd;
const CAPACITY: usize = 512;
const WINDOW: Duration = Duration::from_secs(30);

/// Counts observations separately from coalescing and actual source loss.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputAccessCollectorHealth {
    /// Canonical records produced, before downstream queue admission.
    pub events_normalized: u64,
    /// Repeated same-generation/object/metadata observations omitted within 30 seconds.
    pub events_coalesced: u64,
    /// Old cache keys retired to preserve the fixed memory bound; prior events remain.
    pub coalescing_evictions: u64,
    /// Kernel overflow notifications, with unknown omitted event count.
    pub kernel_queue_overflows: u64,
    /// Descriptor paths or metadata could not be resolved.
    pub path_resolution_losses: u64,
    /// Exact process generation could not be established.
    pub attribution_losses: u64,
    /// Selected events with missing PID, missing pidfd or unavailable generation.
    pub attribution_causes: [u64; 3],
    /// Nonregular or out-of-scope descriptor events omitted.
    pub events_filtered: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Key {
    pid: u32,
    birth: u64,
    device: u64,
    inode: u64,
    path: PathBuf,
    version: (u64, i64, i64, i64, i64),
}
#[derive(Default)]
struct Coalescer {
    recent: VecDeque<(Instant, Key)>,
}
impl Coalescer {
    fn admit(&mut self, key: Key, now: Instant, health: &mut InputAccessCollectorHealth) -> bool {
        self.recent
            .retain(|(at, _)| now.saturating_duration_since(*at) < WINDOW);
        if self.recent.iter().any(|(_, old)| old == &key) {
            health.events_coalesced = health.events_coalesced.saturating_add(1);
            return false;
        }
        if self.recent.len() == CAPACITY {
            self.recent.pop_front();
            health.coalescing_evictions = health.coalescing_evictions.saturating_add(1);
        }
        self.recent.push_back((now, key));
        true
    }
}
/// Metadata-only nonrecursive access collector. Exact process identity is mandatory.
pub struct LinuxInputAccessSource {
    watcher: AsyncFd<FanotifyAccessWatcher>,
    normalizer: LinuxEventNormalizer,
    pending: VecDeque<Event>,
    health: InputAccessCollectorHealth,
    coalescer: Coalescer,
    sequence: u64,
}
impl LinuxInputAccessSource {
    /// Attach only to explicit directory scopes with the exact identity provider.
    pub fn attach(paths: &[PathBuf]) -> Result<Self, String> {
        if !darkaegis_linux_fanotify::exact_process_birth_enabled() {
            return Err("input access requires exact process generation".into());
        }
        let watcher = FanotifyAccessWatcher::watch_directories(paths).map_err(|e| e.to_string())?;
        Ok(Self {
            watcher: AsyncFd::new(watcher).map_err(|e| e.to_string())?,
            normalizer: LinuxEventNormalizer::for_current_host()?,
            pending: VecDeque::new(),
            health: Default::default(),
            coalescer: Default::default(),
            sequence: 0,
        })
    }
    /// In-memory cumulative coalescing and loss counters.
    pub const fn health(&self) -> InputAccessCollectorHealth {
        self.health
    }
    /// Check the originally held directory identities without rebinding marks.
    pub fn scope_current(&self) -> Result<(), String> {
        self.watcher
            .get_ref()
            .scope_current()
            .map_err(|e| e.to_string())
    }
    /// Produce the next metadata-only access observation.
    pub async fn next_event(&mut self) -> Result<Event, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }
            let batch = {
                let mut ready = self.watcher.readable().await.map_err(|e| e.to_string())?;
                match ready.try_io(|watcher| watcher.get_ref().read_events()) {
                    Ok(Ok(batch)) => batch,
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => continue,
                }
            };
            self.normalize_batch(batch)?;
            if self.pending.is_empty() {
                tokio::task::yield_now().await;
            }
        }
    }
    fn normalize_batch(&mut self, batch: Vec<FanotifyEvent>) -> Result<(), String> {
        self.scope_current()?;
        for record in batch {
            match record {
                FanotifyEvent::Accessed(access) => {
                    if access.mode() & 0o170000 != 0o100000
                        || !access.path().parent().is_some_and(|parent| {
                            self.watcher.get_ref().directories().any(|p| p == parent)
                        })
                    {
                        self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                        continue;
                    }
                    let process = access.process();
                    let key = Key {
                        pid: process.pid,
                        birth: process.start_time_monotonic_ns,
                        device: access.device(),
                        inode: access.inode(),
                        path: access.path().to_owned(),
                        version: access.observed_version(),
                    };
                    if !self.coalescer.admit(key, Instant::now(), &mut self.health) {
                        continue;
                    }
                    self.sequence = self
                        .sequence
                        .checked_add(1)
                        .ok_or("input access sequence exhausted")?;
                    let event = normalize(
                        &self.normalizer,
                        access,
                        current_unix_time_ns()?,
                        self.sequence,
                    )?;
                    self.health.events_normalized = self.health.events_normalized.saturating_add(1);
                    self.pending.push_back(event);
                }
                FanotifyEvent::QueueOverflow => {
                    self.health.kernel_queue_overflows =
                        self.health.kernel_queue_overflows.saturating_add(1)
                }
                FanotifyEvent::FilteredCreation => {
                    return Err("unexpected filtered creation in access source".into());
                }
                FanotifyEvent::PathResolutionLost { .. } => {
                    self.health.path_resolution_losses =
                        self.health.path_resolution_losses.saturating_add(1)
                }
                FanotifyEvent::AttributionLost { path, reason, .. } => {
                    if path.parent().is_some_and(|parent| {
                        self.watcher.get_ref().directories().any(|p| p == parent)
                    }) {
                        self.health.attribution_losses =
                            self.health.attribution_losses.saturating_add(1);
                        use darkaegis_linux_fanotify::AttributionFailure;
                        let index = match reason {
                            AttributionFailure::MissingReportedPid => 0,
                            AttributionFailure::MissingPidfd => 1,
                            AttributionFailure::GenerationUnavailable => 2,
                        };
                        self.health.attribution_causes[index] =
                            self.health.attribution_causes[index].saturating_add(1);
                    } else {
                        self.health.events_filtered = self.health.events_filtered.saturating_add(1);
                    }
                }
                _ => return Err("unexpected event in access-only notification group".into()),
            }
        }
        Ok(())
    }
}
fn normalize(
    n: &LinuxEventNormalizer,
    access: AccessEvent,
    observed: u64,
    sequence: u64,
) -> Result<Event, String> {
    let process = access.process();
    let birth = process.start_time_monotonic_ns;
    let event = Event::FileActivity(FileActivityEvent {
        schema_version: n.event_schema(EVENT_SCHEMA_VERSION),
        event_id: format!(
            "file_access:{}:{observed}:{}:{birth}:{sequence}",
            n.boot_session_id, process.pid
        ),
        timestamp: EventTimestamp {
            observed_unix_ns: observed,
            source_monotonic_ns: None,
        },
        host: HostIdentity {
            operating_system: OperatingSystem::Linux,
            host_id: n.host_id.clone(),
            boot_session_id: n.boot_session_id.clone(),
        },
        process: ProcessIdentity {
            generation_domain: n.generation_domain,
            pid: process.pid,
            start_time_monotonic_ns: Some(birth),
        },
        operation: FileOperation::Accessed,
        path: FilePath::from_unix_bytes(access.path().as_os_str().as_bytes().to_vec())
            .map_err(|e| e.to_string())?,
        previous_path: None,
        object_type: FileObjectType::RegularFile,
        platform: Some(FileActivityPlatformMetadata::Linux(
            LinuxFileActivityMetadata {
                device_id: Some(access.device()),
                inode: Some(access.inode()),
                mode: Some(access.mode()),
                executable_size_class: None,
                process_launch_imports: None,
            },
        )),
    });
    event.validate().map_err(|e| e.to_string())?;
    Ok(event)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "bounded coalescing contract fixtures")]
mod tests {
    use super::*;
    fn key() -> Key {
        Key {
            pid: 42,
            birth: 90,
            device: 8,
            inode: 17,
            path: "/var/tmp/script-inputs/example.py".into(),
            version: (12, 1, 2, 3, 4),
        }
    }
    #[test]
    fn coalescing_preserves_generation_identity_metadata_path_and_fixed_window() {
        let now = Instant::now();
        let mut c = Coalescer::default();
        let mut h = InputAccessCollectorHealth::default();
        assert!(c.admit(key(), now, &mut h));
        assert!(!c.admit(key(), now + Duration::from_secs(29), &mut h));
        assert!(c.admit(key(), now + WINDOW, &mut h));
        assert_eq!(h.events_coalesced, 1);
        for change in 0..6 {
            let mut k = key();
            match change {
                0 => k.pid += 1,
                1 => k.birth += 1,
                2 => k.device += 1,
                3 => k.inode += 1,
                4 => k.path = "/var/tmp/script-inputs/other.py".into(),
                _ => k.version.4 += 1,
            };
            assert!(c.admit(k, now + WINDOW, &mut h));
        }
    }
    #[test]
    fn coalescing_memory_pressure_keeps_prior_records_and_exposes_eviction() {
        let now = Instant::now();
        let mut c = Coalescer::default();
        let mut h = InputAccessCollectorHealth::default();
        for i in 0..CAPACITY + 10 {
            let mut k = key();
            k.inode = i as u64 + 100;
            assert!(c.admit(k, now, &mut h));
        }
        assert_eq!(c.recent.len(), CAPACITY);
        assert_eq!(h.coalescing_evictions, 10);
        assert_eq!(h.events_coalesced, 0);
        let mut evicted = key();
        evicted.inode = 100;
        assert!(c.admit(evicted, now, &mut h));
    }
}
