//! Bounded asynchronous identity evidence; local account and group context.
use darkaegis_common::config::IdentityContextConfig;
use darkaegis_events::*;
use darkaegis_linux_fanotify::{observed_pinned_exact_task_identity, task_identity::pin_task};
use darkaegis_protocol::{
    AlertProcessFilter, IdentityContextResponse, IdentityContextStatus, PROTOCOL_VERSION,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::Read,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc as async_mpsc;
const QUEUE: usize = 256;
const MAX_CONTEXT_BYTES: usize = 48 * 1024;
const MEMORY_BYTES: usize = 16 * 1024 * 1024;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}
#[derive(Clone)]
struct Job {
    host: HostIdentity,
    process: ProcessIdentity,
    id: String,
    time: EventTimestamp,
    role: IdentitySubjectRole,
    credentials: Vec<EventCredentials>,
}
// A burst can exhaust the current second's budget before the login
// command runs. Publish event credentials immediately. Give a few recent
// exact executions one more chance next window under the same ceiling.
#[derive(Default)]
struct SnapshotBudget {
    used: u32,
    pending: VecDeque<Job>,
    ready: VecDeque<Job>,
}
impl SnapshotBudget {
    fn advance(&mut self) {
        self.used = 0;
        self.ready = std::mem::take(&mut self.pending);
    }
    fn admit(&mut self, max: u32, correlate: bool, job: &Job) -> bool {
        if self.used < max {
            self.used += 1;
            return true;
        }
        let capacity = (max / 2) as usize;
        if correlate
            && capacity > 0
            && job.role == IdentitySubjectRole::Subject
            && job
                .credentials
                .iter()
                .any(|c| c.role == CredentialRole::Execution)
        {
            self.pending.retain(|prior| prior.process != job.process);
            if self.pending.len() == capacity {
                self.pending.pop_front();
            }
            let mut later = job.clone();
            // This is a separately timed snapshot. Never replay credentials
            // or attach an observation if the task exited or PID was reused.
            later.credentials.clear();
            self.pending.push_back(later);
        }
        false
    }
}
struct Admission {
    at: Instant,
    proof: Option<String>,
}
#[derive(Default)]
struct State {
    admitted: HashMap<ProcessIdentity, Admission>,
    order: VecDeque<ProcessIdentity>,
    recent: VecDeque<(IdentityContextEvent, usize)>,
    bytes: usize,
}
pub(crate) struct Runtime {
    config: IdentityContextConfig,
    pub(crate) denial_identity: DenialIdentity,
    boot: String,
    sender: Option<mpsc::SyncSender<Job>>,
    state: Mutex<State>,
    health: Arc<Mutex<IdentityContextStatus>>,
}
fn credentials(c: &CredentialIdentity, role: CredentialRole) -> EventCredentials {
    EventCredentials {
        role,
        uid: c.user_id.parse().ok(),
        gid: c.primary_group_id.as_ref().and_then(|s| s.parse().ok()),
        effective_uid: c.effective_user_id.as_ref().and_then(|s| s.parse().ok()),
        effective_gid: c.effective_group_id.as_ref().and_then(|s| s.parse().ok()),
    }
}
fn source(event: &Event) -> Option<(&str, EventTimestamp)> {
    Some(match event {
        Event::ProcessFork(e) => (&e.event_id, e.timestamp),
        Event::ProcessExec(e) => (&e.event_id, e.timestamp),
        Event::ProcessExit(e) => (&e.event_id, e.timestamp),
        Event::PrivilegeChange(e) => (&e.event_id, e.timestamp),
        Event::NetworkConnect(e) => (&e.event_id, e.timestamp),
        Event::NetworkFlow(e) => (&e.event_id, e.timestamp),
        Event::FileActivity(e) => (&e.event_id, e.timestamp),
        Event::InterpreterActivity(e) => (&e.event_id, e.timestamp),
        Event::FileMutation(e) => (&e.event_id, e.timestamp),
        Event::MemoryActivity(e) => (&e.event_id, e.timestamp),
        Event::ExecutableImage(e) => (&e.event_id, e.timestamp),
        Event::ProcessAccess(e) => (&e.event_id, e.timestamp),
        Event::ProcessFault(e) => (&e.event_id, e.timestamp),
        Event::IdentityContext(_) => return None,
    })
}
fn jobs(event: &Event) -> Vec<Job> {
    let Some((id, time)) = source(event) else {
        return vec![];
    };
    let process = event.process_identity();
    let facts = match event {
        Event::FileMutation(e) => [
            (e.entry_credentials, CredentialRole::MutationEntry),
            (e.completion_credentials, CredentialRole::MutationCompletion),
        ]
        .into_iter()
        .map(|(c, role)| EventCredentials {
            role,
            uid: Some(c.uid),
            gid: Some(c.gid),
            effective_uid: Some(c.effective_uid),
            effective_gid: Some(c.effective_gid),
        })
        .collect(),
        Event::ProcessExec(e) => vec![EventCredentials {
            role: CredentialRole::Execution,
            uid: e.user.user_id.parse().ok(),
            gid: e
                .user
                .primary_group_id
                .as_ref()
                .and_then(|s| s.parse().ok()),
            effective_uid: None,
            effective_gid: None,
        }],
        Event::PrivilegeChange(e) => {
            std::iter::once(credentials(&e.requesting_identity, CredentialRole::Before))
                .chain(
                    e.target_identity
                        .iter()
                        .map(|c| credentials(c, CredentialRole::After)),
                )
                .collect()
        }
        _ => vec![],
    };
    let facts = facts
        .into_iter()
        .filter(|c| {
            [c.uid, c.gid, c.effective_uid, c.effective_gid]
                .iter()
                .any(Option::is_some)
        })
        .collect();
    let mut jobs = vec![Job {
        host: event.host().clone(),
        process,
        id: id.into(),
        time,
        role: IdentitySubjectRole::Subject,
        credentials: facts,
    }];
    let related = match event {
        Event::ProcessFork(e) => Some((e.parent, IdentitySubjectRole::Parent)),
        Event::ProcessExec(e) => e.parent.map(|p| (p, IdentitySubjectRole::Parent)),
        Event::ProcessAccess(e) => Some((e.target, IdentitySubjectRole::Target)),
        _ => None,
    };
    if let Some((process, role)) = related {
        if process != jobs[0].process {
            jobs.push(Job {
                host: event.host().clone(),
                process,
                id: id.into(),
                time,
                role,
                credentials: vec![],
            });
        }
    }
    jobs
}
impl Runtime {
    pub(crate) fn start(
        config: &IdentityContextConfig,
        boot: String,
        correlate_logins: bool,
    ) -> Result<(Self, async_mpsc::Receiver<Event>), String> {
        let health = Arc::new(Mutex::new(IdentityContextStatus {
            configured: config.enabled,
            active: config.enabled,
            account_names: config.enabled && config.account_names,
            process_snapshots: config.enabled && config.process_snapshots,
            ..Default::default()
        }));
        let (output, receiver) = async_mpsc::channel(QUEUE);
        let names = Arc::new(Mutex::new(Names::default()));
        let denial_identity = DenialIdentity {
            credentials: config.enabled && config.process_snapshots,
            names: (config.enabled && config.account_names).then(|| names.clone()),
        };
        let sender = if config.enabled {
            let (sender, jobs) = mpsc::sync_channel::<Job>(QUEUE);
            let options = config.clone();
            let counters = health.clone();
            let spawned = thread::Builder::new()
                .name("identity-context".into())
                .spawn(move || {
                    if options.account_names { names.lock().unwrap_or_else(std::sync::PoisonError::into_inner).refresh(); }
                    let mut sequence = 0u64;
                    let mut window = Instant::now();
                    let mut budget = SnapshotBudget::default();
                    let interval = Duration::from_secs(1);
                    loop {
                        if window.elapsed() >= interval {
                            window = Instant::now();
                            budget.advance();
                        }
                        let job = if let Some(retry) = budget.ready.pop_front() {
                            retry
                        } else if budget.pending.is_empty() {
                            let Ok(job) = jobs.recv() else { break };
                            if window.elapsed() >= interval {
                                window = Instant::now();
                                budget.advance();
                            }
                            job
                        } else {
                            match jobs.recv_timeout(interval.saturating_sub(window.elapsed())) {
                                Ok(job) => job,
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        };
                        sequence = match sequence.checked_add(1) {
                            Some(n) => n,
                            None => break,
                        };
                        let limited = options.process_snapshots
                            && !budget.admit(options.max_snapshots_per_second, correlate_logins, &job);
                        let snapshot = if options.process_snapshots && !limited {
                            snapshot(job.process)
                        } else {
                            None
                        };
                        if limited {
                            if let Ok(mut h) = counters.lock() {
                                h.snapshots_rate_limited =
                                    h.snapshots_rate_limited.saturating_add(1);
                            }
                        }
                        if snapshot.is_none() && options.process_snapshots && !limited {
                            if let Ok(mut h) = counters.lock() {
                                h.snapshots_unavailable = h.snapshots_unavailable.saturating_add(1);
                            }
                        }
                        if snapshot.is_none() && job.credentials.is_empty() {
                            continue;
                        }
                        let at = now();
                        let (mappings, names_observed) = {
                            let mut cache = names.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            (cache.for_job(&job, snapshot.as_ref(), options.account_names), cache.observed)
                        };
                        let e = IdentityContextEvent {
                            schema_version: 5,
                            event_id: format!(
                                "identity:{}:{}:{}:{}:{}",
                                job.host.boot_session_id,
                                at,
                                job.process.pid,
                                std::process::id(),
                                sequence
                            ),
                            timestamp: EventTimestamp {
                                observed_unix_ns: at,
                                source_monotonic_ns: None,
                            },
                            host: job.host,
                            process: job.process,
                            source_event_id: job.id,
                            source_timestamp: job.time,
                            subject_role: job.role,
                            event_credentials: job.credentials,
                            snapshot_status: if limited {
                                SnapshotStatus::RateLimited
                            } else if snapshot.is_some() {
                                SnapshotStatus::LiveVerified
                            } else if options.process_snapshots {
                                SnapshotStatus::Unavailable
                            } else {
                                SnapshotStatus::Disabled
                            },
                            snapshot,
                            names_observed_unix_ns: names_observed,
                            names: mappings,
                        };
                        let event = Event::IdentityContext(e);
                        if let Err(reason) = event.validate() {
                            tracing::warn!(event="identity_context_record_invalid",%reason,"Optional identity context record refused");
                            if let Ok(mut h) = counters.lock() {
                                h.source_failures = h.source_failures.saturating_add(1);
                            }
                            continue;
                        }
                        if output.blocking_send(event).is_err() {
                            break;
                        }
                    }
                    if let Ok(mut h) = counters.lock() {
                        h.active = false;
                    }
                });
            match spawned {
                Ok(_) => Some(sender),
                Err(_) => {
                    if let Ok(mut h) = health.lock() {
                        h.active = false;
                        h.last_error = Some("identity_worker_unavailable".into());
                    }
                    None
                }
            }
        } else {
            None
        };
        Ok((
            Self {
                config: config.clone(),
                denial_identity,
                boot,
                sender,
                state: Mutex::new(State::default()),
                health,
            },
            receiver,
        ))
    }
    pub(crate) fn observe(&self, event: &Event) {
        let Some(sender) = &self.sender else {
            return;
        };
        if event.host().boot_session_id != self.boot {
            return;
        }
        for job in jobs(event) {
            if job.process.generation_domain != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
                || job.process.start_time_monotonic_ns.is_none()
            {
                continue;
            }
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            let now = Instant::now();
            let force = !job.credentials.is_empty();
            if let Some(old) = state.admitted.get(&job.process) {
                if (!force && old.at.elapsed() < Duration::from_secs(self.config.refresh_seconds))
                    || force && old.proof.as_deref() == Some(&job.id)
                {
                    continue;
                }
            }
            match sender.try_send(job.clone()) {
                Ok(()) => {
                    if !state.admitted.contains_key(&job.process) {
                        while state.admitted.len() >= self.config.cache_capacity {
                            if let Some(old) = state.order.pop_front() {
                                state.admitted.remove(&old);
                            } else {
                                break;
                            }
                        }
                        state.order.push_back(job.process);
                    }
                    state.admitted.insert(
                        job.process,
                        Admission {
                            at: now,
                            proof: force.then_some(job.id),
                        },
                    );
                    if let Ok(mut h) = self.health.lock() {
                        h.jobs_admitted = h.jobs_admitted.saturating_add(1);
                    }
                }
                Err(mpsc::TrySendError::Full(_)) => {
                    if let Ok(mut h) = self.health.lock() {
                        h.queue_drops = h.queue_drops.saturating_add(1);
                    }
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    if let Ok(mut h) = self.health.lock() {
                        h.active = false;
                        h.last_error = Some("identity_worker_unavailable".into());
                    }
                }
            }
        }
    }
    pub(crate) fn retain(&self, event: &IdentityContextEvent) -> Result<(), String> {
        let size = serde_json::to_vec(event).map_err(|e| e.to_string())?.len();
        if size > MAX_CONTEXT_BYTES {
            return Err("identity observation exceeds budget".into());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "identity state unavailable")?;
        while state.recent.len() >= self.config.cache_capacity || state.bytes + size > MEMORY_BYTES
        {
            if let Some((_, n)) = state.recent.pop_front() {
                state.bytes -= n;
                if let Ok(mut h) = self.health.lock() {
                    h.cache_evictions = h.cache_evictions.saturating_add(1);
                }
            } else {
                break;
            }
        }
        state.bytes += size;
        state.recent.push_back((event.clone(), size));
        if let Ok(mut h) = self.health.lock() {
            h.events_normalized = h.events_normalized.saturating_add(1);
            h.retained_observations = state.recent.len();
        }
        Ok(())
    }
    pub(crate) fn status(&self) -> IdentityContextStatus {
        self.health.lock().map(|h| h.clone()).unwrap_or_else(|p| {
            let mut h = p.into_inner().clone();
            h.active = false;
            h.last_error = Some("identity_health_unavailable".into());
            h
        })
    }
    pub(crate) fn query(&self, process: AlertProcessFilter) -> IdentityContextResponse {
        let mut contexts = vec![];
        let mut bytes = 0;
        let mut truncated = false;
        if let Ok(state) = self.state.lock() {
            for (e, n) in state.recent.iter().rev().filter(|(e, _)| {
                e.host.boot_session_id == process.boot_session_id
                    && e.process.pid == process.pid
                    && e.process.start_time_monotonic_ns == Some(process.start_time_monotonic_ns)
                    && e.process.generation_domain == process.generation_domain
            }) {
                if contexts.len() == 4 || bytes + n > MAX_CONTEXT_BYTES {
                    truncated = true;
                    break;
                }
                bytes += n;
                contexts.push(e.clone());
            }
        }
        IdentityContextResponse {
            protocol_version: PROTOCOL_VERSION,
            process,
            status: self.status(),
            contexts,
            truncated,
        }
    }
}
/// Only local procfs and a nonblocking account-cache read are used while a deny is pending.
#[derive(Clone)]
pub(crate) struct DenialIdentity {
    credentials: bool,
    names: Option<Arc<Mutex<Names>>>,
}

impl DenialIdentity {
    pub(crate) fn capture(
        &self,
        event: &darkaegis_linux_fanotify::ExecPermissionEvent,
    ) -> darkaegis_protocol::ExecutionBlockContext {
        use darkaegis_protocol::{
            ExecutionBlockAccount, ExecutionBlockActor, ExecutionBlockContext,
        };
        use std::os::fd::AsRawFd;
        fn link(path: impl AsRef<Path>) -> Option<FilePath> {
            use std::os::unix::ffi::OsStrExt;
            let path = fs::read_link(path).ok()?;
            let raw = path.as_os_str().as_bytes();
            (path.is_absolute() && raw.len() <= ExecutionBlockContext::MAX_PATH_BYTES)
                .then(|| FilePath::from_unix_bytes(raw.to_vec()).ok())
                .flatten()
        }
        let executable_path = link(format!("/proc/self/fd/{}", event.file().as_raw_fd()));
        let requester =
            event.with_live_requester(|pid| {
                let dir = File::open(format!("/proc/{pid}")).ok()?;
                let status = read_at(&dir, "status", 64 * 1024)?;
                // A process pidfd identifies the group, not a particular thread.
                // Suppress task-specific facts when several threads could have requested exec.
                if status_field(&status, "Threads:")?.trim() != "1" {
                    return None;
                }
                let cwd = link(format!("/proc/self/fd/{}/cwd", dir.as_raw_fd()));
                let actor =
                    self.credentials
                        .then(|| {
                            let u = slots(&status, "Uid:")?;
                            let g = slots(&status, "Gid:")?;
                            let (login, _) = audit(read_at(&dir, "loginuid", 64));
                            let names = self.names.as_ref().and_then(|n| n.try_lock().ok()).filter(
                                |cache| {
                                    cache.namespace_verified
                                        && cache.checked.is_some_and(|at| {
                                            at.elapsed() < Duration::from_secs(60)
                                        })
                                },
                            );
                            let account = |id, group| {
                                let name = names
                                    .as_ref()
                                    .and_then(|n| {
                                        if group {
                                            n.groups.get(&id)
                                        } else {
                                            n.users.get(&id)
                                        }
                                    })
                                    .and_then(Option::as_deref)
                                    .filter(|s| ExecutionBlockContext::valid_name(s))
                                    .map(str::to_owned);
                                ExecutionBlockAccount { id, name }
                            };
                            Some(ExecutionBlockActor {
                                user: account(u.real, false),
                                effective_user: account(u.effective, false),
                                group: account(g.real, true),
                                effective_group: account(g.effective, true),
                                login_user: login.map(|id| account(id, false)),
                            })
                        })
                        .flatten();
                Some((cwd, actor))
            });
        let (working_directory, actor) = requester.unwrap_or_default();
        ExecutionBlockContext {
            path_approval: None,
            policy_reason: None,
            executable_path,
            working_directory,
            actor,
        }
    }
}

#[derive(Default)]
struct Names {
    users: HashMap<u32, Option<String>>,
    groups: HashMap<u32, Option<String>>,
    checked: Option<Instant>,
    observed: u64,
    namespace_verified: bool,
    stamps: Option<[Option<FileStamp>; 2]>,
}
impl Names {
    fn refresh(&mut self) {
        if self
            .checked
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.checked = Some(Instant::now());
        let stamps = [
            file_stamp(Path::new("/etc/passwd")),
            file_stamp(Path::new("/etc/group")),
        ];
        if self.stamps.as_ref() == Some(&stamps)
            && now().saturating_sub(self.observed) < 60_000_000_000
        {
            return;
        }
        self.stamps = Some(stamps);
        self.observed = now();
        self.namespace_verified = fs::read_link("/proc/self/ns/user")
            .ok()
            .zip(fs::read_link("/proc/1/ns/user").ok())
            .is_some_and(|(a, b)| a == b)
            && fs::read_to_string("/proc/self/uid_map")
                .ok()
                .is_some_and(|s| {
                    s.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"]
                });
        self.users = local_names(Path::new("/etc/passwd")).unwrap_or_default();
        self.groups = local_names(Path::new("/etc/group")).unwrap_or_default();
    }
    fn for_job(
        &mut self,
        job: &Job,
        snapshot: Option<&ProcessCredentialSnapshot>,
        enabled: bool,
    ) -> Vec<AccountName> {
        if enabled {
            self.refresh();
        } else {
            self.observed = now();
        }
        let mut ids = HashSet::new();
        for c in &job.credentials {
            for (kind, id) in [
                (AccountKind::User, c.uid),
                (AccountKind::User, c.effective_uid),
                (AccountKind::Group, c.gid),
                (AccountKind::Group, c.effective_gid),
            ] {
                if let Some(id) = id {
                    ids.insert((kind, id));
                }
            }
        }
        if let Some(s) = snapshot {
            for (kind, v) in [(AccountKind::User, &s.uids), (AccountKind::Group, &s.gids)] {
                for id in [v.real, v.effective, v.saved, v.filesystem] {
                    ids.insert((kind, id));
                }
            }
            for id in &s.supplementary_gids {
                ids.insert((AccountKind::Group, *id));
            }
            if let Some(id) = s.login_uid {
                ids.insert((AccountKind::User, id));
            }
        }
        let mut ids = ids.into_iter().collect::<Vec<_>>();
        ids.sort_by_key(|(kind, id)| (if *kind == AccountKind::User { 0 } else { 1 }, *id));
        ids.into_iter()
            .map(|(kind, id)| {
                let map = if kind == AccountKind::User {
                    &self.users
                } else {
                    &self.groups
                };
                let (name, status) = if !enabled {
                    (None, AccountNameStatus::Disabled)
                } else if !self.namespace_verified {
                    (None, AccountNameStatus::NamespaceUnverified)
                } else {
                    match map.get(&id) {
                        Some(Some(name)) => (Some(name.clone()), AccountNameStatus::Resolved),
                        Some(None) => (None, AccountNameStatus::Ambiguous),
                        None => (None, AccountNameStatus::Unknown),
                    }
                };
                AccountName {
                    kind,
                    id,
                    name,
                    status,
                }
            })
            .collect()
    }
}
type FileStamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32);
fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = fs::symlink_metadata(path).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
    ))
}
fn local_names(path: &Path) -> Option<HashMap<u32, Option<String>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 4 * 1024 * 1024 {
        return None;
    }
    let mut text = String::new();
    (&file)
        .take(4 * 1024 * 1024 + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 4 * 1024 * 1024 {
        return None;
    }
    let after = file.metadata().ok()?;
    if (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ) != (
        after.dev(),
        after.ino(),
        after.len(),
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    ) {
        return None;
    }
    parse_names(&text)
}
fn parse_names(text: &str) -> Option<HashMap<u32, Option<String>>> {
    let mut result = HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty()
            || line.starts_with('#')
            || line.starts_with('+')
            || line.starts_with('-')
        {
            continue;
        }
        let mut f = line.split(':');
        let Some(name) = f.next() else {
            continue;
        };
        let _ignored = f.next();
        let Some(id) = f.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            continue;
        }
        if result.len() >= 65536 {
            return None;
        }
        result
            .entry(id)
            .and_modify(|old: &mut Option<String>| {
                if old.as_deref() != Some(name) {
                    *old = None;
                }
            })
            .or_insert_with(|| Some(name.into()));
    }
    Some(result)
}
fn read_at(dir: &File, name: &str, max: u64) -> Option<String> {
    let fd = rustix::fs::openat(
        dir,
        name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let mut bytes = Vec::new();
    File::from(fd).take(max + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > max {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}
fn status_field<'a>(text: &'a str, field: &str) -> Option<&'a str> {
    let mut matching = text.lines().filter_map(|line| line.strip_prefix(field));
    let value = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(value)
}
fn groups(text: &str) -> Option<Vec<u32>> {
    status_field(text, "Groups:")?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()
}
fn slots(text: &str, field: &str) -> Option<CredentialSlots> {
    let line = status_field(text, field)?;
    let v = line
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if v.len() != 4 {
        return None;
    }
    Some(CredentialSlots {
        real: v[0],
        effective: v[1],
        saved: v[2],
        filesystem: v[3],
    })
}
fn audit(text: Option<String>) -> (Option<u32>, bool) {
    let value = text.and_then(|t| t.trim().parse::<u32>().ok());
    (value.filter(|n| *n != u32::MAX), value.is_some())
}
fn snapshot(process: ProcessIdentity) -> Option<ProcessCredentialSnapshot> {
    let fd = pin_task(process.pid).ok()?;
    let before = observed_pinned_exact_task_identity(process.pid, fd.as_fd()).ok()?;
    if Some(before.start_monotonic_ns) != process.start_time_monotonic_ns {
        return None;
    }
    let dir = File::from(
        rustix::fs::open(
            format!("/proc/{}", process.pid).as_str(),
            rustix::fs::OFlags::PATH
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()?,
    );
    let text = read_at(&dir, "status", 1024 * 1024)?;
    let uids = slots(&text, "Uid:")?;
    let gids = slots(&text, "Gid:")?;
    if status_field(&text, "Tgid:")?.trim().parse::<u32>().ok()? != process.pid {
        return None;
    }
    let groups = groups(&text)?;
    let observed_unix_ns = now();
    let (login_uid, login_uid_readable) = audit(read_at(&dir, "loginuid", 64));
    let (session_id, session_id_readable) = audit(read_at(&dir, "sessionid", 64));
    let user_namespace = fs::metadata(format!(
        "/proc/self/fd/{}/ns/user",
        std::os::fd::AsRawFd::as_raw_fd(&dir)
    ))
    .ok()
    .map(|m| m.ino().to_string());
    let second = read_at(&dir, "status", 1024 * 1024)?;
    if slots(&second, "Uid:")? != uids || slots(&second, "Gid:")? != gids {
        return None;
    }
    if status_field(&second, "Tgid:")?.trim().parse::<u32>().ok()? != process.pid {
        return None;
    }
    let groups_after = self::groups(&second)?;
    if groups_after != groups
        || audit(read_at(&dir, "loginuid", 64)) != (login_uid, login_uid_readable)
        || audit(read_at(&dir, "sessionid", 64)) != (session_id, session_id_readable)
        || fs::metadata(format!(
            "/proc/self/fd/{}/ns/user",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        ))
        .ok()
        .map(|m| m.ino().to_string())
            != user_namespace
    {
        return None;
    }
    let after = observed_pinned_exact_task_identity(process.pid, fd.as_fd()).ok()?;
    if after.start_monotonic_ns != before.start_monotonic_ns
        || after.self_exec_id != before.self_exec_id
        || after.pid != process.pid
    {
        return None;
    }
    Some(ProcessCredentialSnapshot {
        observed_unix_ns,
        execution_epoch: before.self_exec_id.to_string(),
        uids,
        gids,
        supplementary_gids: groups.iter().take(64).copied().collect(),
        supplementary_gids_truncated: groups.len() > 64,
        login_uid,
        login_uid_readable,
        session_id,
        session_id_readable,
        user_namespace,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn execution() -> Event {
        let mut v: serde_json::Value = serde_json::from_str(include_str!(
            "../../events/tests/fixtures/process_exec.v1.json"
        ))
        .unwrap();
        let e = &mut v["event"];
        e["schema_version"] = 5.into();
        e["host"]["boot_session_id"] = "boot-identity".into();
        e["event_id"] = "exec:boot-identity:200:42:42".into();
        e["timestamp"]["source_monotonic_ns"] = 200.into();
        e["process"] = serde_json::json!({"pid":42,"start_time_monotonic_ns":"100","generation_domain":"linux_task_birth_monotonic_ns_v1"});
        e["parent"] = serde_json::Value::Null;
        e["executable"]["arguments"] = serde_json::Value::Null;
        e["platform"]["metadata"]["kernel_exec_proof"] = serde_json::json!({"task_start_monotonic_ns":100,"self_exec_id":3,"main_executable_file":{"device_major":8,"device_minor":1,"inode":1000}});
        let e: Event = serde_json::from_value(v).unwrap();
        e.validate().unwrap();
        e
    }
    #[test]
    fn login_burst_retry_is_exact_and_charged_to_the_next_window() {
        let mut budget = SnapshotBudget::default();
        let mut job = jobs(&execution()).remove(0);
        for _ in 0..4 {
            assert!(budget.admit(4, true, &job));
        }
        assert!(!budget.admit(4, false, &job));
        assert!(budget.pending.is_empty());
        for pid in [42, 43, 44, 44] {
            job.process.pid = pid;
            assert!(!budget.admit(4, true, &job));
        }
        budget.advance();
        assert_eq!(budget.ready.len(), 2);
        for pid in [43, 44] {
            let retry = budget.ready.pop_front().unwrap();
            assert_eq!(retry.process.pid, pid);
            assert!(retry.credentials.is_empty());
            assert!(budget.admit(4, true, &retry));
        }
        assert!(budget.admit(4, true, &job));
        assert!(budget.admit(4, true, &job));
        job.credentials.clear();
        assert!(!budget.admit(4, true, &job));
        assert!(budget.pending.is_empty());
    }
}
