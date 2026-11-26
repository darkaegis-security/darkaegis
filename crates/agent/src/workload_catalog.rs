//! Independent service scopes. Routing is a hint; each auditor rechecks identity.
use super::*;
use std::collections::BTreeMap;
use std::io::Read;

type Actor = (
    String,
    darkaegis_events::ProcessGenerationDomain,
    u32,
    Option<u64>,
);
#[derive(Default)]
struct Routes {
    items: HashMap<Actor, Option<usize>>,
    order: VecDeque<Actor>,
}
impl Routes {
    fn put(&mut self, key: Actor, value: Option<usize>) {
        if !self.items.contains_key(&key) {
            if self.items.len() >= 4096 {
                if let Some(old) = self.order.pop_front() {
                    self.items.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        self.items.insert(key, value);
    }
    fn forget(&mut self, key: &Actor) {
        if self.items.remove(key).is_some() {
            self.order.retain(|old| old != key);
        }
    }
}

pub(in crate::server) struct WorkloadCatalog {
    legacy: Arc<WorkloadAuditor>,
    named: BTreeMap<String, Arc<WorkloadAuditor>>,
    routes: Mutex<Routes>,
}
impl WorkloadCatalog {
    pub(in crate::server) fn new(
        config: &darkaegis_common::config::Config,
        uid: u32,
    ) -> Result<Arc<Self>, String> {
        config.validate().map_err(|e| e.to_string())?;
        let legacy = WorkloadAuditor::new_configured(
            config,
            uid,
            darkaegis_common::config::behavior_response_sources_configured(config),
        );
        let mut named = BTreeMap::new();
        for id in config.prevention.workload_profiles.keys() {
            let selected = config
                .scoped_workload(id)
                .ok_or("unknown_workload_profile")?;
            let mut worker = WorkloadAuditor::new(
                &selected.prevention.workload,
                darkaegis_common::config::behavior_response_sources_configured(&selected),
            );
            let inner = Arc::get_mut(&mut worker).ok_or("workload_initialization_failed")?;
            inner.owner_uid = uid;
            inner.profile_id = Some(id.clone());
            inner.persistence_paths = selected
                .prevention
                .behavior_response
                .persistence_paths
                .clone();
            inner.policy = Some(Arc::new(
                darkaegis_response::behavior_policy::BehaviorPolicyController::for_profile(
                    config, uid, id,
                )?,
            ));
            named.insert(id.clone(), worker);
        }
        Ok(Arc::new(Self {
            legacy,
            named,
            routes: Mutex::new(Routes::default()),
        }))
    }
    fn worker(&self, id: Option<&str>) -> Result<&Arc<WorkloadAuditor>, String> {
        match id {
            None => Ok(&self.legacy),
            Some(id) => self
                .named
                .get(id)
                .ok_or_else(|| "unknown_workload_profile".into()),
        }
    }
    pub(in crate::server) fn snapshot(&self) -> WorkloadAuditResponse {
        self.snapshot_profile(None)
            .unwrap_or_else(|_| self.legacy.snapshot())
    }
    pub(in crate::server) fn snapshot_profile(
        &self,
        id: Option<&str>,
    ) -> Result<WorkloadAuditResponse, String> {
        let mut result = self.worker(id)?.snapshot();
        result.profile_id = id.map(str::to_owned);
        result.profiles = self
            .named
            .iter()
            .map(|(id, w)| darkaegis_protocol::WorkloadProfileSummary {
                id: id.clone(),
                status: w.snapshot().status,
            })
            .collect();
        while serde_json::to_vec(&result).is_ok_and(|v| v.len() > 60_000) {
            if result.behavior_decisions.pop().is_none()
                && result.recent.pop().is_none()
                && result.response_reviews.pop().is_none()
            {
                break;
            }
        }
        Ok(result)
    }
    pub(in crate::server) fn set_policy_mode(
        &self,
        mode: darkaegis_protocol::ProtectionMode,
        version: u64,
        generation: u64,
        sha: &str,
    ) -> Result<(), String> {
        self.set_profile_mode(None, mode, version, generation, sha)
    }
    pub(in crate::server) fn set_profile_mode(
        &self,
        id: Option<&str>,
        mode: darkaegis_protocol::ProtectionMode,
        version: u64,
        generation: u64,
        sha: &str,
    ) -> Result<(), String> {
        self.worker(id)?
            .set_policy_mode(mode, version, generation, sha)
    }
    pub(in crate::server) fn start(self: &Arc<Self>, runtime: Weak<RuntimeStatus>) {
        self.legacy.start(runtime.clone());
        for worker in self.named.values() {
            worker.start(runtime.clone());
        }
    }
    fn scopes(&self) -> impl Iterator<Item = &Arc<WorkloadAuditor>> {
        std::iter::once(&self.legacy).chain(self.named.values())
    }
    pub(in crate::server) fn observe(&self, event: &Event) {
        self.observe_with_cgroup(event, live_cgroup);
    }
    fn observe_with_cgroup(&self, event: &Event, resolve: impl FnOnce(u32) -> Option<String>) {
        if !self.scopes().any(|w| w.sender.is_some()) {
            return;
        }
        let actor = match event {
            Event::ProcessExec(e) => Some((e.host.boot_session_id.as_str(), e.process)),
            Event::ExecutableImage(e) => Some((e.host.boot_session_id.as_str(), e.process)),
            _ => behavior::actor(event),
        };
        let Some((boot, process)) = actor else {
            return;
        };
        let key = (
            boot.to_owned(),
            process.generation_domain,
            process.pid,
            process.start_time_monotonic_ns,
        );
        let platform = match event {
            Event::ProcessExec(e) => e.platform.as_ref(),
            Event::ProcessExit(e) => e.platform.as_ref(),
            _ => None,
        };
        let explicit = if let Event::FileMutation(e) = event {
            Some(e.cgroup_id)
        } else {
            match platform {
                Some(ProcessPlatformMetadata::Linux(meta)) => meta.cgroup_id,
                _ => None,
            }
        };
        let cached = {
            let routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            routes.items.get(&key).copied()
        };
        let direct = explicit.filter(|id| *id != 0).and_then(|cgroup| {
            self.scopes().position(|w| {
                w.sender.is_some() && w.scope_cgroup.load(Ordering::Relaxed) == cgroup
            })
        });
        let selected = if let Some(selected) = direct {
            self.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .put(key, Some(selected));
            Some(selected)
        } else if explicit.is_none() && cached.is_some() {
            cached.flatten()
        } else {
            // A replacement scope may be observed before the worker verifies
            // its new anchor. Route by the configured unit as a hint only;
            // fresh service/process/image checks still precede assessment/action.
            if let Some(group) = resolve(process.pid) {
                let selected = self.scopes().position(|w| {
                    w.sender.is_some()
                        && darkaegis_common::config::workload_service_cgroup(
                            &w.config.service_unit,
                            &group,
                        )
                });
                self.routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .put(key, selected);
                selected
            } else {
                // A missing live hint is unknown, not a permanent negative
                // route. An image arriving after recovery must be able to retry.
                self.routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .forget(&key);
                None
            }
        };
        if let Some(worker) = selected.and_then(|i| self.scopes().nth(i)) {
            worker.observe(event);
        }
    }
}

fn live_cgroup(pid: u32) -> Option<String> {
    let mut bytes = Vec::new();
    fs::File::open(format!("/proc/{pid}/cgroup"))
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    std::str::from_utf8(&bytes)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
}
