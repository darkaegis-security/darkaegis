//! Explicit local package updates, separately retained from original alerts.
mod observe;
pub(crate) mod presentation;
mod store;
mod worker;

use darkaegis_common::{config::Config, maintenance_package as package};
use darkaegis_events::{FilePath, MutationNamespaces, MutationObjectIdentity};
use darkaegis_protocol::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixListener,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

const PLANS: &str = "/etc/darkaegis/maintenance-transactions";
const REFERENCES: &str = "/etc/darkaegis/package-references";
const ROOT: &str = "/var/lib/darkaegis/maintenance-transactions";
const MAX_RECORD: usize = 60000;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u32,
    manager: ManagerPlan,
    cgroup_path: PathBuf,
    references: Vec<String>,
    maximum_seconds: u16,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManagerPlan {
    kind: MaintenanceManager,
    sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    name: String,
    sha256: String,
    signature_sha256: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerSpec {
    schema_version: u32,
    manager: MaintenanceManagerPin,
    cgroup_path: PathBuf,
    cgroup_id: String,
    archives: Vec<Archive>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn valid_hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn normalized(p: &Path) -> bool {
    p.is_absolute()
        && p.as_os_str().len() <= 4096
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        && p.to_str().is_some_and(|s| !s.chars().any(char::is_control))
}
fn root() -> Result<(), String> {
    if rustix::process::geteuid().as_raw() != 0 {
        Err("Maintenance transactions require local root.".into())
    } else {
        Ok(())
    }
}
fn mono() -> Result<u64, String> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
fn object(m: &fs::Metadata) -> MutationObjectIdentity {
    MutationObjectIdentity {
        device_major: libc::major(m.dev()),
        device_minor: libc::minor(m.dev()),
        inode: m.ino(),
    }
}
fn namespaces(pid: u32) -> Result<MutationNamespaces, String> {
    let one = |n: &str| {
        fs::metadata(format!("/proc/{pid}/ns/{n}"))
            .map(|m| m.ino())
            .map_err(|_| "namespace_unavailable".to_owned())
    };
    Ok(MutationNamespaces {
        mount: one("mnt")?,
        pid_for_children: one("pid_for_children")?,
        user: one("user")?,
    })
}
fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T, String> {
    serde_json::from_slice(&package::read_protected(p, 65536).map_err(|e| e.to_string())?)
        .map_err(|_| "protected_record_invalid".into())
}
fn save<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|_| "record_encoding_failed")?;
    if data.len() > MAX_RECORD {
        return Err("transaction_record_bound_exceeded".into());
    }
    package::save_receipt(path, &data).map_err(|e| e.to_string())
}
fn plan_valid(p: &Plan) -> bool {
    p.schema_version == 1
        && valid_hash(&p.manager.sha256)
        && (1..=900).contains(&p.maximum_seconds)
        && normalized(&p.cgroup_path)
        && p.cgroup_path.starts_with("/sys/fs/cgroup")
        && p.cgroup_path != Path::new("/sys/fs/cgroup")
        && !p.references.is_empty()
        && p.references.len() <= MAX_MAINTENANCE_TARGETS
        && p.references
            .iter()
            .enumerate()
            .all(|(i, id)| reference_id(id) && !p.references[..i].contains(id))
}

pub(crate) fn run(operation: &str, args: Vec<OsString>) -> Result<(), String> {
    root()?;
    if operation == "worker" {
        return worker::run(args);
    }
    let mut it = args.into_iter();
    let (mut plan, mut id, mut socket, mut json) = (
        None,
        None,
        PathBuf::from(darkaegis_common::config::DEFAULT_SOCKET_PATH),
        false,
    );
    let mut socket_set = false;
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--plan") if plan.is_none() => {
                plan = Some(
                    it.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("--plan requires a local ID")?,
                )
            }
            Some("--id") if id.is_none() => {
                id = Some(
                    it.next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("--id requires an ID")?,
                )
            }
            Some("--socket") if !socket_set => {
                socket = it
                    .next()
                    .map(PathBuf::from)
                    .ok_or("--socket requires a path")?;
                socket_set = true;
            }
            Some("--json") if !json => json = true,
            _ => return Err("Unknown or repeated maintenance transaction option.".into()),
        }
    }
    if id.as_ref().is_some_and(|v| !reference_id(v))
        || plan.as_ref().is_some_and(|v| !reference_id(v))
    {
        return Err("Invalid local identifier.".into());
    }
    match operation {
        "run" if id.is_none() => execute(&plan.ok_or("--plan is required")?, &socket, json),
        "list" if id.is_none() && plan.is_none() && !socket_set => store::list(json),
        "show" if plan.is_none() && !socket_set => {
            store::show(&id.ok_or("--id is required")?, json)
        }
        "acknowledge" if plan.is_none() && !socket_set => {
            store::acknowledge(&id.ok_or("--id is required")?, json)
        }
        _ => {
            Err("Use maintenance run --plan ID, list, show --id ID or acknowledge --id ID.".into())
        }
    }
}

struct HeldWorker {
    child: Child,
    released: bool,
}
impl Drop for HeldWorker {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn execute(plan_id: &str, socket: &Path, json: bool) -> Result<(), String> {
    let _lock = store::lock()?;
    store::ready()?;
    let raw = package::read_protected(&Path::new(PLANS).join(format!("{plan_id}.json")), 65536)
        .map_err(|e| e.to_string())?;
    let plan: Plan = serde_json::from_slice(&raw).map_err(|_| "maintenance_plan_invalid")?;
    if !plan_valid(&plan) {
        return Err("maintenance_plan_invalid".into());
    }
    let status = crate::client::query_status(socket)?;
    let config = Config::load(Some(Path::new(&status.config_source)))
        .map_err(|_| "active_config_unavailable")?
        .config;
    let selected = &config.telemetry.persistence_evidence;
    if !observe::stamp(&status).healthy
        || !config.event_history.enabled
        || !selected.enabled
        || !selected.cgroup_paths.contains(&plan.cgroup_path)
    {
        return Err("Requires healthy, explicitly enabled local history and an already selected mutation cgroup; no settings were changed.".into());
    }
    package::protected_directory(&plan.cgroup_path).map_err(|e| e.to_string())?;
    let cgroup = fs::metadata(&plan.cgroup_path)
        .map_err(|_| "selected_cgroup_unavailable")?
        .ino();
    let (manager, pin) = worker::open_manager(plan.manager.kind, &plan.manager.sha256)?;
    let mut refs = Vec::new();
    let mut aggregate = 0u64;
    for id in &plan.references {
        let p = package::load_plan(&Path::new(REFERENCES).join(format!("{id}.json")))
            .map_err(|e| e.to_string())?;
        let source_matches = matches!(
            (&p.source, plan.manager.kind),
            (package::Source::AptRelease { .. }, MaintenanceManager::Dpkg)
                | (
                    package::Source::PacmanSignature { .. },
                    MaintenanceManager::Pacman
                )
        );
        if !source_matches
            || (!selected.files.contains(&p.target)
                && !p
                    .target
                    .parent()
                    .is_some_and(|d| selected.directories.iter().any(|v| v == d)))
        {
            return Err("reference_manager_or_selected_target_mismatch".into());
        }
        if refs
            .iter()
            .any(|(_, v): &(String, package::Plan)| v.target == p.target)
        {
            return Err("duplicate_target".into());
        }
        if refs.iter().any(|(_, v): &(String, package::Plan)| {
            v.package == p.package && (v.version != p.version || v.architecture != p.architecture)
        }) {
            return Err("conflicting_package_versions_or_architectures".into());
        }
        if !refs.iter().any(|(_, v): &(String, package::Plan)| {
            v.source == p.source
                && v.package == p.package
                && v.version == p.version
                && v.architecture == p.architecture
        }) {
            let archive = match &p.source {
                package::Source::AptRelease { archive, .. }
                | package::Source::PacmanSignature { archive, .. } => archive,
            };
            aggregate = aggregate
                .checked_add(
                    fs::symlink_metadata(archive)
                        .map_err(|_| "archive_unavailable")?
                        .len(),
                )
                .ok_or("archive_budget_exceeded")?;
        }
        refs.push((id.clone(), p));
    }
    if aggregate > 256 * 1024 * 1024
        || store::staged_bytes()?.saturating_add(aggregate) > 512 * 1024 * 1024
    {
        return Err("archive_budget_exceeded".into());
    }
    let id = format!(
        "mt-{}",
        fs::read_to_string("/proc/sys/kernel/random/uuid")
            .map_err(|_| "random_id_unavailable")?
            .trim()
    );
    if !reference_id(&id) {
        return Err("random_id_invalid".into());
    }
    let dir = Path::new(ROOT).join("runs").join(&id);
    store::directory(&dir)?;
    let mut targets = Vec::new();
    let mut archives = Vec::<Archive>::new();
    let mut done = Vec::<usize>::new();
    for (i, (_, p)) in refs.iter().enumerate() {
        if done.contains(&i) {
            continue;
        }
        let prepared = package::prepare_reference(p, &dir).map_err(|e| e.to_string())?;
        let name = if plan.manager.kind == MaintenanceManager::Dpkg {
            format!("package-{i}.deb")
        } else {
            format!("package-{i}.pkg.tar")
        };
        let digest = prepared
            .artifact_digests()
            .get("archive")
            .ok_or("archive_digest_missing")?
            .clone();
        // Distinct independently selected trust inputs may authenticate the same
        // archive. Verify every selection, but invoke the updater once per blob.
        if !archives.iter().any(|a| a.sha256 == digest) {
            prepared
                .retain_archive(&dir.join(&name))
                .map_err(|e| e.to_string())?;
            archives.push(Archive {
                name,
                sha256: digest.clone(),
                signature_sha256: prepared.artifact_digests().get("signature").cloned(),
            });
        }
        for (j, (reference, q)) in refs.iter().enumerate().skip(i) {
            if p.source != q.source
                || p.package != q.package
                || p.version != q.version
                || p.architecture != q.architecture
            {
                continue;
            }
            let m = prepared.member(&q.target).map_err(|e| e.to_string())?;
            targets.push(MaintenanceTarget {
                path: FilePath::from_unix_bytes(q.target.as_os_str().as_encoded_bytes().to_vec())
                    .map_err(|_| "target_path_invalid")?,
                reference: PackageReferenceChoice {
                    id: reference.clone(),
                    package: q.package.clone(),
                    version: q.version.clone(),
                    architecture: q.architecture.clone(),
                },
                archive_sha256: digest.clone(),
                signers: prepared.verified_signers().to_vec(),
                expected_sha256: m.expected_sha256,
                expected: PackageMemberMetadata {
                    bytes: m.bytes,
                    mode: m.mode,
                    uid: m.uid,
                    gid: m.gid,
                },
            });
            done.push(j);
        }
    }
    let spec = WorkerSpec {
        schema_version: 1,
        manager: pin.clone(),
        cgroup_path: plan.cgroup_path.clone(),
        cgroup_id: cgroup.to_string(),
        archives,
    };
    save(&dir.join("prepared.json"), &spec)?;
    let gate = dir.join("gate");
    let listener = UnixListener::bind(&gate).map_err(|_| "approval_gate_unavailable")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "approval_gate_unavailable")?;
    let mut command = Command::new("/proc/self/exe");
    // The private helper receives the held image through stdout; it duplicates
    // that descriptor, then assigns updater stdout to stderr before exec. This
    // uses standard owned descriptors without any pre_exec/unsafe Rust code.
    command.args(["maintenance", "worker", "--id", &id]).stdout(
        manager
            .try_clone()
            .map_err(|_| "updater_descriptor_duplication_failed")?,
    );
    let mut child = HeldWorker {
        child: command.spawn().map_err(|_| "held_worker_start_failed")?,
        released: false,
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut connection = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                if child
                    .child
                    .try_wait()
                    .map_err(|_| "worker_wait_failed")?
                    .is_some()
                {
                    return Err("worker_refused_before_approval".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => return Err("held_worker_handshake_timeout".into()),
        }
    };
    worker::peer(&connection, child.child.id())?;
    connection
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| "gate_timeout_failed")?;
    let mut ready = [0];
    connection
        .read_exact(&mut ready)
        .map_err(|_| "worker_not_ready")?;
    if ready != [b'R'] {
        return Err("worker_not_ready".into());
    }
    let actor = observe::actor(socket, child.child.id())?;
    let ns = namespaces(child.child.id())?;
    if ns != namespaces(std::process::id())?
        || fs::metadata(&plan.cgroup_path)
            .map_err(|_| "selected_cgroup_unavailable")?
            .ino()
            != cgroup
    {
        return Err("worker_source_domain_changed".into());
    }
    let before = observe::stamp(&crate::client::query_status(socket)?);
    if !before.healthy || before.agent_pid != status.pid {
        return Err("source_changed_before_approval".into());
    }
    let approved = mono()?;
    let wall = now();
    let mut record = MaintenanceTransaction {
        schema_version: 1,
        id: id.clone(),
        plan_id: plan_id.into(),
        plan_sha256: hash(&raw),
        machine_id_sha256: Some(
            package::protected_sha256(Path::new("/etc/machine-id")).map_err(|e| e.to_string())?,
        ),
        approver: MaintenanceApprover {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            pid: std::process::id(),
        },
        manager: pin,
        actor,
        namespaces: ns,
        cgroup_id: cgroup,
        approved_unix_ms: wall,
        finished_unix_ms: wall,
        approved_monotonic_ns: approved,
        finished_monotonic_ns: approved,
        maximum_seconds: plan.maximum_seconds,
        outcome: MaintenanceOutcome::Interrupted,
        exit_status: None,
        execution: None,
        exit: None,
        before: before.clone(),
        after: before,
        scan_limited: false,
        source_unavailable: true,
        additional_exec_observed: false,
        checks: targets
            .iter()
            .map(|_| MaintenanceFileCheck {
                sha256: None,
                object: None,
                unavailable: Some("not_checked".into()),
            })
            .collect(),
        targets,
        observations: vec![],
        findings: vec![],
    };
    if !record.validate() {
        return Err("approval_evidence_invalid".into());
    }
    save(&dir.join("approval.json"), &record)?;
    // Releasing is intentionally irreversible. Any later observer error leaves
    // the approval pending; the updater is never killed by this evidence tool.
    child.released = true;
    connection
        .write_all(b"G")
        .map_err(|_| "approval_delivery_unconfirmed; inspect pending transaction")?;
    let exit = child
        .child
        .wait()
        .map_err(|_| "updater_wait_failed; transaction remains pending")?;
    record.exit_status = exit.code();
    record.outcome = if exit.success() {
        MaintenanceOutcome::Completed
    } else {
        MaintenanceOutcome::Failed
    };
    observe::finish(socket, &mut record);
    record.finished_monotonic_ns = mono()?;
    record.finished_unix_ms = now();
    store::finish(&dir, &mut record)?;
    let _ = fs::remove_file(&gate);
    store::print(&record, json);
    if !exit.success() {
        return Err("Updater failed; immutable transaction retained. No retry or prevention change was performed.".into());
    }
    Ok(())
}
