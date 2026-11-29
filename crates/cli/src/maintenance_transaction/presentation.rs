//! Small protected-record cache; no live crypto/history reads in console render.
use super::*;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Clone)]
pub(crate) struct Annotation {
    pub(crate) transaction: String,
    pub(crate) label: String,
    pub(crate) finding: MaintenanceFinding,
    pub(crate) role: MaintenanceMemberRole,
    pub(crate) package_file: Option<String>,
    pub(crate) earliest_ms: u64,
}
impl Annotation {
    pub(crate) fn matches(&self, row: &RecentAlertSummary) -> bool {
        let f = &self.finding;
        !row.test
            && f.alert_id == row.alert_id
            && f.event_id == row.source_event_id
            && f.timestamp_unix_ms == row.timestamp_unix_ms
            && f.rule_id == row.rule_id
            && f.severity == row.severity
            && f.process.pid == row.process_pid
            && f.process.start_time_monotonic_ns == row.process_start_monotonic_ns
            && f.process.generation_domain == row.process_generation_domain
    }
}
struct Cache {
    checked: Instant,
    stamp: Option<String>,
    rows: Arc<HashMap<String, Annotation>>,
}
pub(crate) fn annotations() -> Arc<HashMap<String, Annotation>> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        Mutex::new(Cache {
            checked: Instant::now() - Duration::from_secs(2),
            stamp: None,
            rows: Arc::new(HashMap::new()),
        })
    });
    let Ok(mut c) = cache.lock() else {
        return Arc::new(HashMap::new());
    };
    if c.checked.elapsed() < Duration::from_secs(1) {
        return c.rows.clone();
    }
    c.checked = Instant::now();
    let root = Path::new(ROOT).join("records");
    let apt = Path::new("/var/lib/darkaegis/apt-review");
    let old = signature(&root, MAX_RECORD);
    let new = signature(apt, package::APT_RECEIPT_BYTES);
    let stamp = (old.is_some() || new.is_some()).then(|| format!("{old:?}/{new:?}"));
    if stamp == c.stamp {
        return c.rows.clone();
    }
    c.stamp = stamp;
    if c.stamp.is_none() {
        c.rows = Arc::new(HashMap::new());
        return c.rows.clone();
    }
    let mut rows = if old.is_some() {
        read(&root).unwrap_or_default()
    } else {
        HashMap::new()
    };
    if new.is_some() {
        let observed = read_apt(apt).unwrap_or_default();
        for (id, row) in observed {
            // Explicit approval remains distinguishable from ordinary APT evidence.
            rows.entry(id).or_insert(row);
        }
    }
    c.rows = Arc::new(rows);
    c.rows.clone()
}
fn signature(root: &Path, max_bytes: usize) -> Option<String> {
    let m = fs::symlink_metadata(root).ok()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return None;
    }
    let mut stamps = vec![];
    for entry in fs::read_dir(root).ok()? {
        if stamps.len() >= 32 {
            return None;
        }
        let e = entry.ok()?;
        let m = fs::symlink_metadata(e.path()).ok()?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.len() > max_bytes as u64 {
            return None;
        }
        stamps.push((
            e.file_name(),
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ));
    }
    stamps.sort();
    Some(hash(format!("{stamps:?}").as_bytes()))
}
fn read(root: &Path) -> Result<HashMap<String, Annotation>, String> {
    package::protected_directory(root).map_err(|e| e.to_string())?;
    let machine =
        package::protected_sha256(Path::new("/etc/machine-id")).map_err(|e| e.to_string())?;
    let mut rows = HashMap::new();
    let mut collisions = std::collections::HashSet::new();
    let mut count = 0;
    for entry in fs::read_dir(root).map_err(|_| "maintenance_presentation_unavailable")? {
        count += 1;
        if count > 32 {
            return Err("maintenance_presentation_bound".into());
        }
        let e = entry.map_err(|_| "maintenance_presentation_unavailable")?;
        let Ok(r) = read_json::<MaintenanceTransaction>(&e.path()) else {
            continue;
        };
        if !r.validate()
            || r.machine_id_sha256.as_deref() != Some(&machine)
            || e.file_name() != format!("{}.json", r.id).as_str()
        {
            continue;
        }
        let assessment = r.assess();
        if assessment.boundary.is_some() {
            continue;
        }
        let packages = r
            .targets
            .iter()
            .map(|t| format!("{} {}", t.reference.package, t.reference.version))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        for member in assessment.members {
            let Some(finding) = r.findings.iter().find(|f| f.alert_id == member.alert_id) else {
                continue;
            };
            let key = finding.alert_id.clone();
            if rows.contains_key(&key) {
                collisions.insert(key.clone());
                continue;
            }
            rows.insert(
                key,
                Annotation {
                    transaction: r.id.clone(),
                    label: format!("Approved maintenance · {packages}"),
                    finding: finding.clone(),
                    role: member.role,
                    package_file: None,
                    earliest_ms: 0,
                },
            );
        }
    }
    for key in collisions {
        rows.remove(&key);
    }
    Ok(rows)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AptReceipt {
    schema_version: u8,
    id: String,
    machine_id_sha256: String,
    rows: Vec<AptMember>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AptMember {
    finding: MaintenanceFinding,
    role: MaintenanceMemberRole,
    package: String,
    version: String,
    architecture: String,
    target: String,
    archive_sha256: String,
    #[serde(default)]
    anchor_event_id: Option<String>,
    #[serde(default)]
    member_sha256: Option<String>,
}

fn read_apt(root: &Path) -> Result<HashMap<String, Annotation>, String> {
    package::protected_directory(root).map_err(|e| e.to_string())?;
    let host =
        package::protected_sha256(Path::new("/etc/machine-id")).map_err(|e| e.to_string())?;
    let mut rows = HashMap::new();
    let mut duplicates = std::collections::HashSet::new();
    for entry in fs::read_dir(root).map_err(|e| e.to_string())?.take(32) {
        let path = entry.map_err(|e| e.to_string())?.path();
        let Ok(bytes) = package::read_apt_receipt(&path) else {
            continue;
        };
        let Ok(r) = serde_json::from_slice::<AptReceipt>(&bytes) else {
            continue;
        };
        if r.schema_version != 1
            || r.machine_id_sha256 != host
            || r.id.len() != 32
            || !r.id.bytes().all(|b| b.is_ascii_hexdigit())
            || r.rows.is_empty()
            || r.rows.len() > 4096
            || path.file_name() != Some(std::ffi::OsStr::new(&format!("{}.json", r.id)))
        {
            continue;
        }
        let packages: std::collections::BTreeSet<_> =
            r.rows.iter().map(|m| m.package.as_str()).collect();
        let label = format!(
            "Package maintenance · {}",
            packages.into_iter().collect::<Vec<_>>().join(", ")
        );
        let earliest_ms = r
            .rows
            .iter()
            .map(|m| m.finding.timestamp_unix_ms)
            .min()
            .unwrap_or(0);
        for m in r.rows {
            if !Path::new(&m.target).is_absolute()
                || m.target.chars().any(char::is_control)
                || m.anchor_event_id
                    .as_ref()
                    .is_some_and(|id| !id.starts_with("mutation:"))
                || m.member_sha256
                    .as_ref()
                    .is_some_and(|s| s.len() != 64 || !s.bytes().all(|v| v.is_ascii_hexdigit()))
                || m.archive_sha256.len() != 64
                || !m.archive_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let id = m.finding.alert_id.clone();
            let annotation = Annotation {
                transaction: r.id.clone(),
                label: label.clone(),
                earliest_ms,
                package_file: Some(format!(
                    "{} {} ({}) · {}",
                    m.package, m.version, m.architecture, m.target
                )),
                finding: m.finding,
                role: m.role,
            };
            if rows.insert(id.clone(), annotation).is_some() {
                duplicates.insert(id);
            }
        }
    }
    for id in duplicates {
        rows.remove(&id);
    }
    Ok(rows)
}

pub(crate) fn detail_lines(alert: &darkaegis_events::SecurityAlert) -> Vec<String> {
    let book = annotations();
    let Some(a) = book
        .get(&alert.alert_id)
        .filter(|a| a.finding.matches(alert))
    else {
        return vec![];
    };
    if let Some(file) = &a.package_file {
        return vec![a.label.clone(), file.clone(), format!("APT transaction {}", a.transaction),
            "The installed file matched the authenticated package. Individual alerts and their severities are retained.".into()];
    }
    vec![
        a.label.clone(),
        format!(
            "Transaction {} · {}",
            a.transaction,
            match a.role {
                MaintenanceMemberRole::ApprovedObservation => "completed selected mutation",
                MaintenanceMemberRole::RelatedNotification =>
                    "related notification; no operation-time proof",
            }
        ),
        MAINTENANCE_LIMIT.into(),
    ]
}
