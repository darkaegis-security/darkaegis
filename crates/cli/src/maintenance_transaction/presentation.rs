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
    let stamp = signature(&root);
    if stamp == c.stamp {
        return c.rows.clone();
    }
    c.stamp = stamp;
    if c.stamp.is_none() {
        c.rows = Arc::new(HashMap::new());
        return c.rows.clone();
    }
    c.rows = Arc::new(read(&root).unwrap_or_default());
    c.rows.clone()
}
fn signature(root: &Path) -> Option<String> {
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
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.len() > MAX_RECORD as u64 {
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
                },
            );
        }
    }
    for key in collisions {
        rows.remove(&key);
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
