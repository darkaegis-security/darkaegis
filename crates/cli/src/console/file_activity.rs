//! Page-scoped repeat presentation. Original rows and navigation cursors survive.
use darkaegis_protocol::RecentAlertSummary;
use std::collections::BTreeMap;

pub(super) struct Repeat<'a> {
    pub primary: &'a RecentAlertSummary,
    pub members: Vec<&'a RecentAlertSummary>,
    pub maintenance: Option<String>,
}
fn key(row: &RecentAlertSummary) -> Option<String> {
    if row.test
        || row.process_generation_domain
            != darkaegis_events::ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        || row.process_start_monotonic_ns.is_none_or(|v| v == 0)
        || row.process_pid == 0
    {
        return None;
    }
    let hint = row.file_activity.as_ref().filter(|h| h.valid())?;
    let boot = darkaegis_events::source_event_boot_session_id(&row.source_event_id)?;
    let (class, _) = darkaegis_events::file_change_rule(&row.rule_id)?;
    Some(format!(
        "{}/{}/{}/{}/{}/{}/{}/{}",
        hint.repeat_scope,
        boot,
        row.process_generation_domain.as_str(),
        row.process_pid,
        row.process_start_monotonic_ns?,
        row.severity,
        class,
        row.timestamp_unix_ms / darkaegis_events::FILE_ALERT_ACTIVITY_WINDOW_MS
    ))
}
pub(super) fn repeats(rows: &[RecentAlertSummary]) -> Vec<Repeat<'_>> {
    let mut scopes = BTreeMap::<String, Vec<&RecentAlertSummary>>::new();
    #[cfg(target_os = "linux")]
    let book = crate::maintenance_transaction::presentation::annotations();
    let mut maintenance = BTreeMap::<String, String>::new();
    for row in rows {
        #[cfg(target_os = "linux")]
        if let Some(a) = book.get(&row.alert_id).filter(|a| a.matches(row)) {
            let key = format!("maintenance/{}", a.transaction);
            maintenance.insert(key.clone(), a.label.clone());
            scopes.entry(key).or_default().push(row);
            continue;
        }
        if let Some(key) = key(row) {
            scopes.entry(key).or_default().push(row);
        }
    }
    let mut result = Vec::new();
    for (key, mut members) in scopes {
        members.sort_by(|a, b| {
            (a.timestamp_unix_ms, &a.alert_id).cmp(&(b.timestamp_unix_ms, &b.alert_id))
        });
        let package = maintenance.contains_key(&key);
        let size = if package {
            members.len()
        } else {
            darkaegis_events::FILE_ALERT_ACTIVITY_MAX_MEMBERS
        };
        for chunk in members.chunks(size) {
            if chunk.len() < 2 && !package {
                continue;
            }
            let rank = |s| match s {
                darkaegis_events::AlertSeverity::Critical => 5,
                darkaegis_events::AlertSeverity::High => 4,
                darkaegis_events::AlertSeverity::Medium => 3,
                darkaegis_events::AlertSeverity::Low => 2,
                darkaegis_events::AlertSeverity::Informational => 1,
            };
            let Some(primary) = chunk.iter().max_by(|a, b| {
                rank(a.severity)
                    .cmp(&rank(b.severity))
                    .then_with(|| a.risk_score.cmp(&b.risk_score))
                    .then_with(|| b.timestamp_unix_ms.cmp(&a.timestamp_unix_ms))
                    .then_with(|| b.alert_id.cmp(&a.alert_id))
            }) else {
                continue;
            };
            let primary = *primary;
            result.push(Repeat {
                primary,
                members: chunk.to_vec(),
                maintenance: maintenance.get(&key).cloned(),
            });
        }
    }
    result
}
pub(super) fn visible_rows(rows: &[RecentAlertSummary], grouped: bool) -> Vec<RecentAlertSummary> {
    if !grouped {
        return rows.to_vec();
    }
    let groups = repeats(rows);
    let mut hidden = std::collections::HashSet::new();
    for group in groups {
        for member in group.members {
            if member.alert_id != group.primary.alert_id {
                hidden.insert(member.alert_id.as_str());
            }
        }
    }
    rows.iter()
        .filter(|row| !hidden.contains(row.alert_id.as_str()))
        .cloned()
        .collect()
}
