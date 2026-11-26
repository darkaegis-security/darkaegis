//! Presentation identity for repeated notifications, never package authenticity.
use crate::*;

/// Fixed observation bucket; arrival/export delays do not extend a group.
pub const FILE_ALERT_ACTIVITY_WINDOW_MS: u64 = 300_000;
/// Maximum original findings in a repeat group.
pub const FILE_ALERT_ACTIVITY_MAX_MEMBERS: usize = 64;

/// Local listing hints derived from full retained context, never checkpointed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileAlertActivityHint {
    /// SHA-256 of the versioned execution/target presentation identity.
    pub repeat_scope: String,
    /// SHA-256 of the execution/window identity, allowing related-target links.
    pub execution_scope: String,
}
impl FileAlertActivityHint {
    /// Refuse malformed hints before using them as presentation keys.
    pub fn valid(&self) -> bool {
        [&self.repeat_scope, &self.execution_scope]
            .into_iter()
            .all(|v| {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    }
}

/// Canonical serialization input for an observed execution's file activity.
/// Consumers hash this serialized value; no operation-time authority follows.
#[derive(Serialize)]
pub struct FileAlertExecutionScope<'a> {
    version: u8,
    boot: &'a str,
    process: ProcessIdentity,
    execution: &'a str,
    execution_user: &'a UserIdentity,
    window: u64,
}
/// Canonical serialization input for a repeat key; path bytes are lossless.
#[derive(Serialize)]
pub struct FileAlertRepeatScope<'a> {
    version: u8,
    execution: FileAlertExecutionScope<'a>,
    class: &'static str,
    severity: AlertSeverity,
    path: &'a FilePath,
    device: &'a str,
    inode: &'a str,
}

/// File-change rules eligible for same-target presentation and their original operations.
pub fn file_change_rule(rule: &str) -> Option<(&'static str, &'static [FileOperation])> {
    use FileOperation::{ContentModified, Created, Renamed};
    Some(match rule {
        "DA-PERSIST-SYSTEMD-SERVICE-CREATED" => ("systemd_file_change", &[Created]),
        "DA-PERSIST-SYSTEMD-SERVICE-WRITE" => ("systemd_file_change", &[ContentModified]),
        "DA-PERSIST-SYSTEMD-SERVICE-RENAME" => ("systemd_file_change", &[Renamed]),
        "DA-PERSIST-CRON-WRITE" => ("cron_file_change", &[ContentModified, Created]),
        "DA-PERSIST-CRON-RENAME" => ("cron_file_change", &[Renamed]),
        "DA-PERSIST-SSH-AUTHORIZED-KEYS-WRITE" => {
            ("authorized_keys_change", &[ContentModified, Created])
        }
        "DA-PERSIST-AUTHORIZED-KEYS-RENAME" => ("authorized_keys_change", &[Renamed]),
        _ => return None,
    })
}

/// Conservative presentation scope from a validated retained finding.
/// Missing or historical identity refuses grouping instead of guessing.
pub fn file_alert_activity_scope(
    alert: &SecurityAlert,
) -> Option<(FileAlertRepeatScope<'_>, FileAlertExecutionScope<'_>)> {
    if alert.test || alert.validate().is_err() {
        return None;
    }
    let context = alert.file_context.as_ref()?;
    if context.process.generation_domain != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
        || context
            .process
            .start_time_monotonic_ns
            .is_none_or(|v| v == 0)
        || !valid_boot_session_id(&context.boot_session_id)
        || !matches!(
            context.path,
            FilePath::UnixBytes {
                kind: FilePathKind::Absolute,
                ..
            }
        )
    {
        return None;
    }
    let (class, operations) = file_change_rule(&alert.rule_id)?;
    if !operations.contains(&context.operation) {
        return None;
    }
    let actor = context.observed_execution.as_ref()?;
    if actor.process != context.process
        || actor.timestamp.observed_unix_ns / 1_000_000 > alert.timestamp_unix_ms
        || source_event_boot_session_id(&actor.event_id) != Some(context.boot_session_id.as_str())
        || source_event_boot_session_id(&context.trigger_event_id)
            != Some(context.boot_session_id.as_str())
    {
        return None;
    }
    let device = context.device_id.as_deref()?;
    let inode = context.inode.as_deref()?;
    // Zero inode is an unavailable object identity, not a shared file.
    if inode == "0" {
        return None;
    }
    let execution = || FileAlertExecutionScope {
        version: 1,
        boot: &context.boot_session_id,
        process: context.process,
        execution: &actor.event_id,
        execution_user: &actor.execution_user,
        window: alert.timestamp_unix_ms / FILE_ALERT_ACTIVITY_WINDOW_MS,
    };
    Some((
        FileAlertRepeatScope {
            version: 1,
            execution: execution(),
            class,
            severity: alert.severity,
            path: &context.path,
            device,
            inode,
        },
        execution(),
    ))
}
