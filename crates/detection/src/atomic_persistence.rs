//! Selected completed rename observations. Never updater trust or response authority.
use super::*;
use darkaegis_events::{FileMutationEvent, FileMutationOperation};

pub(super) fn evaluate(
    event: &FileMutationEvent,
    executable: Option<&str>,
) -> Vec<DetectionFinding> {
    if Event::FileMutation(event.clone()).validate().is_err() {
        return vec![];
    }
    let FileMutationOperation::Rename { previous, .. } = &event.mutation else {
        return vec![];
    };
    let FilePath::UnixBytes { value: path, .. } = &event.path else {
        return vec![];
    };
    let FilePath::UnixBytes {
        value: old_name, ..
    } = &previous.name
    else {
        return vec![];
    };
    if previous.directory == event.directory
        && path.rsplit(|b| *b == b'/').next() == Some(old_name.as_slice())
    {
        return vec![];
    }
    let (id, name, severity) = if is_systemd_service_path(path) {
        (
            "DA-PERSIST-SYSTEMD-SERVICE-RENAME",
            "Systemd service-unit rename completed",
            AlertSeverity::High,
        )
    } else if is_cron_path(path) {
        (
            "DA-PERSIST-CRON-RENAME",
            "Cron configuration rename completed",
            AlertSeverity::Medium,
        )
    } else if is_authorized_keys_path(path) {
        (
            "DA-PERSIST-AUTHORIZED-KEYS-RENAME",
            "SSH authorized-keys rename completed",
            AlertSeverity::High,
        )
    } else {
        return vec![];
    };
    vec![DetectionFinding {
        rule_id:id,rule_name:name,
        description:"A selected regular-file rename completed at a persistence-capable destination.",
        behavior_category:BehaviorCategory::Persistence,severity,confidence:AlertConfidence::High,
        process:event.process,process_executable:executable.map(str::to_owned),event_id:event.event_id.clone(),
        supporting_event_ids:vec![event.event_id.clone()],
        evidence_steps:vec![evidence_step(&event.event_id,AlertEvidenceStepKind::FileEntryRenamed,AlertEvidenceStepRelation::Trigger)],
        source_process_fault:None,timestamp_unix_ms:event.timestamp.observed_unix_ns/1_000_000,
        rationale:"A selected regular-file rename completed at a persistence-capable destination. Changed contents, uninterrupted paths, activation, package authorization and malicious intent are unverified. Same-object hard-link no-ops cannot be distinguished by this record. No earlier write is inferred; inspect the independently consented original source for paths, execution and operation credentials.".into(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rename() -> FileMutationEvent {
        let Event::FileMutation(mut e) = serde_json::from_str(include_str!(
            "../../events/tests/fixtures/file_mutation.v5.json"
        ))
        .unwrap() else {
            panic!("fixture");
        };
        e.path = FilePath::from_unix_bytes(b"/etc/systemd/system/owned.service".to_vec()).unwrap();
        e.selection = FilePath::from_unix_bytes(b"/etc/systemd/system".to_vec()).unwrap();
        e.mutation = FileMutationOperation::Rename {
            flags: 0,
            previous: darkaegis_events::MutationPreviousEntry {
                directory: e.directory,
                name: FilePath::from_unix_bytes(b"arbitrary-stage".to_vec()).unwrap(),
            },
        };
        e
    }
    #[test]
    fn completed_rename_finding_preserves_original_source_and_never_needs_a_close_write() {
        let e = rename();
        let r = evaluate(&e, None);
        assert_eq!(r.len(), 1);
        let f = &r[0];
        assert_eq!(f.event_id, e.event_id);
        assert_eq!(f.process, e.process);
        assert_eq!(
            f.evidence_steps[0].kind,
            AlertEvidenceStepKind::FileEntryRenamed
        );
        assert_eq!(f.rule_id, "DA-PERSIST-SYSTEMD-SERVICE-RENAME");
        assert!(f.rationale.contains("No earlier write is inferred"));
    }
    #[test]
    fn write_unknown_path_invalid_source_and_same_entry_do_not_match() {
        let e = rename();
        for case in 0..4 {
            let mut v = e.clone();
            match case {
                0 => v.mutation = FileMutationOperation::Write { bytes_written: 1 },
                1 => {
                    v.path = FilePath::from_unix_bytes(b"/etc/systemd/system/staged-data".to_vec())
                        .unwrap();
                }
                2 => v.process.start_time_monotonic_ns = None,
                _ => {
                    if let FileMutationOperation::Rename { previous, .. } = &mut v.mutation {
                        previous.name =
                            FilePath::from_unix_bytes(b"owned.service".to_vec()).unwrap();
                    }
                }
            };
            assert!(evaluate(&v, Some("dpkg")).is_empty(), "case {case}");
        }
    }
    #[test]
    fn root_updater_name_and_missing_exec_never_exempt_rename() {
        let mut e = rename();
        e.execution = darkaegis_events::MutationExecutionBinding::Unavailable;
        e.completion_credentials.uid = 0;
        e.completion_credentials.effective_uid = 0;
        for name in [None, Some("dpkg"), Some("pacman"), Some("darkaegis-agent")] {
            assert_eq!(evaluate(&e, name).len(), 1);
        }
    }
    #[test]
    fn cron_and_authorized_keys_have_independent_rules() {
        for (target, selection, id) in [
            (
                b"/etc/cron.d/owned".as_slice(),
                b"/etc/cron.d".as_slice(),
                "DA-PERSIST-CRON-RENAME",
            ),
            (
                b"/root/.ssh/authorized_keys".as_slice(),
                b"/root/.ssh".as_slice(),
                "DA-PERSIST-AUTHORIZED-KEYS-RENAME",
            ),
        ] {
            let mut e = rename();
            e.path = FilePath::from_unix_bytes(target.to_vec()).unwrap();
            e.selection = FilePath::from_unix_bytes(selection.to_vec()).unwrap();
            assert_eq!(evaluate(&e, None)[0].rule_id, id);
        }
    }
}
