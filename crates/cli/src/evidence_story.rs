//! Presentation of detector-authored citations, never reconstructed from IDs.

use darkaegis_events::{
    AlertEvidenceStepKind as Kind, AlertEvidenceStepRelation as Relation, SecurityAlert,
};

pub(crate) fn step_number(alert: &SecurityAlert, event_id: &str) -> Option<usize> {
    alert
        .evidence_steps
        .iter()
        .position(|step| step.event_id == event_id)
        .map(|index| index + 1)
}

pub(crate) fn step_description(
    alert: &SecurityAlert,
    event_id: &str,
) -> Option<(&'static str, &'static str)> {
    let step = alert
        .evidence_steps
        .iter()
        .find(|step| step.event_id == event_id)?;
    Some((kind_label(step.kind), relation_label(step.relation)))
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::DiagnosticTest => "Administrator requested a diagnostic alert",
        Kind::DownloaderProcessExecuted => "Downloader-labeled process executed",
        Kind::OutboundConnection => "Outbound connection recorded",
        Kind::FileWritePermission => "File write permission checked",
        Kind::FileWritten => "Process wrote a regular file",
        Kind::FileExecuted => "The matched file path was executed",
        Kind::ExecutableMemoryOperation => "Executable-memory operation recorded",
        Kind::FatalProcessFault => {
            "Same process generation terminated through a selected fatal fault"
        }
        Kind::CrossProcessAccess => "Cross-process access recorded",
        Kind::PrivilegeTransition => "Credential transition recorded",
        Kind::InterpreterLaunch => "Kernel interpreter launch confirmed",
        Kind::InterpreterInputRead => "Qualified interpreter input read",
        Kind::ExecutableImagePosture => "Executable-image posture recorded",
        Kind::PersistenceFileWrite => "Persistence-capable file write recorded",
        Kind::FileSizeChanged => "File size changed",
        Kind::FileEntryRemoved => "File entry removed",
        Kind::FileEntryRenamed => "File entry renamed into a persistence path",
        Kind::ParentProcessExecuted => "Exact parent process executed",
        Kind::ShellExecuted => "Child shell executed",
        Kind::TemporaryPathExecuted => "File executed from a temporary path",
    }
}

fn relation_label(relation: Relation) -> &'static str {
    match relation {
        Relation::Trigger => "trigger",
        Relation::Correlated => "correlated",
        Relation::ContextOnly => "context only",
    }
}

pub(crate) fn lines(alert: &SecurityAlert) -> Vec<String> {
    let mut context_lines = file_context_lines(alert);
    if alert.evidence_steps.is_empty() {
        context_lines.extend([
            "Typed evidence steps were not retained for this alert; consult the rule rationale and cited IDs.".to_owned(),
            "Source-event bodies are not available from the alert record.".to_owned(),
        ]);
        return context_lines;
    }
    let mut result = context_lines;
    if alert.rule_id == "DA-WORKLOAD-NETWORK-WRITE-EXECUTION" {
        result.push("Verified service ancestry and matching file identity link this behavior to an earlier image-policy deviation. Remote file origin is not established. Audit permitted execution.".into());
    }
    result.push("Rule-matched evidence (detector order, not a complete timeline):".to_owned());
    for (index, step) in alert
        .evidence_steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.relation != Relation::ContextOnly)
    {
        let label = kind_label(step.kind);
        let relation = relation_label(step.relation);
        result.push(format!("#{:02} {} [{}]", index + 1, label, relation));
    }
    let context = alert
        .evidence_steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.relation == Relation::ContextOnly)
        .collect::<Vec<_>>();
    if !context.is_empty() {
        result.push("Additional context (not a rule trigger or ordered timeline):".to_owned());
        for (index, step) in context {
            let label = match step.kind {
                Kind::OutboundConnection => "Outbound connection recorded",
                Kind::CrossProcessAccess => "Cross-process access recorded",
                Kind::PrivilegeTransition => "Credential transition recorded",
                Kind::ExecutableImagePosture => "Executable-image posture recorded",
                Kind::PersistenceFileWrite => "Persistence-capable file write recorded",
                Kind::FileSizeChanged => "File size changed",
                Kind::FileEntryRemoved => "File entry removed",
                Kind::FileEntryRenamed => "File entry renamed into a persistence path",
                _ => kind_label(step.kind),
            };
            result.push(format!("#{:02} {label} [context only]", index + 1));
        }
    }
    if alert
        .evidence_steps
        .iter()
        .any(|step| step.kind == Kind::DownloaderProcessExecuted)
    {
        if !alert
            .evidence_steps
            .iter()
            .any(|step| step.kind == Kind::OutboundConnection)
        {
            result.push(
                "No outbound connection was retained; remote transfer is not established."
                    .to_owned(),
            );
        }
        result.push("The rule links process and byte-exact path metadata, not transferred bytes or file content.".to_owned());
    }
    if alert
        .evidence_steps
        .iter()
        .any(|step| step.kind == Kind::ExecutableMemoryOperation)
    {
        result.push("The memory operation preceded the fault; this does not establish causation or exploitation.".to_owned());
    }
    result.push(
        "Cited source-event bodies and malicious intent are not established by this summary."
            .to_owned(),
    );
    result
}

fn file_context_lines(alert: &SecurityAlert) -> Vec<String> {
    let Some(context) = &alert.file_context else {
        return Vec::new();
    };
    let mut lines = vec![
        format!("Affected file: {}", context.path.escaped_display()),
        format!("File operation: {:?}", context.operation),
    ];
    let describe = |e: &darkaegis_events::AlertObservedExecution| {
        format!(
            "{} (PID {}) · UID {} · GID {} at execution{}",
            e.command,
            e.process.pid,
            e.execution_user.user_id,
            e.execution_user
                .primary_group_id
                .as_deref()
                .unwrap_or("unavailable"),
            e.image
                .as_ref()
                .map(|i| format!(" · {}", i.path.escaped_display()))
                .unwrap_or_default()
        )
    };
    match &context.observed_execution {
        Some(actor) => lines.push(format!("Observed execution: {}", describe(actor))),
        None => lines.push("Observed execution: unavailable".into()),
    }
    for ancestor in &context.ancestry {
        lines.push(format!("  Parent execution: {}", describe(ancestor)));
    }
    lines.push(format!("Ancestry boundary: {:?}", context.ancestry_status));
    lines.push(if context.schema_version==2 {"Rename completed; execution snapshot and operation credentials are separate. Package transaction unverified."}else{"Operation-time executable and credentials unverified; package transaction not established."}.into());
    lines
}
