//! Exact interpreter evidence admission. A qualified input never authorizes a write/stop alone.
use darkaegis_events::*;

/// Match only canonical proof for this verified actor/image/epoch before an actual cross-process write.
pub(super) fn qualifies(
    exec: &ProcessExecEvent,
    image: &ExecutableImageEvent,
    proof: &InterpreterActivityEvent,
    write: &ProcessAccessEvent,
) -> bool {
    if Event::InterpreterActivity(proof.clone())
        .validate()
        .is_err()
        || Event::ProcessExec(exec.clone()).validate().is_err()
        || Event::ExecutableImage(image.clone()).validate().is_err()
        || Event::ProcessAccess(write.clone()).validate().is_err()
        || exec.process != proof.process
        || exec.process != image.process
        || exec.process != write.actor
        || exec.host.boot_session_id != proof.host.boot_session_id
        || exec.host.boot_session_id != image.host.boot_session_id
        || exec.host.boot_session_id != write.host.boot_session_id
        || exec.event_id != proof.exec_event_id
        || write.actor.pid == write.target.pid
        || write.operation != ProcessAccessOperation::Write
        || !matches!(&write.platform,Some(ProcessAccessPlatformMetadata::Linux(m)) if m.write_confirmed)
        || proof
            .timestamp
            .source_monotonic_ns
            .zip(write.timestamp.source_monotonic_ns)
            .is_none_or(|(input, operation)| input >= operation)
    {
        return false;
    }
    let Some(ProcessPlatformMetadata::Linux(metadata)) = &exec.platform else {
        return false;
    };
    let Some(kernel) = metadata.kernel_exec_proof else {
        return false;
    };
    let Some(ExecutableImagePlatformMetadata::Linux(installed)) = &image.platform else {
        return false;
    };
    let Some(object) = kernel.main_executable_file else {
        return false;
    };
    kernel.self_exec_id == proof.execution_epoch
        && Some(kernel.task_start_monotonic_ns) == exec.process.start_time_monotonic_ns
        && object.device_major == proof.interpreter.device_major
        && object.device_minor == proof.interpreter.device_minor
        && object.inode == proof.interpreter.inode
        && u64::from(proof.interpreter.device_major) == nix::sys::stat::major(installed.device_id)
        && u64::from(proof.interpreter.device_minor) == nix::sys::stat::minor(installed.device_id)
        && proof.interpreter.inode == installed.inode
}

pub(super) fn step(proof: &InterpreterActivityEvent) -> AlertEvidenceStepKind {
    match proof.evidence {
        InterpreterEvidence::KernelScriptLaunch { .. } => AlertEvidenceStepKind::InterpreterLaunch,
        InterpreterEvidence::InputRead { .. } => AlertEvidenceStepKind::InterpreterInputRead,
    }
}

pub(super) fn description(proof: &InterpreterActivityEvent) -> &'static str {
    match proof.evidence {
        InterpreterEvidence::KernelScriptLaunch { .. } => {
            "Kernel script handoff and successful interpreter installation were confirmed; this does not establish executed statements or malicious input."
        }
        InterpreterEvidence::InputRead { .. } => {
            "The pinned runtime positively read its qualified direct file operand; this does not establish executed statements, immutable input bytes or malicious input."
        }
    }
}
