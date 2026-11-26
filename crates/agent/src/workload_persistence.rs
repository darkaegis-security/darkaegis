//! Exact mutation-to-execution/image admission. No path or UID grants trust.
use darkaegis_events::*;
pub(super) fn qualifies(
    exec: &ProcessExecEvent,
    image: &ExecutableImageEvent,
    mutation: &FileMutationEvent,
) -> bool {
    if Event::FileMutation(mutation.clone()).validate().is_err()
        || Event::ProcessExec(exec.clone()).validate().is_err()
        || Event::ExecutableImage(image.clone()).validate().is_err()
        || mutation.process != exec.process
        || mutation.process != image.process
        || mutation.host != exec.host
        || mutation.host != image.host
        || mutation.exec_event_id() != Some(exec.event_id.as_str())
        || !mutation.mutation.response_operation_qualified()
        || image.timestamp.source_monotonic_ns != exec.timestamp.source_monotonic_ns
        || exec
            .timestamp
            .source_monotonic_ns
            .is_none_or(|t| t >= mutation.entry_monotonic_ns)
    {
        return false;
    }
    let Some(ProcessPlatformMetadata::Linux(meta)) = &exec.platform else {
        return false;
    };
    let Some(proof) = meta.kernel_exec_proof else {
        return false;
    };
    let Some(main) = proof.main_executable_file else {
        return false;
    };
    let Some(ExecutableImagePlatformMetadata::Linux(installed)) = &image.platform else {
        return false;
    };
    proof.task_start_monotonic_ns == mutation.process.start_time_monotonic_ns.unwrap_or(0)
        && proof.self_exec_id == mutation.execution_epoch
        && meta.cgroup_id == Some(mutation.cgroup_id)
        && main.device_major == mutation.executable_file.device_major
        && main.device_minor == mutation.executable_file.device_minor
        && main.inode == mutation.executable_file.inode
        && nix::sys::stat::major(installed.device_id) == u64::from(main.device_major)
        && nix::sys::stat::minor(installed.device_id) == u64::from(main.device_minor)
        && installed.inode == main.inode
}
