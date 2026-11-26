//! Conservative resolved-exec join. An opt-in daemon observer feeds it but
//! does not publish a canonical event or model assessment.
//!
//! The combined source delivers one ring in reservation order. A caller of
//! older independent variants must merge them without silently discarding
//! ties, gaps, duplicates, or loss. This module
//! refuses uncertain sequences; it does not create a process-feature snapshot
//! or authorize ML admission.

use std::collections::HashMap;

use darkaegis_events::{
    Event, OperatingSystem, PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION,
    PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION, ProcessExecEvent, ProcessPlatformMetadata,
};

const MAX_PENDING: usize = 65_536;
/// Fixed image record size in the isolated combined ring.
pub const RESOLVED_EXEC_IMAGE_RECORD_BYTES: usize = 56;
/// Fixed target-check record size in the isolated combined ring.
pub const RESOLVED_EXEC_TARGET_RECORD_BYTES: usize = 72;
const LINUX_MODE_TYPE_MASK: u32 = 0o170000;
const LINUX_MODE_REGULAR_FILE: u32 = 0o100000;

const fn regular_inode_mode(mode: u32) -> bool {
    mode & LINUX_MODE_TYPE_MASK == LINUX_MODE_REGULAR_FILE && mode & !0xffff == 0
}

fn wire_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn wire_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// Decode one fixed, native-endian record from the combined isolated ring.
/// The caller must preserve delivery order and account for kernel/read loss.
/// Decoding alone is not an execution or model-admission decision.
pub fn decode_resolved_exec_ring_record(bytes: &[u8]) -> Result<ResolvedExecEvent, &'static str> {
    match bytes.len() {
        RESOLVED_EXEC_IMAGE_RECORD_BYTES => {
            let kind = wire_u32(bytes, 48).ok_or("resolved_exec_wire_invalid")?;
            let errno = wire_u32(bytes, 52).ok_or("resolved_exec_wire_invalid")?;
            if !matches!(kind, 1..=3)
                || (kind == 3 && !(1..=4095).contains(&errno))
                || (kind != 3 && errno != 0)
            {
                return Err("resolved_exec_wire_invalid");
            }
            let timestamp_ns = wire_u64(bytes, 0).ok_or("resolved_exec_wire_invalid")?;
            let task_start_ns = wire_u64(bytes, 8).ok_or("resolved_exec_wire_invalid")?;
            let self_exec_id = wire_u64(bytes, 16).ok_or("resolved_exec_wire_invalid")?;
            let image = ExecFileIdentity {
                inode: wire_u64(bytes, 24).ok_or("resolved_exec_wire_invalid")?,
                device_major: wire_u32(bytes, 40).ok_or("resolved_exec_wire_invalid")?,
                device_minor: wire_u32(bytes, 44).ok_or("resolved_exec_wire_invalid")?,
            };
            let pid = wire_u32(bytes, 32).ok_or("resolved_exec_wire_invalid")?;
            let tid = wire_u32(bytes, 36).ok_or("resolved_exec_wire_invalid")?;
            if timestamp_ns == 0
                || task_start_ns == 0
                || self_exec_id == 0
                || pid == 0
                || tid == 0
                || !image.is_valid()
            {
                return Err("resolved_exec_wire_invalid");
            }
            Ok(match kind {
                1 => ResolvedExecEvent::Entry(ExecEntryEvidence {
                    timestamp_ns,
                    task_start_ns,
                    self_exec_id,
                    old_image: image,
                    pid,
                    tid,
                }),
                2 => ResolvedExecEvent::Success(ExecSuccessEvidence {
                    timestamp_ns,
                    task_start_ns,
                    self_exec_id,
                    new_image: image,
                    pid,
                }),
                3 => ResolvedExecEvent::Failure(ExecFailureEvidence {
                    timestamp_ns,
                    task_start_ns,
                    self_exec_id,
                    old_image: image,
                    pid,
                    tid,
                    result: -i64::from(errno),
                }),
                _ => unreachable!("kind was checked"),
            })
        }
        RESOLVED_EXEC_TARGET_RECORD_BYTES => {
            let old_mode = wire_u32(bytes, 64).ok_or("resolved_exec_wire_invalid")?;
            let target_mode = wire_u32(bytes, 68).ok_or("resolved_exec_wire_invalid")?;
            let old_image = ExecFileIdentity {
                inode: wire_u64(bytes, 24).ok_or("resolved_exec_wire_invalid")?,
                device_major: wire_u32(bytes, 48).ok_or("resolved_exec_wire_invalid")?,
                device_minor: wire_u32(bytes, 52).ok_or("resolved_exec_wire_invalid")?,
            };
            let target = ExecFileIdentity {
                inode: wire_u64(bytes, 32).ok_or("resolved_exec_wire_invalid")?,
                device_major: wire_u32(bytes, 56).ok_or("resolved_exec_wire_invalid")?,
                device_minor: wire_u32(bytes, 60).ok_or("resolved_exec_wire_invalid")?,
            };
            let event = ResolvedTargetEvidence {
                timestamp_ns: wire_u64(bytes, 0).ok_or("resolved_exec_wire_invalid")?,
                task_start_ns: wire_u64(bytes, 8).ok_or("resolved_exec_wire_invalid")?,
                self_exec_id: wire_u64(bytes, 16).ok_or("resolved_exec_wire_invalid")?,
                old_image,
                target,
                old_mode,
                target_mode,
                pid: wire_u32(bytes, 40).ok_or("resolved_exec_wire_invalid")?,
                tid: wire_u32(bytes, 44).ok_or("resolved_exec_wire_invalid")?,
            };
            if event.timestamp_ns == 0
                || event.task_start_ns == 0
                || event.self_exec_id == 0
                || event.pid == 0
                || event.tid == 0
                || !event.old_image.is_valid()
                || !event.target.is_valid()
                || !regular_inode_mode(event.old_mode)
                || !regular_inode_mode(event.target_mode)
            {
                return Err("resolved_exec_wire_invalid");
            }
            Ok(ResolvedExecEvent::Target(event))
        }
        _ => Err("resolved_exec_wire_invalid"),
    }
}

/// Kernel inode/device identity. No filename or file content is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecFileIdentity {
    /// Kernel inode number, zero when unusable.
    pub inode: u64,
    /// Major component of the superblock device ID.
    pub device_major: u32,
    /// Minor component of the superblock device ID.
    pub device_minor: u32,
}

impl ExecFileIdentity {
    const fn is_valid(self) -> bool {
        self.inode != 0
    }
}

/// Syscall entry while the old image is still installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecEntryEvidence {
    /// Kernel monotonic timestamp of syscall entry.
    pub timestamp_ns: u64,
    /// Exact task generation from `task_struct.start_time`.
    pub task_start_ns: u64,
    /// Exec instance before this attempt.
    pub self_exec_id: u64,
    /// Currently installed executable at syscall entry.
    pub old_image: ExecFileIdentity,
    /// Thread-group ID.
    pub pid: u32,
    /// Calling thread ID.
    pub tid: u32,
}

/// Resolved file checked before exec succeeds. A script/interpreter may
/// produce more than one check; this first contract refuses that ambiguity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedTargetEvidence {
    /// Kernel monotonic timestamp of the binary check.
    pub timestamp_ns: u64,
    /// Exact task generation.
    pub task_start_ns: u64,
    /// Exec instance before replacement.
    pub self_exec_id: u64,
    /// Currently installed executable at this check.
    pub old_image: ExecFileIdentity,
    /// Resolved file being checked for execution.
    pub target: ExecFileIdentity,
    /// Old executable inode mode sampled at this binary check.
    pub old_mode: u32,
    /// Checked target inode mode sampled before successful exec.
    pub target_mode: u32,
    /// Thread-group ID.
    pub pid: u32,
    /// Calling thread ID.
    pub tid: u32,
}

/// Independently observed installed image after a successful exec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecSuccessEvidence {
    /// Kernel monotonic timestamp of successful replacement.
    pub timestamp_ns: u64,
    /// Exact task generation.
    pub task_start_ns: u64,
    /// Exec instance after replacement.
    pub self_exec_id: u64,
    /// Newly installed executable.
    pub new_image: ExecFileIdentity,
    /// Thread-group ID.
    pub pid: u32,
}

/// Explicit negative syscall result from a separately sourced syscall-exit
/// record. The isolated probe and opt-in observe-only daemon source emit it;
/// neither publishes it as canonical evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecFailureEvidence {
    /// Kernel monotonic timestamp of negative syscall return.
    pub timestamp_ns: u64,
    /// Exact task generation.
    pub task_start_ns: u64,
    /// Unchanged exec instance after the failed attempt.
    pub self_exec_id: u64,
    /// Still-installed executable.
    pub old_image: ExecFileIdentity,
    /// Thread-group ID.
    pub pid: u32,
    /// Calling thread ID.
    pub tid: u32,
    /// Negative kernel syscall result.
    pub result: i64,
}

/// Exact final process exit, used only to retire the matching generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecExitEvidence {
    /// Exact exiting task generation.
    pub task_start_ns: u64,
    /// Thread-group ID.
    pub pid: u32,
}

/// A monotonic health snapshot for all source rings feeding this join.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResolvedExecHealth {
    /// Cumulative read or attribution failures across contributing hooks.
    pub source_read_failures: u64,
    /// Cumulative losses across contributing rings.
    pub ring_drops: u64,
    /// Cumulative failures to establish source ordering across rings.
    pub merge_order_failures: u64,
}

impl ResolvedExecHealth {
    const fn is_clean(self) -> bool {
        self.source_read_failures == 0 && self.ring_drops == 0 && self.merge_order_failures == 0
    }
}

/// Source records in strictly increasing kernel-monotonic order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedExecEvent {
    /// An old-image syscall entry.
    Entry(ExecEntryEvidence),
    /// One resolved-file binary check.
    Target(ResolvedTargetEvidence),
    /// A successful installed image.
    Success(ExecSuccessEvidence),
    /// An explicit negative syscall result.
    Failure(ExecFailureEvidence),
    /// A final exit for one exact task generation.
    Exit(ExecExitEvidence),
}

/// One selected, unambiguous source sequence. It is not an ML feature vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JoinedResolvedExec {
    /// Pre-replacement syscall entry.
    pub entry: ExecEntryEvidence,
    /// Resolved file checked before success.
    pub target: ResolvedTargetEvidence,
    /// Independently observed successful installed image.
    pub success: ExecSuccessEvidence,
}

/// Bind an isolated pre-success join to one independently normalized canonical
/// exec. This verifies identity and ordering only; it does not prove that a
/// live cross-ring consumer delivered every record or captured model features.
/// The caller must supply the boot ID of the source attachment independently.
pub fn bind_joined_resolved_exec_to_canonical(
    joined: &JoinedResolvedExec,
    canonical: &ProcessExecEvent,
    source_boot_session_id: &str,
    health: ResolvedExecHealth,
) -> Result<(), &'static str> {
    if !health.is_clean() {
        return Err("resolved_exec_source_loss");
    }
    let entry = joined.entry;
    let target = joined.target;
    let success = joined.success;
    if entry.pid == 0
        || entry.tid == 0
        || entry.task_start_ns == 0
        || entry.self_exec_id == 0
        || entry.timestamp_ns <= entry.task_start_ns
        || target.pid != entry.pid
        || target.tid != entry.tid
        || target.task_start_ns != entry.task_start_ns
        || target.self_exec_id != entry.self_exec_id
        || target.old_image != entry.old_image
        || !entry.old_image.is_valid()
        || !target.target.is_valid()
        || !regular_inode_mode(target.old_mode)
        || !regular_inode_mode(target.target_mode)
        || target.timestamp_ns <= entry.timestamp_ns
        || success.pid != entry.pid
        || success.task_start_ns != entry.task_start_ns
        || entry.self_exec_id.checked_add(1) != Some(success.self_exec_id)
        || success.new_image != target.target
        || success.timestamp_ns <= target.timestamp_ns
    {
        return Err("resolved_exec_join_invalid");
    }
    if source_boot_session_id.is_empty()
        || canonical.host.boot_session_id != source_boot_session_id
        || canonical.host.operating_system != OperatingSystem::Linux
        || !matches!(
            canonical.schema_version,
            PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
                | PROCESS_EXEC_FILE_UNAVAILABLE_FORK_SCHEMA_VERSION
        )
        || Event::ProcessExec(canonical.clone()).validate().is_err()
    {
        return Err("resolved_exec_canonical_invalid");
    }
    let Some(ProcessPlatformMetadata::Linux(metadata)) = &canonical.platform else {
        return Err("resolved_exec_canonical_proof_missing");
    };
    let Some(proof) = metadata.kernel_exec_proof else {
        return Err("resolved_exec_canonical_proof_missing");
    };
    let Some(file) = proof.main_executable_file else {
        return Err("resolved_exec_canonical_proof_missing");
    };
    if canonical.process.pid != success.pid
        // Public process generations are rounded fork-tracepoint times;
        // task_struct.start_time is an independent, unrounded kernel clock.
        // They must not be equated, but a public fork cannot follow entry.
        || (canonical.schema_version == PROCESS_EXEC_FILE_EVENT_SCHEMA_VERSION
            && canonical.process.start_time_monotonic_ns
                .is_none_or(|fork_time| fork_time > entry.timestamp_ns))
        || proof.task_start_monotonic_ns != success.task_start_ns
        || proof.self_exec_id != success.self_exec_id
        || file.inode != success.new_image.inode
        || file.device_major != success.new_image.device_major
        || file.device_minor != success.new_image.device_minor
        || canonical
            .timestamp
            .source_monotonic_ns
            .is_none_or(|time| time <= target.timestamp_ns)
    {
        return Err("resolved_exec_canonical_mismatch");
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Pending {
    One {
        entry: ExecEntryEvidence,
        target: Option<ResolvedTargetEvidence>,
    },
    Ambiguous {
        task_start_ns: u64,
    },
}

/// Fail-closed in-memory join. An explicit failed-exec record can retire an
/// attempt; absent that proof, a later same-generation attempt is ambiguous.
pub struct ResolvedExecJoin {
    capacity: usize,
    pending: HashMap<u32, Pending>,
    poisoned: bool,
}

impl ResolvedExecJoin {
    /// Construct a bounded joiner. Zero or excessive capacities are refused.
    pub fn new(capacity: usize) -> Result<Self, &'static str> {
        if capacity == 0 || capacity > MAX_PENDING {
            return Err("resolved_exec_capacity_invalid");
        }
        Ok(Self {
            capacity,
            pending: HashMap::new(),
            poisoned: false,
        })
    }

    fn poison(&mut self, reason: &'static str) -> Result<Option<JoinedResolvedExec>, &'static str> {
        self.pending.clear();
        self.poisoned = true;
        Err(reason)
    }

    /// Observe one source event and its cumulative health snapshot.
    /// Returns a candidate only after one clean exact-entry/target/success
    /// sequence. A caller must not use this candidate as an ML feature vector.
    pub fn observe(
        &mut self,
        event: ResolvedExecEvent,
        health: ResolvedExecHealth,
    ) -> Result<Option<JoinedResolvedExec>, &'static str> {
        if self.poisoned {
            return Err("resolved_exec_source_poisoned");
        }
        if !health.is_clean() {
            return self.poison("resolved_exec_source_loss");
        }
        match event {
            ResolvedExecEvent::Entry(entry) => {
                if entry.pid == 0
                    || entry.tid == 0
                    || entry.task_start_ns == 0
                    || entry.self_exec_id == 0
                    || entry.timestamp_ns <= entry.task_start_ns
                    || !entry.old_image.is_valid()
                {
                    return self.poison("resolved_exec_entry_invalid");
                }
                if let Some(pending) = self.pending.get_mut(&entry.pid) {
                    let start = match pending {
                        Pending::One { entry, .. } => entry.task_start_ns,
                        Pending::Ambiguous { task_start_ns } => *task_start_ns,
                    };
                    if start != entry.task_start_ns {
                        return self.poison("resolved_exec_generation_discontinuity");
                    }
                    *pending = Pending::Ambiguous {
                        task_start_ns: start,
                    };
                    return Err("resolved_exec_attempt_ambiguous");
                }
                if self.pending.len() >= self.capacity {
                    return self.poison("resolved_exec_capacity_exceeded");
                }
                self.pending.insert(
                    entry.pid,
                    Pending::One {
                        entry,
                        target: None,
                    },
                );
                Ok(None)
            }
            ResolvedExecEvent::Target(target) => {
                if !target.old_image.is_valid()
                    || !target.target.is_valid()
                    || !regular_inode_mode(target.old_mode)
                    || !regular_inode_mode(target.target_mode)
                {
                    return self.poison("resolved_exec_target_invalid");
                }
                let Some(pending) = self.pending.get_mut(&target.pid) else {
                    return Err("resolved_exec_attempt_missing");
                };
                match pending {
                    Pending::One {
                        entry,
                        target: slot,
                    } => {
                        if target.task_start_ns != entry.task_start_ns {
                            return self.poison("resolved_exec_generation_discontinuity");
                        }
                        if target.tid != entry.tid
                            || target.self_exec_id != entry.self_exec_id
                            || target.old_image != entry.old_image
                            || target.timestamp_ns <= entry.timestamp_ns
                            || slot.is_some()
                        {
                            *pending = Pending::Ambiguous {
                                task_start_ns: entry.task_start_ns,
                            };
                            return Err("resolved_exec_target_ambiguous");
                        }
                        *slot = Some(target);
                        Ok(None)
                    }
                    Pending::Ambiguous { .. } => Err("resolved_exec_attempt_ambiguous"),
                }
            }
            ResolvedExecEvent::Success(success) => {
                let Some(pending) = self.pending.remove(&success.pid) else {
                    return Err("resolved_exec_attempt_missing");
                };
                let Pending::One {
                    entry,
                    target: Some(target),
                } = pending
                else {
                    return Err("resolved_exec_target_missing_or_ambiguous");
                };
                if success.task_start_ns != entry.task_start_ns
                    || entry.self_exec_id.checked_add(1) != Some(success.self_exec_id)
                    || !success.new_image.is_valid()
                    || success.new_image != target.target
                    || success.timestamp_ns <= target.timestamp_ns
                {
                    return Err("resolved_exec_success_mismatch");
                }
                Ok(Some(JoinedResolvedExec {
                    entry,
                    target,
                    success,
                }))
            }
            ResolvedExecEvent::Failure(failure) => {
                if failure.result >= 0 {
                    return self.poison("resolved_exec_failure_invalid");
                }
                let Some(pending) = self.pending.get(&failure.pid).copied() else {
                    return Err("resolved_exec_attempt_missing");
                };
                let Pending::One { entry, target } = pending else {
                    return Err("resolved_exec_attempt_ambiguous");
                };
                if failure.task_start_ns != entry.task_start_ns
                    || failure.tid != entry.tid
                    || failure.self_exec_id != entry.self_exec_id
                    || failure.old_image != entry.old_image
                    || failure.timestamp_ns <= target.map_or(entry.timestamp_ns, |t| t.timestamp_ns)
                {
                    return Err("resolved_exec_failure_mismatch");
                }
                self.pending.remove(&failure.pid);
                Ok(None)
            }
            ResolvedExecEvent::Exit(exit) => {
                let same_generation =
                    self.pending
                        .get(&exit.pid)
                        .is_some_and(|pending| match pending {
                            Pending::One { entry, .. } => entry.task_start_ns == exit.task_start_ns,
                            Pending::Ambiguous { task_start_ns } => {
                                *task_start_ns == exit.task_start_ns
                            }
                        });
                if same_generation {
                    self.pending.remove(&exit.pid);
                }
                Ok(None)
            }
        }
    }
}
