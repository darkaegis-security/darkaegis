//! Decoder for the GPL same-hook exec/graph bridge record.
//!
//! Decoding establishes one internally consistent observation. It does not
//! prove that a daemon collector reused the intended map, remained loss-free,
//! or still describes the process's current executable. Callers must establish
//! those properties separately before any digest or history admission.

use std::collections::VecDeque;
use std::convert::TryInto;
use std::path::Path;

use aya::maps::{Array, Map, MapData, MapInfo, RingBuf};
use aya::programs::RawTracePoint;
use aya::{Ebpf, EbpfLoader};
use darkaegis_events::ProcessIdentity;
use darkaegis_linux_fanotify::{process_clock_tick_ns, process_start_time_ns};
use tokio::io::unix::AsyncFd;

use super::{
    CurrentExecEvent, Event, ExecSourceCollectorHealth, ExecutableFingerprint,
    ExpectedExecutableFile, LinuxEventNormalizer, ProcessExecEvent, RawProcessExecEvent,
    current_unix_time_ns, fingerprint_linux_executable_for_file,
};

/// Exact byte size of the shared-graph successful-exec record.
pub const GRAPH_EXEC_RECORD_BYTES: usize = 104;

/// Exact successful-exec fields emitted when a test collector missed the fork.
/// This is not a process-graph identity or a canonical event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphExecFallbackRecord {
    /// Same-hook kernel observation time.
    pub timestamp_ns: u64,
    /// Exact task generation, not the main graph's fork timestamp.
    pub task_start_ns: u64,
    /// Exact successful-exec instance.
    pub self_exec_id: u64,
    /// Same-hook executable inode.
    pub inode: u64,
    /// Same-hook executable device major number.
    pub device_major: u32,
    /// Same-hook executable device minor number.
    pub device_minor: u32,
    /// Executing process ID.
    pub pid: u32,
    /// Parent PID without a verified parent generation.
    pub parent_pid: u32,
    /// Same-hook real user ID.
    pub uid: u32,
    /// Same-hook real group ID.
    pub gid: u32,
    /// Same-hook cgroup ID.
    pub cgroup_id: u64,
    /// Kernel task command, not an executable path.
    pub command: String,
}

/// Test-only coverage result. Missing fork history never becomes an invented
/// graph generation or a schema-3 canonical event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphExecCoverageRecord {
    /// Shared fork map had a compatible exact-generation entry.
    GraphPresent(GraphExecRecord),
    /// The fork preceded attachment; only same-hook exec identity is known.
    ForkHistoryUnavailable(GraphExecFallbackRecord),
}

/// Strictly decoded exit from the isolated single-ring lifecycle variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GraphExecExitRecord {
    /// Kernel monotonic observation time at process exit.
    pub timestamp_ns: u64,
    /// Exact kernel task generation.
    pub task_start_ns: u64,
    /// Last successful exec counter observed on the exiting task.
    pub self_exec_id: u64,
    /// Exiting thread-group leader PID.
    pub pid: u32,
}

/// Ordered records from one exec/exit ring; not a canonical event stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphOrderedLifecycleRecord {
    /// A same-hook successful exec, with explicit missing-fork fallback.
    Exec(GraphExecCoverageRecord),
    /// An exact-generation leader exit from the same ring.
    Exit(GraphExecExitRecord),
}

impl GraphOrderedLifecycleRecord {
    /// Decode the established test/observer 104-byte wire layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != GRAPH_EXEC_RECORD_BYTES {
            return Err("unexpected ordered lifecycle record size".to_owned());
        }
        let status = u32::from_ne_bytes(
            bytes[84..88]
                .try_into()
                .map_err(|_| "invalid ordered lifecycle status".to_owned())?,
        );
        if status != 2 {
            return GraphExecRecord::decode_coverage(bytes).map(Self::Exec);
        }
        let u64_at = |offset: usize| -> Result<u64, String> {
            Ok(u64::from_ne_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| "invalid ordered exit u64".to_owned())?,
            ))
        };
        let u32_at = |offset: usize| -> Result<u32, String> {
            Ok(u32::from_ne_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| "invalid ordered exit u32".to_owned())?,
            ))
        };
        let exit = GraphExecExitRecord {
            timestamp_ns: u64_at(0)?,
            task_start_ns: u64_at(8)?,
            self_exec_id: u64_at(16)?,
            pid: u32_at(40)?,
        };
        if exit.timestamp_ns == 0
            || exit.task_start_ns == 0
            || exit.timestamp_ns < exit.task_start_ns
            || exit.self_exec_id == 0
            || exit.pid == 0
            || u32_at(44)? != exit.pid
            || bytes[24..40].iter().any(|value| *value != 0)
            || bytes[48..84].iter().any(|value| *value != 0)
            || bytes[88..104].iter().any(|value| *value != 0)
        {
            return Err("incomplete or contaminated ordered exit record".to_owned());
        }
        Ok(Self::Exit(exit))
    }
}

/// One successful exec with both fork-graph and kernel exec-instance identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphExecRecord {
    /// Observation time from `bpf_ktime_get_ns`.
    pub timestamp_ns: u64,
    /// Exact `task_struct.start_time`, distinct from the graph's fork time.
    pub task_start_ns: u64,
    /// Exact `task_struct.self_exec_id` after this successful exec.
    pub self_exec_id: u64,
    /// Main executable inode observed at the same hook.
    pub inode: u64,
    /// Current cgroup identifier.
    pub cgroup_id: u64,
    /// Thread-group identifier.
    pub pid: u32,
    /// Calling thread identifier; only leader exec records are accepted.
    pub tid: u32,
    /// Parent PID checked against the shared graph entry in the kernel.
    pub parent_pid: u32,
    /// Main executable device major number.
    pub device_major: u32,
    /// Main executable device minor number.
    pub device_minor: u32,
    /// Real user ID at the successful exec hook.
    pub uid: u32,
    /// Real group ID at the successful exec hook.
    pub gid: u32,
    /// Kernel task command; not an executable path or argument list.
    pub command: String,
    /// Fork-time generation from the main collector's shared graph map.
    pub graph_start_ns: u64,
    /// Parent fork-time generation, or zero when unavailable.
    pub graph_parent_start_ns: u64,
}

impl GraphExecRecord {
    fn parse_fields(bytes: &[u8]) -> Result<(Self, u32), String> {
        if bytes.len() != GRAPH_EXEC_RECORD_BYTES {
            return Err(format!(
                "unexpected graph exec record size: {}",
                bytes.len()
            ));
        }
        let u64_at = |offset: usize| -> Result<u64, String> {
            Ok(u64::from_ne_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| "invalid graph exec u64".to_owned())?,
            ))
        };
        let u32_at = |offset: usize| -> Result<u32, String> {
            Ok(u32::from_ne_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| "invalid graph exec u32".to_owned())?,
            ))
        };
        let command_bytes = &bytes[68..84];
        let command_end = command_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(command_bytes.len());
        let record = Self {
            timestamp_ns: u64_at(0)?,
            task_start_ns: u64_at(8)?,
            self_exec_id: u64_at(16)?,
            inode: u64_at(24)?,
            cgroup_id: u64_at(32)?,
            pid: u32_at(40)?,
            tid: u32_at(44)?,
            parent_pid: u32_at(48)?,
            device_major: u32_at(52)?,
            device_minor: u32_at(56)?,
            uid: u32_at(60)?,
            gid: u32_at(64)?,
            command: String::from_utf8_lossy(&command_bytes[..command_end]).into_owned(),
            graph_start_ns: u64_at(88)?,
            graph_parent_start_ns: u64_at(96)?,
        };
        let reserved = u32_at(84)?;
        if record.timestamp_ns == 0
            || record.task_start_ns == 0
            || record.task_start_ns > record.timestamp_ns
            || record.self_exec_id == 0
            || record.inode == 0
            || record.cgroup_id == 0
            || record.pid == 0
            || record.pid != record.tid
            || record.parent_pid == 0
            || record.parent_pid == record.pid
            || record.device_major > 0xfff
            || record.device_minor > 0xfffff
            || record.command.is_empty()
        {
            return Err("incomplete graph exec record".to_owned());
        }
        Ok((record, reserved))
    }

    /// Rejects an incomplete or incompatible production same-hook bridge record.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (record, reserved) = Self::parse_fields(bytes)?;
        if reserved != 0
            || record.graph_start_ns == 0
            || record.graph_start_ns > record.timestamp_ns
            || record.graph_parent_start_ns > record.timestamp_ns
        {
            return Err("incomplete graph exec record".to_owned());
        }
        Ok(record)
    }

    /// Decode the isolated coverage variant without fabricating fork history.
    pub fn decode_coverage(bytes: &[u8]) -> Result<GraphExecCoverageRecord, String> {
        let (record, reserved) = Self::parse_fields(bytes)?;
        match reserved {
            0 => Ok(GraphExecCoverageRecord::GraphPresent(Self::decode(bytes)?)),
            1 if record.graph_start_ns == 0 && record.graph_parent_start_ns == 0 => Ok(
                GraphExecCoverageRecord::ForkHistoryUnavailable(GraphExecFallbackRecord {
                    timestamp_ns: record.timestamp_ns,
                    task_start_ns: record.task_start_ns,
                    self_exec_id: record.self_exec_id,
                    inode: record.inode,
                    device_major: record.device_major,
                    device_minor: record.device_minor,
                    pid: record.pid,
                    parent_pid: record.parent_pid,
                    uid: record.uid,
                    gid: record.gid,
                    cgroup_id: record.cgroup_id,
                    command: record.command,
                }),
            ),
            _ => Err("invalid graph coverage status or fork identity".to_owned()),
        }
    }
}

/// Read-only exact-current check with source health before and after lookup.
/// A false result means a later exec or exit superseded this observation.
/// Errors refuse inspection; they never authorize a digest or event join.
pub fn assess_graph_record_current(
    record: &GraphExecRecord,
    mut health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
    mut current_for: impl FnMut(CurrentExecEvent) -> Result<bool, String>,
) -> Result<bool, String> {
    if !health()?.is_clean() {
        return Err("current-exec source is degraded before bridge inspection".to_owned());
    }
    let current = current_for(CurrentExecEvent {
        timestamp_ns: record.timestamp_ns,
        task_start_ns: record.task_start_ns,
        self_exec_id: record.self_exec_id,
        inode: record.inode,
        pid: record.pid,
        tid: record.tid,
        device_major: record.device_major,
        device_minor: record.device_minor,
    })?;
    if !health()?.is_clean() {
        return Err("current-exec source degraded during bridge inspection".to_owned());
    }
    Ok(current)
}

/// Refuse a candidate when either source lost records during inspection.
/// Missing fork-graph entries are counted separately and do not imply source
/// corruption; read failures and ring drops are sticky for this attachment.
pub fn assess_graph_record_current_with_bridge_health(
    record: &GraphExecRecord,
    mut bridge_health: impl FnMut() -> Result<GraphExecHealth, String>,
    current_health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
    current_for: impl FnMut(CurrentExecEvent) -> Result<bool, String>,
) -> Result<bool, String> {
    if !bridge_health()?.source_clean() {
        return Err("graph exec bridge is degraded before inspection".to_owned());
    }
    let current = assess_graph_record_current(record, current_health, current_for)?;
    if !bridge_health()?.source_clean() {
        return Err("graph exec bridge degraded during inspection".to_owned());
    }
    Ok(current)
}

/// Read-only exact-current check for a successful exec whose fork predates
/// the shared map. This checks the kernel task/exec/file instance without
/// inventing a fork-graph generation or authorizing digest admission.
pub fn assess_missing_fork_record_current_with_health(
    record: &GraphExecFallbackRecord,
    mut bridge_health: impl FnMut() -> Result<GraphExecHealth, String>,
    mut current_health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
    mut current_for: impl FnMut(CurrentExecEvent) -> Result<bool, String>,
) -> Result<bool, String> {
    if record.timestamp_ns == 0
        || record.task_start_ns == 0
        || record.task_start_ns > record.timestamp_ns
        || record.self_exec_id == 0
        || record.inode == 0
        || record.cgroup_id == 0
        || record.pid == 0
        || record.parent_pid == 0
        || record.parent_pid == record.pid
        || record.device_major > 0xfff
        || record.device_minor > 0xfffff
        || record.command.is_empty()
    {
        return Err("incomplete missing-fork exec identity".to_owned());
    }
    if !bridge_health()?.source_clean() || !current_health()?.is_clean() {
        return Err("missing-fork exec source degraded before exact-current lookup".to_owned());
    }
    let current = current_for(CurrentExecEvent {
        timestamp_ns: record.timestamp_ns,
        task_start_ns: record.task_start_ns,
        self_exec_id: record.self_exec_id,
        inode: record.inode,
        pid: record.pid,
        tid: record.pid,
        device_major: record.device_major,
        device_minor: record.device_minor,
    })?;
    if !current_health()?.is_clean() || !bridge_health()?.source_clean() {
        return Err("missing-fork exec source degraded during exact-current lookup".to_owned());
    }
    Ok(current)
}

/// Locally fingerprints a same-hook graph record while both sources stay clean.
///
/// The caller must obtain `record` from the attached bridge, not synthesize it
/// from a path or a canonical schema-1 exec. A procfs start tick may establish
/// only compatibility with the graph generation; the exact task generation and
/// exec counter are checked against the current kernel map before and after
/// hashing. A refused or changed observation discards the digest. This does not
/// publish, persist, or admit it to history: an admission-time recheck is still
/// required because the process can re-exec after this function returns.
pub fn fingerprint_graph_record_with_health(
    record: &GraphExecRecord,
    mut bridge_health: impl FnMut() -> Result<GraphExecHealth, String>,
    mut current_health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
    mut current_for: impl FnMut(CurrentExecEvent) -> Result<bool, String>,
) -> Result<ExecutableFingerprint, String> {
    if record.timestamp_ns == 0
        || record.pid == 0
        || record.pid != record.tid
        || record.graph_start_ns == 0
        || record.graph_start_ns > record.timestamp_ns
        || record.task_start_ns == 0
        || record.task_start_ns > record.timestamp_ns
        || record.self_exec_id == 0
        || record.inode == 0
        || record.device_major > 0xfff
        || record.device_minor > 0xfffff
    {
        return Err("complete graph exec identity is required for fingerprinting".to_owned());
    }
    let tick_ns = process_clock_tick_ns()
        .map_err(|error| format!("cannot determine process start precision: {error}"))?;
    let proc_start_ns = process_start_time_ns(record.pid)
        .map_err(|error| format!("cannot read process generation: {error}"))?;
    if record.graph_start_ns < proc_start_ns
        || record.graph_start_ns >= proc_start_ns.saturating_add(tick_ns)
    {
        return Err("procfs process generation differs from graph exec record".to_owned());
    }
    let mut verify_current = || {
        assess_graph_record_current_with_bridge_health(
            record,
            &mut bridge_health,
            &mut current_health,
            &mut current_for,
        )
    };
    if !verify_current()? {
        return Err("graph exec instance is no longer current before fingerprinting".to_owned());
    }
    let fingerprint = fingerprint_linux_executable_for_file(
        ProcessIdentity {
            generation_domain: darkaegis_events::ProcessGenerationDomain::Legacy,
            pid: record.pid,
            start_time_monotonic_ns: Some(proc_start_ns),
        },
        ExpectedExecutableFile {
            device_id: libc::makedev(record.device_major, record.device_minor),
            inode: record.inode,
        },
    )?;
    if !verify_current()? {
        return Err("graph exec instance changed during fingerprinting".to_owned());
    }
    if process_start_time_ns(record.pid).ok() != Some(proc_start_ns) {
        return Err("process generation changed after fingerprinting".to_owned());
    }
    Ok(fingerprint)
}

/// Rechecks a previously obtained digest against the still-current exec.
///
/// This deliberately rehashes the pinned image: a matching PID, inode and
/// `self_exec_id` alone cannot prove that file contents stayed unchanged after
/// the first hash. Both source-health and exact-current checks are repeated.
/// The result is only a local confirmation, not canonical-event provenance or
/// permission to admit history. A re-exec or file change can still occur after
/// return; any eventual admission must define its own final authorization.
pub fn confirm_graph_fingerprint_current(
    record: &GraphExecRecord,
    previous: &ExecutableFingerprint,
    bridge_health: impl FnMut() -> Result<GraphExecHealth, String>,
    current_health: impl FnMut() -> Result<ExecSourceCollectorHealth, String>,
    current_for: impl FnMut(CurrentExecEvent) -> Result<bool, String>,
) -> Result<ExecutableFingerprint, String> {
    let current =
        fingerprint_graph_record_with_health(record, bridge_health, current_health, current_for)?;
    if &current != previous {
        return Err("executable fingerprint changed before confirmation".to_owned());
    }
    Ok(current)
}

/// Sticky losses of the observe-only shared-graph exec source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GraphExecHealth {
    /// A required kernel field could not be read or was invalid.
    pub source_read_failures: u64,
    /// An otherwise complete record could not be written to the ring.
    pub ring_drops: u64,
    /// No matching fork-graph entry existed for this exec.
    pub graph_refusals: u64,
}

impl GraphExecHealth {
    /// Graph refusals are counted, but expected for processes predating attach.
    pub fn source_clean(self) -> bool {
        self.source_read_failures == 0 && self.ring_drops == 0
    }
}

/// Daemon-owned GPL observer of successful execs against the main fork map.
///
/// This source does not publish canonical events or collect executable bytes.
pub struct LinuxGraphExecSource {
    _ebpf: Ebpf,
    normalizer: LinuxEventNormalizer,
    events: AsyncFd<RingBuf<MapData>>,
    pending: VecDeque<Vec<u8>>,
    loss: Array<MapData, u64>,
    coverage_missing: Option<Array<MapData, u64>>,
    ordered_lifecycle: bool,
}

impl LinuxGraphExecSource {
    /// Reuse the already-pinned main map, verifying its actual kernel map ID.
    pub fn attach(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            pin_path,
            expected_map_id,
            false,
            false,
            false,
            false,
        )
    }

    /// Test-only coverage loader; never used by the daemon or canonical stream.
    pub fn attach_coverage_test(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            pin_path,
            expected_map_id,
            true,
            false,
            false,
            false,
        )
    }

    /// Explicit opt-in missing-fork observer loader. It never publishes events.
    pub fn attach_missing_fork_observer(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            pin_path,
            expected_map_id,
            false,
            true,
            false,
            false,
        )
    }

    /// Attach the test-only shared exec/exit ring; never used by the daemon.
    pub fn attach_ordered_lifecycle_test(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            pin_path,
            expected_map_id,
            false,
            true,
            true,
            false,
        )
    }

    /// Explicitly attach the observe-only, single-ring exec/exit variant.
    pub fn attach_ordered_lifecycle_observer(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
    ) -> Result<Self, String> {
        Self::attach_internal(
            object_path,
            pin_path,
            expected_map_id,
            false,
            true,
            true,
            true,
        )
    }

    fn attach_internal(
        object_path: &Path,
        pin_path: &Path,
        expected_map_id: u32,
        coverage_test: bool,
        missing_fork_observer: bool,
        ordered_lifecycle: bool,
        ordered_observer: bool,
    ) -> Result<Self, String> {
        let normalizer = LinuxEventNormalizer::for_current_host()?;
        let pinned = MapInfo::from_pin(pin_path)
            .map_err(|error| format!("cannot inspect pinned process graph: {error}"))?;
        if pinned.id() != expected_map_id
            || pinned.key_size() != 4
            || pinned.value_size() != 24
            || pinned.max_entries() != 65_536
        {
            return Err("pinned process graph identity or layout changed".to_owned());
        }
        let mut loader = EbpfLoader::new();
        loader.map_pin_path("PROCESS_STATES", pin_path);
        let mut ebpf = loader
            .load_file(object_path)
            .map_err(|error| format!("cannot load graph exec object: {error}"))?;
        if ebpf.map("TARGET_PID").is_some() || ebpf.map("CANDIDATE_EVENTS").is_some() {
            return Err("refusing graph exec test-injection object".to_owned());
        }
        if ebpf.map("COVERAGE_TEST_ONLY").is_some() != coverage_test {
            return Err(
                "graph exec coverage object is restricted to the isolated test loader".to_owned(),
            );
        }
        if ebpf.map("GRAPH_MISSING_FORK_OBSERVER").is_some() != missing_fork_observer {
            return Err(
                "graph missing-fork observer object requires the explicitly selected observer loader"
                    .to_owned(),
            );
        }
        if ebpf.map("GRAPH_ORDERED_LIFECYCLE_TEST").is_some()
            != (ordered_lifecycle && !ordered_observer)
        {
            return Err(
                "graph ordered-lifecycle object requires the isolated test loader".to_owned(),
            );
        }
        if ebpf.map("GRAPH_ORDERED_LIFECYCLE_OBSERVER").is_some() != ordered_observer {
            return Err(
                "graph ordered-lifecycle observer requires the explicitly selected observer loader"
                    .to_owned(),
            );
        }
        let reused = match ebpf.map("PROCESS_STATES") {
            Some(Map::LruHashMap(map)) => map
                .info()
                .map_err(|error| format!("cannot inspect reused process graph: {error}"))?,
            _ => return Err("graph exec object omitted LRU process graph".to_owned()),
        };
        if reused.id() != expected_map_id {
            return Err("graph exec object did not reuse the main process graph".to_owned());
        }
        if ordered_lifecycle {
            let exit: &mut RawTracePoint = ebpf
                .program_mut("da_graph_exit")
                .ok_or_else(|| "graph exit program missing".to_owned())?
                .try_into()
                .map_err(|error| format!("graph exit program has wrong type: {error}"))?;
            exit.load()
                .map_err(|error| format!("cannot load graph exit program: {error}"))?;
            exit.attach("sched_process_exit")
                .map_err(|error| format!("cannot attach graph exit program: {error}"))?;
        }
        let program: &mut RawTracePoint = ebpf
            .program_mut("da_graph_exec")
            .ok_or_else(|| "graph exec program missing".to_owned())?
            .try_into()
            .map_err(|error| format!("graph exec program has wrong type: {error}"))?;
        program
            .load()
            .map_err(|error| format!("cannot load graph exec program: {error}"))?;
        program
            .attach("sched_process_exec")
            .map_err(|error| format!("cannot attach graph exec program: {error}"))?;
        let events = RingBuf::try_from(
            ebpf.take_map("GRAPH_EXEC_EVENTS")
                .ok_or_else(|| "graph exec ring missing".to_owned())?,
        )
        .map_err(|error| format!("cannot open graph exec ring: {error}"))?;
        let loss = Array::try_from(
            ebpf.take_map("GRAPH_EXEC_LOSS")
                .ok_or_else(|| "graph exec loss map missing".to_owned())?,
        )
        .map_err(|error| format!("cannot open graph exec loss map: {error}"))?;
        let missing_map = if coverage_test {
            Some("COVERAGE_TEST_ONLY")
        } else if missing_fork_observer {
            Some("GRAPH_MISSING_FORK_OBSERVER")
        } else {
            None
        };
        let coverage_missing = if let Some(map_name) = missing_map {
            Some(
                Array::try_from(
                    ebpf.take_map(map_name)
                        .ok_or_else(|| "graph missing-fork counter map missing".to_owned())?,
                )
                .map_err(|error| format!("cannot open graph missing-fork counter: {error}"))?,
            )
        } else {
            None
        };
        let events = AsyncFd::new(events)
            .map_err(|error| format!("cannot poll graph exec ring: {error}"))?;
        Ok(Self {
            _ebpf: ebpf,
            normalizer,
            events,
            pending: VecDeque::new(),
            loss,
            coverage_missing,
            ordered_lifecycle,
        })
    }

    /// Build a validated schema-3 exec candidate without publishing it.
    /// This is not an exact join to the existing canonical process stream.
    pub fn candidate_event(&self, record: &GraphExecRecord) -> Result<ProcessExecEvent, String> {
        let raw = RawProcessExecEvent::from(record.clone());
        match self
            .normalizer
            .normalize_process_exec_at(raw, current_unix_time_ns()?)?
        {
            Event::ProcessExec(event) => Ok(event),
            _ => Err("graph exec candidate did not normalize as process exec".to_owned()),
        }
    }

    /// Normalize a missing-fork record without publishing it.
    /// Missing fork history produces schema 4 with no graph generation,
    /// path, or backing; callers must keep this candidate unpublished.
    pub fn coverage_candidate_event(
        &self,
        record: &GraphExecCoverageRecord,
    ) -> Result<ProcessExecEvent, String> {
        if self.coverage_missing.is_none() {
            return Err("graph missing-fork source is not attached".to_owned());
        }
        let raw = match record {
            GraphExecCoverageRecord::GraphPresent(record) => {
                RawProcessExecEvent::from(record.clone())
            }
            GraphExecCoverageRecord::ForkHistoryUnavailable(record) => {
                RawProcessExecEvent::from(record.clone())
            }
        };
        match self
            .normalizer
            .normalize_process_exec_at(raw, current_unix_time_ns()?)?
        {
            Event::ProcessExec(event) => Ok(event),
            _ => Err("graph coverage candidate did not normalize as process exec".to_owned()),
        }
    }

    /// Drain one complete, strict record without publishing it as a signal.
    pub async fn next_event(&mut self) -> Result<GraphExecRecord, String> {
        if self.coverage_missing.is_some() {
            return Err("missing-fork observer requires the variant-aware decoder".to_owned());
        }
        GraphExecRecord::decode(&self.next_raw_event().await?)
    }

    /// Drain a variant record, retaining unavailable fork history explicitly.
    pub async fn next_coverage_event(&mut self) -> Result<GraphExecCoverageRecord, String> {
        if self.coverage_missing.is_none() || self.ordered_lifecycle {
            return Err("graph missing-fork source is not attached".to_owned());
        }
        GraphExecRecord::decode_coverage(&self.next_raw_event().await?)
    }

    /// Drain exactly one exec or exit from the opt-in ordered lifecycle ring.
    pub async fn next_ordered_lifecycle_event(
        &mut self,
    ) -> Result<GraphOrderedLifecycleRecord, String> {
        if !self.ordered_lifecycle {
            return Err("ordered graph lifecycle source is not attached".to_owned());
        }
        GraphOrderedLifecycleRecord::decode(&self.next_raw_event().await?)
    }

    async fn next_raw_event(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("cannot poll graph exec ring: {error}"))?;
            while let Some(raw) = ready.get_inner_mut().next() {
                self.pending.push_back(raw.to_vec());
            }
            ready.clear_ready();
        }
    }

    /// Number of missing-fork observations emitted by the selected variant.
    pub fn coverage_missing_graph_count(&self) -> Result<u64, String> {
        self.coverage_missing
            .as_ref()
            .ok_or_else(|| "graph coverage source is not attached".to_owned())?
            .get(&0, 0)
            .map_err(|error| format!("cannot read graph coverage count: {error}"))
    }

    /// Read the kernel counters; graph refusals are exposed separately.
    pub fn health(&self) -> Result<GraphExecHealth, String> {
        let counter = |index: u32| {
            self.loss
                .get(&index, 0)
                .map_err(|error| format!("cannot read graph exec loss {index}: {error}"))
        };
        Ok(GraphExecHealth {
            source_read_failures: counter(0)?,
            ring_drops: counter(1)?,
            graph_refusals: counter(2)?,
        })
    }
}
