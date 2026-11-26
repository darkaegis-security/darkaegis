//! Optional CO-RE source for the kernel's exact current executable instance.
//!
//! This source retains only process generation, exec counter, and file identity.
//! It never reads executable bytes or publishes canonical events by itself.

use std::collections::VecDeque;
use std::convert::TryInto;
use std::path::Path;

use aya::Ebpf;
use aya::maps::{Array, HashMap, MapData, MapError, RingBuf};
use aya::programs::RawTracePoint;
use tokio::io::unix::AsyncFd;

use super::ExecSourceCollectorHealth;

const EVENT_BYTES: usize = 48;
const EXIT_EVENT_BYTES: usize = 32;
const KEY_BYTES: usize = 16;
const VALUE_BYTES: usize = 24;

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let value: [u8; 8] = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "short current-exec record".to_owned())?
        .try_into()
        .map_err(|_| "invalid current-exec u64".to_owned())?;
    Ok(u64::from_ne_bytes(value))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let value: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "short current-exec record".to_owned())?
        .try_into()
        .map_err(|_| "invalid current-exec u32".to_owned())?;
    Ok(u32::from_ne_bytes(value))
}

/// One successful exec observed independently of the canonical process stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentExecEvent {
    /// Kernel monotonic timestamp of the successful exec.
    pub timestamp_ns: u64,
    /// Exact task start in kernel nanoseconds; not rounded procfs clock ticks.
    pub task_start_ns: u64,
    /// Kernel counter that advances even on a same-file re-exec.
    pub self_exec_id: u64,
    /// Main executable inode at the successful exec boundary.
    pub inode: u64,
    /// Thread-group identifier.
    pub pid: u32,
    /// Calling thread identifier.
    pub tid: u32,
    /// Main executable device major number.
    pub device_major: u32,
    /// Main executable device minor number.
    pub device_minor: u32,
}

impl CurrentExecEvent {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != EVENT_BYTES {
            return Err(format!(
                "unexpected current-exec record size: {}",
                bytes.len()
            ));
        }
        let event = Self {
            timestamp_ns: u64_at(bytes, 0)?,
            task_start_ns: u64_at(bytes, 8)?,
            self_exec_id: u64_at(bytes, 16)?,
            inode: u64_at(bytes, 24)?,
            pid: u32_at(bytes, 32)?,
            tid: u32_at(bytes, 36)?,
            device_major: u32_at(bytes, 40)?,
            device_minor: u32_at(bytes, 44)?,
        };
        if event.pid == 0
            || event.pid != event.tid
            || event.timestamp_ns == 0
            || event.task_start_ns == 0
            || event.self_exec_id == 0
            || event.inode == 0
            || event.device_major > 0xfff
            || event.device_minor > 0xfffff
        {
            return Err("incomplete current-exec record".to_owned());
        }
        Ok(event)
    }

    fn key(self) -> [u8; KEY_BYTES] {
        let mut key = [0u8; KEY_BYTES];
        key[..4].copy_from_slice(&self.pid.to_ne_bytes());
        key[8..].copy_from_slice(&self.task_start_ns.to_ne_bytes());
        key
    }
}

/// Exact task-generation cleanup observed only by the isolated exit-ring variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentExecExitEvent {
    /// Kernel monotonic time after successful current-state deletion.
    pub timestamp_ns: u64,
    /// Exact kernel task start; not the rounded process-graph start.
    pub task_start_ns: u64,
    /// Last successful exec ID retained for this task at exit.
    pub self_exec_id: u64,
    /// Exiting thread-group leader.
    pub pid: u32,
}

impl CurrentExecExitEvent {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != EXIT_EVENT_BYTES || u32_at(bytes, 28)? != 0 {
            return Err("invalid exact-exit record size or reserved field".to_owned());
        }
        let event = Self {
            timestamp_ns: u64_at(bytes, 0)?,
            task_start_ns: u64_at(bytes, 8)?,
            self_exec_id: u64_at(bytes, 16)?,
            pid: u32_at(bytes, 24)?,
        };
        if event.pid == 0
            || event.task_start_ns == 0
            || event.self_exec_id == 0
            || event.timestamp_ns < event.task_start_ns
        {
            return Err("incomplete exact-exit record".to_owned());
        }
        Ok(event)
    }
}

/// A separately attached, daemon-ownable current-exec collector.
///
/// The BPF object must be built without `DA_TEST_FORCE_SOURCE_FAILURE`.
/// A failed attach returns an error; no fallback to PID/path attribution exists.
pub struct LinuxCurrentExecSource {
    _ebpf: Ebpf,
    events: AsyncFd<RingBuf<MapData>>,
    pending: VecDeque<CurrentExecEvent>,
    current: HashMap<MapData, [u8; KEY_BYTES], [u8; VALUE_BYTES]>,
    loss: Array<MapData, u64>,
    exact_exit_events: Option<AsyncFd<RingBuf<MapData>>>,
    exact_exit_drops: Option<Array<MapData, u64>>,
}

impl LinuxCurrentExecSource {
    /// Loads the standalone CO-RE object and attaches exit cleanup before exec.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        Self::attach_inner(object_path, false)
    }

    /// Isolated opt-in attachment with exact-exit records; not used by the daemon.
    pub fn attach_with_exact_exit(object_path: &Path) -> Result<Self, String> {
        Self::attach_inner(object_path, true)
    }

    fn attach_inner(object_path: &Path, exact_exit: bool) -> Result<Self, String> {
        let mut ebpf = Ebpf::load_file(object_path)
            .map_err(|error| format!("cannot load current-exec object: {error}"))?;
        if ebpf.map("EXEC_GENERATION_FORCE_SOURCE_FAILURE").is_some() {
            return Err("refusing test-injection current-exec object".to_owned());
        }
        if ebpf.map("EXEC_GENERATION_EXIT_EVENTS").is_some() != exact_exit {
            return Err("current-exec exact-exit object does not match selected loader".to_owned());
        }
        for (program_name, hook) in [
            ("da_exec_generation_exit", "sched_process_exit"),
            ("da_exec_generation", "sched_process_exec"),
        ] {
            let program: &mut RawTracePoint = ebpf
                .program_mut(program_name)
                .ok_or_else(|| format!("missing current-exec program {program_name}"))?
                .try_into()
                .map_err(|error| format!("wrong current-exec program type: {error}"))?;
            program
                .load()
                .map_err(|error| format!("cannot load {program_name}: {error}"))?;
            program
                .attach(hook)
                .map_err(|error| format!("cannot attach {program_name}: {error}"))?;
        }
        let events = RingBuf::try_from(
            ebpf.take_map("EXEC_GENERATION_EVENTS")
                .ok_or_else(|| "current-exec event map missing".to_owned())?,
        )
        .map_err(|error| format!("cannot open current-exec event map: {error}"))?;
        let current = HashMap::try_from(
            ebpf.take_map("CURRENT_EXEC_GENERATION")
                .ok_or_else(|| "current-exec state map missing".to_owned())?,
        )
        .map_err(|error| format!("cannot open current-exec state map: {error}"))?;
        let loss = Array::try_from(
            ebpf.take_map("EXEC_GENERATION_LOSS")
                .ok_or_else(|| "current-exec loss map missing".to_owned())?,
        )
        .map_err(|error| format!("cannot open current-exec loss map: {error}"))?;
        let exact_exit_events = if exact_exit {
            let ring = RingBuf::try_from(
                ebpf.take_map("EXEC_GENERATION_EXIT_EVENTS")
                    .ok_or_else(|| "exact-exit event map missing".to_owned())?,
            )
            .map_err(|error| format!("cannot open exact-exit event map: {error}"))?;
            Some(AsyncFd::new(ring).map_err(|error| format!("cannot poll exact exits: {error}"))?)
        } else {
            None
        };
        let exact_exit_drops = if exact_exit {
            Some(
                Array::try_from(
                    ebpf.take_map("EXEC_GENERATION_EXIT_RING_DROPS")
                        .ok_or_else(|| "exact-exit drop map missing".to_owned())?,
                )
                .map_err(|error| format!("cannot open exact-exit drop map: {error}"))?,
            )
        } else {
            None
        };
        let events = AsyncFd::new(events)
            .map_err(|error| format!("cannot poll current-exec events: {error}"))?;
        Ok(Self {
            _ebpf: ebpf,
            events,
            pending: VecDeque::new(),
            current,
            loss,
            exact_exit_events,
            exact_exit_drops,
        })
    }

    /// Returns the next source observation without hashing or publishing it.
    pub async fn next_event(&mut self) -> Result<CurrentExecEvent, String> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }
            let mut ready = self
                .events
                .readable_mut()
                .await
                .map_err(|error| format!("cannot poll current-exec ring: {error}"))?;
            while let Some(record) = ready.get_inner_mut().next() {
                self.pending.push_back(CurrentExecEvent::decode(&record)?);
            }
            ready.clear_ready();
        }
    }

    /// Returns one isolated exact exit after kernel map deletion, if enabled.
    pub async fn next_exact_exit(&mut self) -> Result<CurrentExecExitEvent, String> {
        let ring = self
            .exact_exit_events
            .as_mut()
            .ok_or_else(|| "exact-exit ring was not attached".to_owned())?;
        loop {
            let mut ready = ring
                .readable_mut()
                .await
                .map_err(|error| format!("cannot poll exact-exit ring: {error}"))?;
            let event = ready
                .get_inner_mut()
                .next()
                .map(|record| CurrentExecExitEvent::decode(&record))
                .transpose()?;
            if let Some(event) = event {
                ready.clear_ready();
                return Ok(event);
            }
            ready.clear_ready();
        }
    }

    /// Sticky ring-drop count for isolated exact-exit evidence.
    pub fn exact_exit_ring_drops(&self) -> Result<u64, String> {
        self.exact_exit_drops
            .as_ref()
            .ok_or_else(|| "exact-exit ring was not attached".to_owned())?
            .get(&0, 0)
            .map_err(|error| format!("cannot read exact-exit drops: {error}"))
    }

    /// Reads the exact-generation state and refuses a newer same-file exec.
    pub fn current_for(&self, event: CurrentExecEvent) -> Result<bool, String> {
        let raw = match self.current.get(&event.key(), 0) {
            Ok(value) => value,
            Err(MapError::KeyNotFound) => return Ok(false),
            Err(error) => return Err(format!("cannot read current-exec state: {error}")),
        };
        Ok(u64_at(&raw, 0)? == event.self_exec_id
            && u64_at(&raw, 8)? == event.inode
            && u32_at(&raw, 16)? == event.device_major
            && u32_at(&raw, 20)? == event.device_minor)
    }

    /// True only when the exact PID/task-start map key is absent. A stale
    /// exec-instance comparison alone is insufficient to prove exit cleanup.
    pub fn exact_generation_absent(&self, pid: u32, task_start_ns: u64) -> Result<bool, String> {
        if pid == 0 || task_start_ns == 0 {
            return Err("nonzero exact task identity is required".to_owned());
        }
        let mut key = [0u8; KEY_BYTES];
        key[..4].copy_from_slice(&pid.to_ne_bytes());
        key[8..].copy_from_slice(&task_start_ns.to_ne_bytes());
        match self.current.get(&key, 0) {
            Ok(_) => Ok(false),
            Err(MapError::KeyNotFound) => Ok(true),
            Err(error) => Err(format!("cannot inspect exact-generation state: {error}")),
        }
    }

    /// Reads all sticky kernel loss counters; nonzero means attribution is unsafe.
    pub fn health(&self) -> Result<ExecSourceCollectorHealth, String> {
        let counter = |index: u32| {
            self.loss
                .get(&index, 0)
                .map_err(|error| format!("cannot read current-exec loss {index}: {error}"))
        };
        Ok(ExecSourceCollectorHealth {
            read_failures: counter(0)?,
            update_failures: counter(1)?,
            ring_drops: counter(2)?,
            exit_read_failures: counter(3)?,
            exit_delete_failures: counter(4)?,
        })
    }
}
