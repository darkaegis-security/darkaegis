//! Separately opted-in GPL source for post-success exec arguments.
//!
//! This source reuses the main collector's exact fork map. It never publishes
//! arguments as canonical process events or reads a later procfs snapshot.

use std::convert::TryInto;
use std::path::Path;

use aya::maps::{Array, Map, RingBuf};
use aya::programs::RawTracePoint;
use aya::{Ebpf, EbpfLoader};
use darkaegis_linux_fanotify::process_generation_precision_ns as process_clock_tick_ns;
use tokio::io::unix::AsyncFd;

const RECORD_BYTES: usize = 560;
const ARGUMENT_BYTES: usize = 512;

/// One kernel post-success argument snapshot linked to the main fork map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecArgumentObservation {
    /// Immutable canonical generation contract of the shared source map.
    pub generation_domain: darkaegis_events::ProcessGenerationDomain,
    /// Kernel monotonic observation time.
    pub timestamp_ns: u64,
    /// Exact kernel task generation.
    pub task_start_ns: u64,
    /// Kernel successful-exec counter for this task.
    pub self_exec_id: u64,
    /// Exact fork generation shared with canonical process events.
    pub graph_start_ns: u64,
    /// Fork generation at the same procfs clock-tick precision as canonical events.
    pub graph_start_canonical_ns: u64,
    /// Thread-group leader process identifier.
    pub pid: u32,
    /// The captured complete UTF-8 arguments, including argv[0].
    pub arguments: Vec<String>,
    /// True when the 512-byte cap omitted part of the kernel argument range.
    pub truncated: bool,
}

/// Cumulative loss counters from the argument-specific kernel source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecArgumentHealth {
    /// Failed kernel/user reads or missing exact graph generations.
    pub read_failures: u64,
    /// Failed ring reservations.
    pub ring_drops: u64,
    /// Executions skipped because the main collector lacked fork history.
    pub graph_skips: u64,
}

impl ExecArgumentHealth {
    /// Missing pre-attachment fork history is a coverage limit, not corruption.
    pub const fn is_clean(self) -> bool {
        self.read_failures == 0 && self.ring_drops == 0
    }
}

/// Owner of the separately licensed argument program, ring, and counters.
pub struct LinuxExecArgumentSource {
    _ebpf: Ebpf,
    ring: AsyncFd<RingBuf<aya::maps::MapData>>,
    loss: Array<aya::maps::MapData, u64>,
}

impl LinuxExecArgumentSource {
    /// Attach only after exact reuse of the pinned main process graph is proven.
    pub fn attach(object: &Path, graph_pin: &Path, expected_map_id: u32) -> Result<Self, String> {
        let mut loader = EbpfLoader::new();
        loader.map_pin_path("PROCESS_STATES", graph_pin);
        let mut ebpf = loader
            .load_file(object)
            .map_err(|error| format!("cannot load exec argument object: {error}"))?;
        let graph = match ebpf.map("PROCESS_STATES") {
            Some(Map::LruHashMap(map)) => map
                .info()
                .map_err(|error| format!("cannot inspect reused fork map: {error}"))?,
            _ => return Err("argument object lacks main LRU fork map".to_owned()),
        };
        if graph.id() != expected_map_id
            || graph.key_size() != 4
            || graph.value_size() != 24
            || graph.max_entries() != 65_536
        {
            return Err("argument object did not reuse exact main fork map".to_owned());
        }
        if ebpf.map("TARGET_PID").is_some() {
            return Err("refusing test-injection argument object".to_owned());
        }
        let mut policy = Array::<_, u32>::try_from(
            ebpf.take_map("EXEC_ARGUMENT_POLICY")
                .ok_or("argument policy map missing")?,
        )
        .map_err(|error| format!("cannot open argument policy: {error}"))?;
        policy
            .set(0, u32::MAX, 0)
            .map_err(|error| format!("cannot enable opted-in argument source: {error}"))?;
        let program: &mut RawTracePoint = ebpf
            .program_mut("da_exec_arguments")
            .ok_or("argument program missing")?
            .try_into()
            .map_err(|error| format!("argument program has wrong type: {error}"))?;
        program
            .load()
            .map_err(|error| format!("cannot load argument program: {error}"))?;
        program
            .attach("sched_process_exec")
            .map_err(|error| format!("cannot attach argument program: {error}"))?;
        let ring = RingBuf::try_from(
            ebpf.take_map("EXEC_ARGUMENT_EVENTS")
                .ok_or("argument ring missing")?,
        )
        .map_err(|error| format!("cannot open argument ring: {error}"))?;
        let loss = Array::<_, u64>::try_from(
            ebpf.take_map("EXEC_ARGUMENT_LOSS")
                .ok_or("argument loss map missing")?,
        )
        .map_err(|error| format!("cannot open argument loss map: {error}"))?;
        let ring =
            AsyncFd::new(ring).map_err(|error| format!("cannot poll argument ring: {error}"))?;
        Ok(Self {
            _ebpf: ebpf,
            ring,
            loss,
        })
    }

    /// Read cumulative source losses before publishing any captured arguments.
    pub fn health(&self) -> Result<ExecArgumentHealth, String> {
        Ok(ExecArgumentHealth {
            read_failures: self.loss.get(&0, 0).map_err(|error| error.to_string())?,
            ring_drops: self.loss.get(&1, 0).map_err(|error| error.to_string())?,
            graph_skips: self.loss.get(&2, 0).map_err(|error| error.to_string())?,
        })
    }

    /// Decode the next same-hook observation without procfs fallback.
    pub async fn next_event(&mut self) -> Result<ExecArgumentObservation, String> {
        loop {
            let mut ready = self
                .ring
                .readable_mut()
                .await
                .map_err(|error| format!("cannot read argument ring: {error}"))?;
            if let Some(record) = ready.get_inner_mut().next() {
                return ExecArgumentObservation::decode(&record);
            }
            // Tokio caches ring readiness. Clear it only after the ring is
            // observed empty; clearing after one record can strand queued
            // records until an unrelated wakeup arrives.
            ready.clear_ready();
        }
    }
}

impl ExecArgumentObservation {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != RECORD_BYTES {
            return Err("unexpected argument record size".to_owned());
        }
        let u64_at = |offset: usize| -> Result<u64, String> {
            Ok(u64::from_ne_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| "invalid argument u64")?,
            ))
        };
        let u32_at = |offset: usize| -> Result<u32, String> {
            Ok(u32::from_ne_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| "invalid argument u32")?,
            ))
        };
        let timestamp_ns = u64_at(0)?;
        let task_start_ns = u64_at(8)?;
        let self_exec_id = u64_at(16)?;
        let pid = u32_at(24)?;
        let tid = u32_at(28)?;
        let count = u32_at(32)? as usize;
        let truncated = match u32_at(36)? {
            0 => false,
            1 => true,
            _ => return Err("invalid argument truncation marker".to_owned()),
        };
        let graph_start_ns = u64_at(552)?;
        if pid == 0
            || pid != tid
            || timestamp_ns == 0
            || task_start_ns == 0
            || task_start_ns > timestamp_ns
            || graph_start_ns == 0
            || graph_start_ns > timestamp_ns
            || self_exec_id == 0
            || count == 0
            || count > ARGUMENT_BYTES
        {
            return Err("invalid argument identity or length".to_owned());
        }
        let quantum_ns = process_clock_tick_ns()
            .map_err(|error| format!("cannot determine process start clock tick: {error}"))?;
        let graph_start_canonical_ns = graph_start_ns / quantum_ns * quantum_ns;
        let raw = &bytes[40..40 + count];
        if !truncated && raw.last() != Some(&0) {
            return Err("complete argument range lacked final NUL".to_owned());
        }
        let complete = if truncated {
            raw.iter()
                .rposition(|byte| *byte == 0)
                .map_or(&[][..], |last_nul| &raw[..last_nul])
        } else {
            &raw[..raw.len() - 1]
        };
        let arguments = if complete.is_empty() && truncated {
            Vec::new()
        } else {
            complete
                .split(|byte| *byte == 0)
                .map(|argument| {
                    String::from_utf8(argument.to_vec())
                        .map_err(|_| "non-UTF-8 argument cannot be displayed losslessly".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        if arguments.len() > 256 {
            return Err("too many complete arguments".to_owned());
        }
        Ok(Self {
            generation_domain: super::selected_generation_domain(),
            timestamp_ns,
            task_start_ns,
            self_exec_id,
            graph_start_ns,
            graph_start_canonical_ns,
            pid,
            arguments,
            truncated,
        })
    }
}
