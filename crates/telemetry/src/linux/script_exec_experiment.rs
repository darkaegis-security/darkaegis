//! Kernel-script launch joins shared by the isolated probe and scoped observer.
//!
//! A successful kernel script-loader handoff plus matching final interpreter
//! installation establishes a launch chain, not execution of script statements.
//! Explicit `sh file`, inline input, runtime imports and later reopens remain
//! outside this contract. The production adapter independently binds canonical
//! exec evidence; the join itself publishes nothing and grants no response authority.

use std::collections::HashMap;
use std::path::Path;

use aya::maps::{Array, MapData, RingBuf};
use aya::programs::FExit;
use aya::{Btf, Ebpf};
use tokio::io::unix::AsyncFd;

use super::{
    ExecEntryEvidence, ExecFileIdentity, ExecSuccessEvidence, ResolvedExecEvent,
    ResolvedExecHealth, ResolvedTargetEvidence, attach_fentry, attach_raw_tracepoint,
    decode_resolved_exec_ring_record,
};

/// Maximum interpreter handoffs accepted for one launch. More are unavailable.
pub const MAX_SCRIPT_HANDOFFS: usize = 4;

/// Source-time metadata from a successful `load_script` return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptHandoff {
    /// Monotonic kernel time of the handoff.
    pub timestamp_ns: u64,
    /// Exact calling task birth; this experiment accepts group leaders only.
    pub task_start_ns: u64,
    /// Old image execution epoch, before replacement.
    pub self_exec_id: u64,
    /// Exact thread-group ID.
    pub pid: u32,
    /// Calling thread ID.
    pub tid: u32,
    /// Old installed image.
    pub old_image: ExecFileIdentity,
    /// Checked script file, without content or a path guess.
    pub script: ExecFileIdentity,
    /// Interpreter opened by the kernel script loader.
    pub interpreter: ExecFileIdentity,
    /// Old image mode at handoff.
    pub old_mode: u32,
    /// Script mode at handoff.
    pub script_mode: u32,
    /// Interpreter mode at handoff.
    pub interpreter_mode: u32,
}

/// One record from a single ordered, metadata-only source ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptExecRecord {
    /// Existing exact entry, binary check, success, failure or retirement.
    Lifecycle(ResolvedExecEvent),
    /// Kernel script-loader success before final image installation.
    Handoff(ScriptHandoff),
}

fn regular(mode: u32) -> bool {
    mode & 0o170000 == 0o100000 && mode & !0xffff == 0
}

fn valid_file(file: ExecFileIdentity) -> bool {
    file.inode != 0
}

/// Decode exact record sizes; unknown/truncated/invalid records are refused.
pub fn decode_script_exec_record(bytes: &[u8]) -> Result<ScriptExecRecord, &'static str> {
    if bytes.len() != 96 {
        return decode_resolved_exec_ring_record(bytes).map(ScriptExecRecord::Lifecycle);
    }
    let u64_at = |i| u64::from_ne_bytes(bytes[i..i + 8].try_into().expect("fixed wire bounds"));
    let u32_at = |i| u32::from_ne_bytes(bytes[i..i + 4].try_into().expect("fixed wire bounds"));
    let file = |ino, dev| ExecFileIdentity {
        inode: u64_at(ino),
        device_major: u32_at(dev),
        device_minor: u32_at(dev + 4),
    };
    let event = ScriptHandoff {
        timestamp_ns: u64_at(0),
        task_start_ns: u64_at(8),
        self_exec_id: u64_at(16),
        old_image: file(24, 56),
        script: file(32, 64),
        interpreter: file(40, 72),
        pid: u32_at(48),
        tid: u32_at(52),
        old_mode: u32_at(80),
        script_mode: u32_at(84),
        interpreter_mode: u32_at(88),
    };
    if u32_at(92) != 0 || !valid_handoff(event) {
        return Err("script_launch_wire_invalid");
    }
    Ok(ScriptExecRecord::Handoff(event))
}

fn valid_handoff(h: ScriptHandoff) -> bool {
    h.pid != 0
        && h.tid != 0
        && h.task_start_ns != 0
        && h.self_exec_id != 0
        && h.timestamp_ns > h.task_start_ns
        && [h.old_image, h.script, h.interpreter]
            .into_iter()
            .all(valid_file)
        && [h.old_mode, h.script_mode, h.interpreter_mode]
            .into_iter()
            .all(regular)
}

/// Confirmed kernel interpreter launch. Not proof that script statements ran.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelScriptLaunch {
    /// Independent syscall-entry identity and old epoch.
    pub entry: ExecEntryEvidence,
    /// Ordered successful kernel script-to-interpreter handoffs.
    pub handoffs: Vec<ScriptHandoff>,
    /// Independently observed successful final interpreter installation.
    pub success: ExecSuccessEvidence,
}

struct Pending {
    entry: ExecEntryEvidence,
    checked: Option<ResolvedTargetEvidence>,
    handoffs: Vec<ScriptHandoff>,
    expected: Option<(ExecFileIdentity, u32)>,
    last_time: u64,
}

/// Bounded conservative join. Any uncertain input poisons this attachment;
/// a new attachment is required to recover. No PID-only or nearest-time join.
pub struct ScriptLaunchJoin {
    capacity: usize,
    pending: HashMap<u32, Pending>,
    poisoned: bool,
    last_source_time: u64,
}

impl ScriptLaunchJoin {
    /// Create a bounded join with at most 4096 pending attempts.
    pub fn new(capacity: usize) -> Result<Self, &'static str> {
        if !(1..=4096).contains(&capacity) {
            return Err("script_launch_capacity_invalid");
        }
        Ok(Self {
            capacity,
            pending: HashMap::new(),
            poisoned: false,
            last_source_time: 0,
        })
    }

    /// Feed one record and cumulative loss. A loss cannot be cleared by a later
    /// clean-looking snapshot. Ordinary ELF/interpreter launches return none.
    pub fn observe(
        &mut self,
        record: ScriptExecRecord,
        health: ResolvedExecHealth,
    ) -> Result<Option<KernelScriptLaunch>, &'static str> {
        if self.poisoned {
            return Err("script_launch_source_poisoned");
        }
        let timestamp = match record {
            ScriptExecRecord::Handoff(e) => Some(e.timestamp_ns),
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Entry(e)) => Some(e.timestamp_ns),
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Target(e)) => Some(e.timestamp_ns),
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Success(e)) => Some(e.timestamp_ns),
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Failure(e)) => Some(e.timestamp_ns),
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Exit(_)) => None,
        };
        let result = if health != ResolvedExecHealth::default() {
            Err("script_launch_source_loss")
        } else if timestamp.is_some_and(|time| time <= self.last_source_time) {
            Err("script_launch_source_order_invalid")
        } else {
            if let Some(time) = timestamp {
                self.last_source_time = time;
            }
            self.join(record)
        };
        if result.is_err() {
            self.pending.clear();
            self.poisoned = true;
        }
        result
    }

    fn join(
        &mut self,
        record: ScriptExecRecord,
    ) -> Result<Option<KernelScriptLaunch>, &'static str> {
        if let ScriptExecRecord::Lifecycle(ResolvedExecEvent::Entry(e)) = record {
            if e.pid == 0
                || e.tid != e.pid
                || e.task_start_ns == 0
                || e.self_exec_id == 0
                || e.timestamp_ns <= e.task_start_ns
                || !valid_file(e.old_image)
            {
                return Err("script_launch_entry_unsupported");
            }
            if self.pending.contains_key(&e.pid) {
                return Err("script_launch_attempt_ambiguous");
            }
            if self.pending.len() >= self.capacity {
                return Err("script_launch_capacity_exceeded");
            }
            self.pending.insert(
                e.pid,
                Pending {
                    entry: e,
                    checked: None,
                    handoffs: Vec::new(),
                    expected: None,
                    last_time: e.timestamp_ns,
                },
            );
            return Ok(None);
        }
        if let ScriptExecRecord::Lifecycle(ResolvedExecEvent::Exit(e)) = record {
            if self
                .pending
                .get(&e.pid)
                .is_some_and(|p| p.entry.task_start_ns == e.task_start_ns)
            {
                self.pending.remove(&e.pid);
            }
            return Ok(None);
        }
        let (pid, birth, epoch, time) = match record {
            ScriptExecRecord::Handoff(e) => {
                (e.pid, e.task_start_ns, e.self_exec_id, e.timestamp_ns)
            }
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Target(e)) => {
                (e.pid, e.task_start_ns, e.self_exec_id, e.timestamp_ns)
            }
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Failure(e)) => {
                (e.pid, e.task_start_ns, e.self_exec_id, e.timestamp_ns)
            }
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Success(e)) => {
                (e.pid, e.task_start_ns, e.self_exec_id, e.timestamp_ns)
            }
            _ => unreachable!("entry and retirement handled above"),
        };
        let mut p = self
            .pending
            .remove(&pid)
            .ok_or("script_launch_attempt_missing")?;
        let success = matches!(
            record,
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Success(_))
        );
        let expected_epoch = if success {
            p.entry.self_exec_id.checked_add(1)
        } else {
            Some(p.entry.self_exec_id)
        };
        if birth != p.entry.task_start_ns || expected_epoch != Some(epoch) || time <= p.last_time {
            return Err("script_launch_identity_or_order_mismatch");
        }
        match record {
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Target(t)) => {
                if t.tid != p.entry.tid
                    || t.old_image != p.entry.old_image
                    || !regular(t.old_mode)
                    || !regular(t.target_mode)
                    || !valid_file(t.target)
                    || p.checked.is_some()
                    || p.expected
                        .is_some_and(|expected| expected != (t.target, t.target_mode))
                {
                    return Err("script_launch_target_mismatch");
                }
                p.expected = None;
                p.checked = Some(t);
            }
            ScriptExecRecord::Handoff(h) => {
                let t = p.checked.take().ok_or("script_launch_target_missing")?;
                if !valid_handoff(h)
                    || h.tid != p.entry.tid
                    || h.old_image != p.entry.old_image
                    || (h.script, h.script_mode) != (t.target, t.target_mode)
                    || h.old_mode != t.old_mode
                    || p.expected.is_some()
                    || p.handoffs.len() >= MAX_SCRIPT_HANDOFFS
                    || h.interpreter == h.script
                    || p.handoffs.iter().any(|old| old.script == h.interpreter)
                {
                    return Err("script_launch_handoff_mismatch");
                }
                p.expected = Some((h.interpreter, h.interpreter_mode));
                p.handoffs.push(h);
            }
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Success(s)) => {
                let t = p.checked.ok_or("script_launch_final_target_missing")?;
                if p.expected.is_some() || s.new_image != t.target || !valid_file(s.new_image) {
                    return Err("script_launch_final_image_mismatch");
                }
                return Ok(if p.handoffs.is_empty() {
                    None
                } else {
                    Some(KernelScriptLaunch {
                        entry: p.entry,
                        handoffs: p.handoffs,
                        success: s,
                    })
                });
            }
            ScriptExecRecord::Lifecycle(ResolvedExecEvent::Failure(f)) => {
                if f.tid != p.entry.tid
                    || f.old_image != p.entry.old_image
                    || !(-4095..=-1).contains(&f.result)
                {
                    return Err("script_launch_failure_mismatch");
                }
                return Ok(None);
            }
            _ => unreachable!("entry and retirement handled above"),
        }
        p.last_time = time;
        self.pending.insert(pid, p);
        Ok(None)
    }
}

/// Temporary source selecting exactly one owned TGID, never all processes.
/// Missing BTF/function/trampoline support refuses this source with an error;
/// callers must not infer support from distribution or kernel version strings.
pub struct LinuxScriptLaunchSource {
    watch: Array<MapData, u32>,
    events: AsyncFd<RingBuf<MapData>>,
    image_loss: Array<MapData, u64>,
    target_loss: Array<MapData, u64>,
    _object: Ebpf,
}

impl LinuxScriptLaunchSource {
    /// Attach while capture is disabled. Only native x86-64 syscall ABI is
    /// qualified by the inherited entry source; other ABIs are unavailable.
    pub fn attach(path: &Path) -> Result<Self, String> {
        if !qualified_syscall_abi(std::env::consts::ARCH, libc::SYS_execve, libc::SYS_execveat) {
            return Err("script_launch_unavailable: native x86-64 ABI required".to_owned());
        }
        Self::attach_inner(path).map_err(|e| format!("script_launch_unavailable: {e}"))
    }

    fn attach_inner(path: &Path) -> Result<Self, String> {
        let btf = Btf::from_sys_fs().map_err(|e| e.to_string())?;
        let mut object = Ebpf::load_file(path).map_err(|e| e.to_string())?;
        let script: &mut FExit = object
            .program_mut("da_script_handoff")
            .ok_or("missing script handoff program")?
            .try_into()
            .map_err(|e: aya::programs::ProgramError| e.to_string())?;
        script
            .load("load_script", &btf)
            .map_err(|e| format!("load_script fexit: {e:?}"))?;
        script.attach().map_err(|e| e.to_string())?;
        attach_raw_tracepoint(&mut object, "da_pre_exec_old_image", "sys_enter")?;
        attach_raw_tracepoint(&mut object, "da_pre_exec_failed_return", "sys_exit")?;
        attach_raw_tracepoint(&mut object, "da_pre_exec_new_image", "sched_process_exec")?;
        attach_fentry(
            &mut object,
            "da_pre_exec_resolved_target",
            "security_bprm_check",
            &btf,
        )?;
        let watch = Array::try_from(
            object
                .take_map("PRE_EXEC_IMAGE_WATCH_PID")
                .ok_or("missing PID selector")?,
        )
        .map_err(|e| e.to_string())?;
        let all: Array<_, u32> = Array::try_from(
            object
                .take_map("PRE_EXEC_IMAGE_WATCH_ALL")
                .ok_or("missing capture switch")?,
        )
        .map_err(|e| e.to_string())?;
        if all.get(&0, 0).map_err(|e| e.to_string())? != 0 {
            return Err("all-process capture must stay disabled".to_owned());
        }
        let events = RingBuf::try_from(
            object
                .take_map("PRE_EXEC_IMAGE_EVENTS")
                .ok_or("missing events")?,
        )
        .map_err(|e| e.to_string())?;
        let counters = |obj: &mut Ebpf, name| {
            Array::<_, u64>::try_from(obj.take_map(name).ok_or("missing counters")?)
                .map_err(|e| e.to_string())
        };
        let image_loss = counters(&mut object, "PRE_EXEC_IMAGE_LOSS")?;
        let target_loss = counters(&mut object, "PRE_EXEC_TARGET_LOSS")?;
        Ok(Self {
            watch,
            events: AsyncFd::new(events).map_err(|e| e.to_string())?,
            image_loss,
            target_loss,
            _object: object,
        })
    }

    /// Select one held, caller-owned group leader after all hooks are ready.
    pub fn select_pid(&mut self, pid: u32) -> Result<(), String> {
        if pid == 0 || self.watch.get(&0, 0).map_err(|e| e.to_string())? != 0 {
            return Err("selector requires one fresh nonzero owned PID".to_owned());
        }
        self.watch.set(0, pid, 0).map_err(|e| e.to_string())
    }

    /// Read current cumulative failures from every contributing hook/ring.
    pub fn health(&self) -> Result<ResolvedExecHealth, String> {
        let count = |a: &Array<MapData, u64>, i| a.get(&i, 0).map_err(|e| e.to_string());
        Ok(ResolvedExecHealth {
            source_read_failures: count(&self.image_loss, 0)?
                .saturating_add(count(&self.target_loss, 0)?),
            ring_drops: count(&self.image_loss, 1)?.saturating_add(count(&self.target_loss, 1)?),
            merge_order_failures: 0,
        })
    }

    /// Read one exact-size record with cumulative source health.
    pub async fn next_event(&mut self) -> Result<(ScriptExecRecord, ResolvedExecHealth), String> {
        loop {
            let event = {
                let mut ready = self
                    .events
                    .readable_mut()
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(item) = ready.get_inner_mut().next() {
                    Some(decode_script_exec_record(&item).map_err(str::to_owned)?)
                } else {
                    ready.clear_ready();
                    None
                }
            };
            if let Some(event) = event {
                return Ok((event, self.health()?));
            }
        }
    }
}

fn qualified_syscall_abi(architecture: &str, execve: libc::c_long, execveat: libc::c_long) -> bool {
    architecture == "x86_64" && execve == 59 && execveat == 322
}

impl Drop for LinuxScriptLaunchSource {
    fn drop(&mut self) {
        let _ = self.watch.set(0, 0, 0);
    }
}
