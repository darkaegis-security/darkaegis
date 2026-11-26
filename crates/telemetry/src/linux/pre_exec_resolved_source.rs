//! Opt-in continuous source candidate for the isolated combined exec object.
//!
//! A separately opted-in, observe-only daemon path can attach this source.
//! It captures metadata for all processes only after all hooks and the ring
//! consumer are ready; dropping
//! the source disables capture before its links are released. It does not
//! publish canonical events, feature vectors, or ML assessments.

use std::path::Path;

use aya::maps::{Array, MapData, RingBuf};
use aya::{Btf, Ebpf};
use tokio::io::unix::AsyncFd;

use super::{
    ResolvedExecEvent, ResolvedExecHealth, attach_fentry, attach_raw_tracepoint,
    decode_resolved_exec_ring_record, describe_error,
};

const WATCH_ALL_MAP: &str = "PRE_EXEC_IMAGE_WATCH_ALL";
const IMAGE_EVENTS_MAP: &str = "PRE_EXEC_IMAGE_EVENTS";
const IMAGE_LOSS_MAP: &str = "PRE_EXEC_IMAGE_LOSS";
const TARGET_LOSS_MAP: &str = "PRE_EXEC_TARGET_LOSS";

/// Separately attached, metadata-only candidate using one ordered ring.
/// Exact joins and canonical binding remain caller responsibilities.
pub struct LinuxResolvedExecEventSource {
    capture_switch: Array<MapData, u32>,
    events: AsyncFd<RingBuf<MapData>>,
    image_loss: Array<MapData, u64>,
    target_loss: Array<MapData, u64>,
    _ebpf: Ebpf,
}

impl LinuxResolvedExecEventSource {
    /// Attach the x86_64 CO-RE candidate. Default capture remains off until
    /// the final map write, after every hook, ring, and counter is ready.
    pub fn attach(object_path: &Path) -> Result<Self, String> {
        if !cfg!(target_arch = "x86_64") || libc::SYS_execve != 59 || libc::SYS_execveat != 322 {
            return Err("resolved exec source requires the x86_64 syscall ABI".to_owned());
        }
        let btf = Btf::from_sys_fs().map_err(|error| {
            describe_error(
                "kernel BTF is unavailable for resolved exec".to_owned(),
                &error,
            )
        })?;
        let mut ebpf = Ebpf::load_file(object_path).map_err(|error| {
            describe_error(
                format!(
                    "failed to load resolved exec object {}",
                    object_path.display()
                ),
                &error,
            )
        })?;
        attach_raw_tracepoint(&mut ebpf, "da_pre_exec_old_image", "sys_enter")?;
        attach_raw_tracepoint(&mut ebpf, "da_pre_exec_failed_return", "sys_exit")?;
        attach_raw_tracepoint(&mut ebpf, "da_pre_exec_new_image", "sched_process_exec")?;
        attach_fentry(
            &mut ebpf,
            "da_pre_exec_resolved_target",
            "security_bprm_check",
            &btf,
        )?;

        let map = ebpf
            .take_map(IMAGE_EVENTS_MAP)
            .ok_or_else(|| format!("resolved exec object lacks {IMAGE_EVENTS_MAP}"))?;
        let ring = RingBuf::try_from(map).map_err(|error| {
            describe_error(format!("{IMAGE_EVENTS_MAP} has the wrong map type"), &error)
        })?;
        let events = AsyncFd::new(ring).map_err(|error| {
            format!("failed to register {IMAGE_EVENTS_MAP} for polling: {error}")
        })?;
        let image_loss = take_array_u64(&mut ebpf, IMAGE_LOSS_MAP)?;
        let target_loss = take_array_u64(&mut ebpf, TARGET_LOSS_MAP)?;
        let capture_switch = Array::<_, u32>::try_from(
            ebpf.take_map(WATCH_ALL_MAP)
                .ok_or_else(|| format!("resolved exec object lacks {WATCH_ALL_MAP}"))?,
        )
        .map_err(|error| {
            describe_error(format!("{WATCH_ALL_MAP} has the wrong map type"), &error)
        })?;
        let mut source = Self {
            capture_switch,
            events,
            image_loss,
            target_loss,
            _ebpf: ebpf,
        };
        if source.current_health()? != ResolvedExecHealth::default() {
            return Err("resolved exec source started with nonzero loss".to_owned());
        }
        source.capture_switch.set(0, 1, 0).map_err(|error| {
            describe_error("cannot enable resolved exec capture".to_owned(), &error)
        })?;
        Ok(source)
    }

    /// Drain one record in kernel ring-delivery order, with current cumulative
    /// health. A caller must stop eligibility after any error or nonzero loss.
    pub async fn next_event(&mut self) -> Result<(ResolvedExecEvent, ResolvedExecHealth), String> {
        loop {
            let event = {
                let mut ready = self
                    .events
                    .readable_mut()
                    .await
                    .map_err(|error| format!("failed to poll {IMAGE_EVENTS_MAP}: {error}"))?;
                if let Some(item) = ready.get_inner_mut().next() {
                    Some(
                        decode_resolved_exec_ring_record(&item)
                            .map_err(|error| format!("invalid resolved exec record: {error}"))?,
                    )
                } else {
                    ready.clear_ready();
                    None
                }
            };
            if let Some(event) = event {
                return Ok((event, self.current_health()?));
            }
        }
    }

    /// Read cumulative source/read and ring loss from both contributing hooks.
    pub fn current_health(&self) -> Result<ResolvedExecHealth, String> {
        let image_read = read_counter(&self.image_loss, IMAGE_LOSS_MAP, 0)?;
        let target_read = read_counter(&self.target_loss, TARGET_LOSS_MAP, 0)?;
        let image_drop = read_counter(&self.image_loss, IMAGE_LOSS_MAP, 1)?;
        let target_drop = read_counter(&self.target_loss, TARGET_LOSS_MAP, 1)?;
        Ok(ResolvedExecHealth {
            source_read_failures: image_read.saturating_add(target_read),
            ring_drops: image_drop.saturating_add(target_drop),
            merge_order_failures: 0,
        })
    }
}

impl Drop for LinuxResolvedExecEventSource {
    fn drop(&mut self) {
        // Fail closed if the source is retired while its links still exist.
        // The object drop then detaches every hook.
        let _ = self.capture_switch.set(0, 0, 0);
    }
}

fn take_array_u64(ebpf: &mut Ebpf, name: &str) -> Result<Array<MapData, u64>, String> {
    Array::try_from(
        ebpf.take_map(name)
            .ok_or_else(|| format!("resolved exec object lacks {name}"))?,
    )
    .map_err(|error| describe_error(format!("{name} has the wrong map type"), &error))
}

fn read_counter(array: &Array<MapData, u64>, name: &str, index: u32) -> Result<u64, String> {
    array
        .get(&index, 0)
        .map_err(|error| describe_error(format!("cannot read {name}[{index}]"), &error))
}
