//! Optional observation. Runs only on the image inspection worker, after
//! ordinary image evidence has been captured. Never opens the resolved name.

use super::{File, FileExt, MetadataExt, ProcessExecEvent, ProcessPlatformMetadata, fs};
use darkaegis_events::{EXECUTABLE_DIGEST_MAX_BYTES, ExecutableFingerprint};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Disposition for one inspected image when no digest was published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageMeasurementSkip {
    /// No exact kernel file identity or actor was available.
    Unverified,
    /// The per-file byte cap was exceeded.
    Oversized,
    /// The collector's byte allowance would have been exceeded.
    ReadBudget,
    /// The image changed, the descriptor failed or the read ran out of time.
    Incomplete,
}

/// Limits additional I/O for one serial image collector. A busy worker skips
/// a measurement and still publishes the ordinary image metadata.
#[derive(Debug)]
pub struct ImageMeasurement {
    since: Instant,
    remaining: u64,
    last_skip: Option<ImageMeasurementSkip>,
}

const READ_BUDGET: u64 = 32 * 1024 * 1024;
const READ_DURATION: Duration = Duration::from_millis(80);

impl Default for ImageMeasurement {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            remaining: READ_BUDGET,
            last_skip: None,
        }
    }
}

fn same_revision(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.is_file()
        && b.is_file()
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.nlink() == b.nlink()
}

impl ImageMeasurement {
    /// Only applies to a completed image inspection.
    pub fn last_skip(&self) -> Option<ImageMeasurementSkip> {
        self.last_skip
    }

    pub(super) fn measure(
        &mut self,
        exec: &ProcessExecEvent,
        file: &File,
        before: &fs::Metadata,
    ) -> Option<ExecutableFingerprint> {
        self.last_skip = Some(ImageMeasurementSkip::Unverified);
        let ProcessPlatformMetadata::Linux(source) = exec.platform.as_ref()? else {
            return None;
        };
        let proof = source.kernel_exec_proof?;
        let kernel_file = proof.main_executable_file?;
        let clock = exec.timestamp.source_monotonic_ns?;
        if !before.is_file()
            || before.len() == 0
            || kernel_file.inode != before.ino()
            || kernel_file.device_major != libc::major(before.dev())
            || kernel_file.device_minor != libc::minor(before.dev())
            || proof.task_start_monotonic_ns > clock
            || source.tid != exec.process.pid
            || !darkaegis_events::valid_boot_session_id(&exec.host.boot_session_id)
            || exec.event_id
                != format!(
                    "exec:{}:{clock}:{}:{}",
                    exec.host.boot_session_id, exec.process.pid, source.tid
                )
        {
            return None;
        }
        let uid = exec.user.user_id.parse().ok()?;
        let gid = exec
            .user
            .primary_group_id
            .as_deref()
            .map(str::parse)
            .transpose()
            .ok()?;
        if before.len() > EXECUTABLE_DIGEST_MAX_BYTES {
            self.last_skip = Some(ImageMeasurementSkip::Oversized);
            return None;
        }
        if self.since.elapsed() >= Duration::from_secs(1) {
            *self = Self::default();
        }
        self.last_skip = Some(ImageMeasurementSkip::ReadBudget);
        self.remaining = self.remaining.checked_sub(before.len())?;
        self.last_skip = Some(ImageMeasurementSkip::Incomplete);
        let start = Instant::now();
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut offset = 0;
        while offset < before.len() {
            if start.elapsed() >= READ_DURATION {
                return None;
            }
            let size = (before.len() - offset).min(buffer.len() as u64) as usize;
            file.read_exact_at(&mut buffer[..size], offset).ok()?;
            hash.update(&buffer[..size]);
            offset += size as u64;
        }
        if !same_revision(before, &file.metadata().ok()?) {
            return None;
        }
        use std::fmt::Write;
        let mut sha256 = String::with_capacity(64);
        for byte in hash.finalize().iter() {
            write!(&mut sha256, "{byte:02x}").ok()?;
        }
        self.last_skip = None;
        Some(ExecutableFingerprint {
            sha256,
            size_bytes: offset,
            exec_event_id: exec.event_id.clone(),
            uid,
            gid,
        })
    }
}
