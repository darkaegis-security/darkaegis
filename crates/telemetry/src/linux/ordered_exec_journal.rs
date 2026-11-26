//! Local-only ordered-exec batch journal with a durability barrier.
//!
//! Records are staged without releasing work. A batch sync, fresh source-health
//! check, and confirmation sync release their transitions together. Replay
//! recovers only the confirmed prefix; it does not prove that the eBPF source
//! stayed attached between daemon runs or that no lifecycle records were lost
//! during a crash.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ordered_exec_work::{
    OrderedExecWorkCheckpoint, OrderedExecWorkGate, OrderedWorkTransition, validate_boot_session_id,
};
use super::{
    GraphExecCoverageRecord, GraphExecExitRecord, GraphExecFallbackRecord,
    GraphOrderedLifecycleRecord,
};

const JOURNAL_SCHEMA: u32 = 2;
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_BATCH_RECORDS: usize = 256;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalHeader {
    schema_version: u32,
    boot_session_id: String,
    attachment_epoch: [u8; 16],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalCommit {
    sequence: u64,
    records: Vec<JournalIdentity>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalConfirmation {
    sequence: u64,
    batch_digest: [u8; 32],
}

/// Exact identities needed by the replay gate, not canonical event content.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum JournalIdentity {
    Exec {
        timestamp_ns: u64,
        task_start_ns: u64,
        self_exec_id: u64,
        pid: u32,
    },
    Exit {
        timestamp_ns: u64,
        task_start_ns: u64,
        self_exec_id: u64,
        pid: u32,
    },
}

impl JournalIdentity {
    fn from_record(record: &GraphOrderedLifecycleRecord) -> Self {
        match record {
            GraphOrderedLifecycleRecord::Exec(record) => {
                let (timestamp_ns, task_start_ns, self_exec_id, pid) = match record {
                    GraphExecCoverageRecord::GraphPresent(value) => (
                        value.timestamp_ns,
                        value.task_start_ns,
                        value.self_exec_id,
                        value.pid,
                    ),
                    GraphExecCoverageRecord::ForkHistoryUnavailable(value) => (
                        value.timestamp_ns,
                        value.task_start_ns,
                        value.self_exec_id,
                        value.pid,
                    ),
                };
                Self::Exec {
                    timestamp_ns,
                    task_start_ns,
                    self_exec_id,
                    pid,
                }
            }
            GraphOrderedLifecycleRecord::Exit(value) => Self::Exit {
                timestamp_ns: value.timestamp_ns,
                task_start_ns: value.task_start_ns,
                self_exec_id: value.self_exec_id,
                pid: value.pid,
            },
        }
    }

    fn into_record(self) -> GraphOrderedLifecycleRecord {
        match self {
            Self::Exec {
                timestamp_ns,
                task_start_ns,
                self_exec_id,
                pid,
            } => GraphOrderedLifecycleRecord::Exec(
                GraphExecCoverageRecord::ForkHistoryUnavailable(GraphExecFallbackRecord {
                    timestamp_ns,
                    task_start_ns,
                    self_exec_id,
                    inode: 0,
                    device_major: 0,
                    device_minor: 0,
                    pid,
                    parent_pid: 0,
                    uid: 0,
                    gid: 0,
                    cgroup_id: 0,
                    command: String::new(),
                }),
            ),
            Self::Exit {
                timestamp_ns,
                task_start_ns,
                self_exec_id,
                pid,
            } => GraphOrderedLifecycleRecord::Exit(GraphExecExitRecord {
                timestamp_ns,
                task_start_ns,
                self_exec_id,
                pid,
            }),
        }
    }
}

fn validate_private_parent(path: &Path, owner_uid: u32) -> Result<(), String> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("ordered journal needs an absolute file path".to_owned());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "ordered journal has no parent directory".to_owned())?;
    let metadata = fs::symlink_metadata(parent)
        .map_err(|error| format!("cannot inspect ordered journal directory: {error}"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err("ordered journal directory is not owner-controlled".to_owned());
    }
    Ok(())
}

fn validate_file(file: &File, owner_uid: u32) -> Result<u64, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect opened ordered journal: {error}"))?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err("ordered journal file is not owner-only".to_owned());
    }
    if metadata.len() > MAX_JOURNAL_BYTES {
        return Err("ordered journal exceeds size limit".to_owned());
    }
    Ok(metadata.len())
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(value)
        .map_err(|error| format!("cannot encode ordered journal frame: {error}"))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err("ordered journal frame exceeds size limit".to_owned());
    }
    let length = u32::try_from(payload.len()).map_err(|error| error.to_string())?;
    let mut encoded = Vec::with_capacity(4 + payload.len() + 32);
    encoded.extend_from_slice(&length.to_le_bytes());
    encoded.extend_from_slice(&payload);
    encoded.extend_from_slice(&Sha256::digest(&payload));
    Ok(encoded)
}

fn decode_frame<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], String> {
    let remaining = bytes
        .get(*cursor..)
        .ok_or_else(|| "invalid ordered journal cursor".to_owned())?;
    let length_bytes: [u8; 4] = remaining
        .get(..4)
        .ok_or_else(|| "truncated ordered journal frame length".to_owned())?
        .try_into()
        .map_err(|_| "invalid ordered journal frame length".to_owned())?;
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err("invalid ordered journal frame size".to_owned());
    }
    let end = 4 + length;
    let payload = remaining
        .get(4..end)
        .ok_or_else(|| "truncated ordered journal payload".to_owned())?;
    let checksum = remaining
        .get(end..end + 32)
        .ok_or_else(|| "truncated ordered journal checksum".to_owned())?;
    if Sha256::digest(payload).as_slice() != checksum {
        return Err("ordered journal checksum mismatch".to_owned());
    }
    *cursor += end + 32;
    Ok(payload)
}

/// Durable prefix only. Source continuity after the last commit is unknown.
pub struct OrderedExecJournalReplay {
    /// Checkpoint constructed only from verified committed frames.
    pub checkpoint: OrderedExecWorkCheckpoint,
    /// Number of complete, sequence-checked batches.
    pub committed_batches: u64,
    /// Number of exact identities in those batches.
    pub committed_records: u64,
}

/// A local-only writer that never exposes staged work before a successful sync.
pub struct OrderedExecCommitJournal {
    file: File,
    gate: OrderedExecWorkGate,
    next_sequence: u64,
    batch_capacity: usize,
    pending_records: Vec<JournalIdentity>,
    pending_transitions: Vec<OrderedWorkTransition>,
    stopped: bool,
}

impl OrderedExecCommitJournal {
    /// Create a new owner-only journal and synchronize its header and directory.
    pub fn create(
        path: &Path,
        boot_session_id: &str,
        owner_uid: u32,
        attachment_epoch: [u8; 16],
        active_capacity: usize,
        boundary_capacity: usize,
        batch_capacity: usize,
    ) -> Result<Self, String> {
        validate_boot_session_id(boot_session_id)?;
        validate_private_parent(path, owner_uid)?;
        if !(1..=MAX_BATCH_RECORDS).contains(&batch_capacity) {
            return Err("ordered journal batch capacity is unsupported".to_owned());
        }
        let gate = OrderedExecWorkGate::new_with_boundary_capacity(
            attachment_epoch,
            active_capacity,
            boundary_capacity,
        )?;
        let mut file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| format!("cannot create ordered journal: {error}"))?;
        validate_file(&file, owner_uid)?;
        let header = JournalHeader {
            schema_version: JOURNAL_SCHEMA,
            boot_session_id: boot_session_id.to_owned(),
            attachment_epoch,
        };
        file.write_all(&encode_frame(&header)?)
            .map_err(|error| format!("cannot write ordered journal header: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot sync ordered journal header: {error}"))?;
        File::open(path.parent().ok_or("journal parent missing")?)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("cannot sync ordered journal directory: {error}"))?;
        Ok(Self {
            file,
            gate,
            next_sequence: 1,
            batch_capacity,
            pending_records: Vec::with_capacity(batch_capacity),
            pending_transitions: Vec::with_capacity(batch_capacity),
            stopped: false,
        })
    }

    /// Stage an exact observation. No transition is returned before `commit`.
    pub fn stage(
        &mut self,
        record: &GraphOrderedLifecycleRecord,
        source_healthy: bool,
    ) -> Result<(), String> {
        if self.stopped {
            return Err("ordered journal has stopped".to_owned());
        }
        if self.pending_records.len() >= self.batch_capacity {
            self.stopped = true;
            self.gate
                .stop_due_to_source("ordered journal batch capacity exceeded");
            return Err("ordered journal batch capacity exceeded".to_owned());
        }
        let transition = self.gate.observe(record, source_healthy).inspect_err(|_| {
            self.stopped = true;
        })?;
        self.pending_records
            .push(JournalIdentity::from_record(record));
        self.pending_transitions.push(transition);
        Ok(())
    }

    /// Sync one batch, check the source, then durably confirm it before release.
    ///
    /// The callback must read current source/ring health *after* the blocking
    /// sync. A pre-sync snapshot cannot account for drops during that pause.
    pub fn commit<F>(
        &mut self,
        source_healthy_after_sync: F,
    ) -> Result<Vec<OrderedWorkTransition>, String>
    where
        F: FnOnce() -> bool,
    {
        if self.stopped {
            return Err("ordered journal has stopped".to_owned());
        }
        if self.pending_records.is_empty() {
            return Ok(Vec::new());
        }
        let next_sequence = self.next_sequence.checked_add(1).ok_or_else(|| {
            self.stopped = true;
            self.gate
                .stop_due_to_source("ordered journal sequence exhausted");
            "ordered journal sequence exhausted".to_owned()
        })?;
        let frame = JournalCommit {
            sequence: self.next_sequence,
            records: self.pending_records.clone(),
        };
        let result = (|| {
            let encoded = encode_frame(&frame)?;
            let confirmation = JournalConfirmation {
                sequence: self.next_sequence,
                batch_digest: Sha256::digest(&encoded).into(),
            };
            let confirmation_frame = encode_frame(&confirmation)?;
            let current_bytes = self
                .file
                .metadata()
                .map_err(|error| format!("cannot inspect ordered journal size: {error}"))?
                .len();
            if current_bytes
                .saturating_add(encoded.len() as u64)
                .saturating_add(confirmation_frame.len() as u64)
                > MAX_JOURNAL_BYTES
            {
                return Err("ordered journal capacity exhausted without eviction".to_owned());
            }
            self.file
                .write_all(&encoded)
                .map_err(|error| format!("cannot append ordered journal batch: {error}"))?;
            self.file
                .sync_all()
                .map_err(|error| format!("cannot sync ordered journal batch: {error}"))?;
            Ok::<Vec<u8>, String>(confirmation_frame)
        })();
        let confirmation_frame = match result {
            Ok(frame) => frame,
            Err(error) => {
                self.stopped = true;
                self.gate.stop_due_to_source(&error);
                return Err(error);
            }
        };
        if !source_healthy_after_sync() {
            self.stopped = true;
            self.gate
                .stop_due_to_source("ordered journal source unhealthy after sync");
            return Err("ordered journal source unhealthy after sync".to_owned());
        }
        if let Err(error) = self
            .file
            .write_all(&confirmation_frame)
            .and_then(|()| self.file.sync_all())
            .map_err(|error| format!("cannot sync ordered journal confirmation: {error}"))
        {
            self.stopped = true;
            self.gate.stop_due_to_source(&error);
            return Err(error);
        }
        self.next_sequence = next_sequence;
        self.pending_records.clear();
        Ok(std::mem::take(&mut self.pending_transitions))
    }

    /// Number of records still withheld from callers.
    pub fn pending_records(&self) -> usize {
        self.pending_records.len()
    }

    /// Only the confirmed prefix can be inspected as committed state.
    pub fn committed_boundaries(&self) -> Result<usize, String> {
        if self.stopped || !self.pending_records.is_empty() {
            return Err("ordered journal has uncommitted or stopped work".to_owned());
        }
        Ok(self.gate.retained_boundaries())
    }

    /// Replay a protected confirmed prefix, refusing torn or reordered frames.
    ///
    /// This does not establish source continuity across a crash or daemon gap.
    pub fn replay_committed_prefix(
        path: &Path,
        boot_session_id: &str,
        owner_uid: u32,
        attachment_epoch: [u8; 16],
        active_capacity: usize,
        boundary_capacity: usize,
    ) -> Result<OrderedExecJournalReplay, String> {
        validate_boot_session_id(boot_session_id)?;
        validate_private_parent(path, owner_uid)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| format!("cannot open ordered journal: {error}"))?;
        validate_file(&file, owner_uid)?;
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read ordered journal: {error}"))?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err("ordered journal exceeds size limit".to_owned());
        }
        let mut cursor = 0;
        let header: JournalHeader = serde_json::from_slice(decode_frame(&bytes, &mut cursor)?)
            .map_err(|error| format!("cannot decode ordered journal header: {error}"))?;
        if header.schema_version != JOURNAL_SCHEMA
            || header.boot_session_id != boot_session_id
            || header.attachment_epoch != attachment_epoch
            || attachment_epoch == [0; 16]
        {
            return Err("ordered journal schema, boot, or epoch mismatch".to_owned());
        }
        let mut gate = OrderedExecWorkGate::new_with_boundary_capacity(
            attachment_epoch,
            active_capacity,
            boundary_capacity,
        )?;
        let mut batches = 0u64;
        let mut records = 0u64;
        let mut pending: Option<(JournalCommit, [u8; 32])> = None;
        while cursor < bytes.len() {
            if let Some((batch, digest)) = pending.take() {
                let confirmation: JournalConfirmation =
                    serde_json::from_slice(decode_frame(&bytes, &mut cursor)?)
                        .map_err(|error| format!("cannot decode journal confirmation: {error}"))?;
                if confirmation.sequence != batch.sequence || confirmation.batch_digest != digest {
                    return Err("ordered journal confirmation does not match batch".to_owned());
                }
                records = records
                    .checked_add(batch.records.len() as u64)
                    .ok_or("ordered journal record count overflow")?;
                for record in batch.records {
                    gate.observe(&record.into_record(), true)?;
                }
                batches += 1;
            } else {
                let start = cursor;
                let batch: JournalCommit =
                    serde_json::from_slice(decode_frame(&bytes, &mut cursor)?)
                        .map_err(|error| format!("cannot decode ordered journal batch: {error}"))?;
                if batch.sequence != batches + 1
                    || batch.records.is_empty()
                    || batch.records.len() > MAX_BATCH_RECORDS
                {
                    return Err("ordered journal batch order or size is invalid".to_owned());
                }
                pending = Some((batch, Sha256::digest(&bytes[start..cursor]).into()));
            }
        }
        Ok(OrderedExecJournalReplay {
            checkpoint: gate.checkpoint(boot_session_id)?,
            committed_batches: batches,
            committed_records: records,
        })
    }
}
