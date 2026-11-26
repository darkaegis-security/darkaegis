//! Protected local storage for an observe-only ordered-exec restart checkpoint.
//!
//! This component does not schedule writes or attach a collector. A future
//! daemon caller must commit after each accepted lifecycle record and stop the
//! observer on failure. Even then, downtime reconciliation and a publication
//! barrier remain necessary before graph ownership can be considered.

use std::path::PathBuf;

use darkaegis_storage::{load_protected_json, store_protected_json};

use super::ordered_exec_work::{
    OrderedExecWorkCheckpoint, OrderedExecWorkGate, validate_boot_session_id,
};

const MAX_CHECKPOINT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ACTIVE_WORK: usize = 4_096;
const MAX_EXIT_BOUNDARIES: usize = 65_536;

/// Explicit local checkpoint policy; constructing it does not enable capture.
pub struct OrderedExecCheckpointStore {
    path: PathBuf,
    boot_session_id: String,
    owner_uid: u32,
    active_capacity: usize,
    boundary_capacity: usize,
}

impl OrderedExecCheckpointStore {
    /// Validate the path and configured state limits before any file access.
    pub fn new(
        path: PathBuf,
        boot_session_id: String,
        owner_uid: u32,
        active_capacity: usize,
        boundary_capacity: usize,
    ) -> Result<Self, String> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err("ordered checkpoint path must be an absolute file path".to_owned());
        }
        validate_boot_session_id(&boot_session_id)?;
        if !(1..=MAX_ACTIVE_WORK).contains(&active_capacity)
            || !(1..=MAX_EXIT_BOUNDARIES).contains(&boundary_capacity)
        {
            return Err("ordered checkpoint capacities are outside supported limits".to_owned());
        }
        Ok(Self {
            path,
            boot_session_id,
            owner_uid,
            active_capacity,
            boundary_capacity,
        })
    }

    /// Restore matching protected state or create a fresh attachment gate.
    ///
    /// Malformed, weakly protected, cross-boot, same-epoch, and over-capacity
    /// state is refused rather than treated as a missing checkpoint.
    pub fn load_or_new(
        &self,
        attachment_epoch: [u8; 16],
    ) -> Result<(OrderedExecWorkGate, bool), String> {
        let saved: Option<OrderedExecWorkCheckpoint> =
            load_protected_json(&self.path, MAX_CHECKPOINT_BYTES, self.owner_uid)
                .map_err(|error| format!("failed to load ordered checkpoint: {error}"))?;
        match saved {
            Some(checkpoint) => OrderedExecWorkGate::from_checkpoint(
                attachment_epoch,
                self.active_capacity,
                self.boundary_capacity,
                &self.boot_session_id,
                checkpoint,
            )
            .map(|gate| (gate, true)),
            None => OrderedExecWorkGate::new_with_boundary_capacity(
                attachment_epoch,
                self.active_capacity,
                self.boundary_capacity,
            )
            .map(|gate| (gate, false)),
        }
    }

    /// Atomically replace and synchronize one valid checkpoint.
    ///
    /// Any failure stops this gate, so the caller cannot silently continue
    /// observing with a state file that no longer reflects accepted records.
    pub fn commit(&self, gate: &mut OrderedExecWorkGate) -> Result<usize, String> {
        let result = gate
            .checkpoint(&self.boot_session_id)
            .and_then(|checkpoint| {
                store_protected_json(
                    &self.path,
                    &checkpoint,
                    MAX_CHECKPOINT_BYTES,
                    self.owner_uid,
                )
                .map_err(|error| format!("failed to persist ordered checkpoint: {error}"))
            });
        if result.is_err() {
            gate.stop_due_to_source("ordered checkpoint persistence failed");
        }
        result
    }
}
