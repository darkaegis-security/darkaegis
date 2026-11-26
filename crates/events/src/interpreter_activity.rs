//! Explicitly qualified interpreter observations, separated from detections.
use super::*;

/// Exact regular-file identity at the source operation, without content proof.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InterpreterFileIdentity {
    /// Linux superblock device major.
    pub device_major: u32,
    /// Linux superblock device minor.
    pub device_minor: u32,
    /// Exact inode, transported as decimal text without JavaScript rounding.
    #[serde(with = "decimal")]
    pub inode: u64,
    /// Source-time inode type/permission bits.
    pub mode: u32,
}
impl InterpreterFileIdentity {
    fn valid(self) -> bool {
        self.inode > 0 && self.mode & 0o170000 == 0o100000 && self.mode & !0xffff == 0
    }
}

/// One kernel-confirmed script-to-interpreter delegation.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InterpreterHandoff {
    /// The script object selected by the kernel loader.
    pub script: InterpreterFileIdentity,
    /// The interpreter actually opened by that loader.
    pub interpreter: InterpreterFileIdentity,
    /// Kernel handoff time, not user-code execution time.
    #[serde(with = "decimal")]
    pub source_monotonic_ns: u64,
}

/// Explicit administrator-selected, pinned runtime grammar.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum InterpreterRuntimeProfile {
    /// Shell direct file invocation, optionally preceded by `--`.
    ShellDirectFile,
    /// CPython direct file invocation, optionally preceded by `--`.
    CpythonDirectFile,
}

/// Distinct evidence contracts. Neither variant proves script statements ran.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InterpreterEvidence {
    /// Kernel loader delegated a script and successfully installed an interpreter.
    KernelScriptLaunch {
        /// Original kernel-copied requested name of the outer script, if complete.
        /// Relative names and symlinks remain explicitly distinct from resolved objects.
        requested_path: Option<FilePath>,
        /// Exact successful loader chain, at most four handoffs.
        handoffs: Vec<InterpreterHandoff>,
        /// Syscall entry before any handoff.
        #[serde(with = "decimal")]
        entry_monotonic_ns: u64,
    },
    /// The file operand of a qualified invocation was opened and positively read.
    InputRead {
        /// Lossless original operand/open name; not an invented resolved path.
        operand: FilePath,
        /// Explicit grammar bound to a verified interpreter descriptor.
        profile: InterpreterRuntimeProfile,
        /// Expected and revalidated main-runtime SHA-256, not script content.
        interpreter_sha256: String,
        /// Actual resolved input object from the same held open file.
        input_file: InterpreterFileIdentity,
        /// Per-attachment opaque open-file token, never a kernel pointer.
        #[serde(with = "decimal")]
        open_handle: u64,
        /// Independent successful interpreter exec observation.
        #[serde(with = "decimal")]
        exec_monotonic_ns: u64,
        /// Source time of the resolved successful open.
        #[serde(with = "decimal")]
        opened_monotonic_ns: u64,
    },
}

/// Canonical metadata-only observation, bound to an independently captured exec.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InterpreterActivityEvent {
    /// Exact process-domain schema; currently 5 only.
    pub schema_version: u32,
    /// Unique source identifier including boot, actor and attachment.
    pub event_id: String,
    /// Delivery wall time and actual final-success/read monotonic source time.
    #[serde(with = "timestamp_wire")]
    pub timestamp: EventTimestamp,
    /// Original host and boot scope.
    pub host: HostIdentity,
    /// Exact kernel process birth; legacy identities cannot admit this evidence.
    pub process: ProcessIdentity,
    /// Independently normalized successful exec anchoring this observation.
    pub exec_event_id: String,
    /// Exact successful execution epoch, transported losslessly.
    #[serde(with = "decimal")]
    pub execution_epoch: u64,
    /// Installed interpreter object, not a basename-based trust decision.
    pub interpreter: InterpreterFileIdentity,
    /// Observation contract, with no alert, maliciousness or response verdict.
    pub evidence: InterpreterEvidence,
}

impl InterpreterActivityEvent {
    pub(super) fn validate(&self) -> Result<(), EventValidationError> {
        let fail = |message| EventValidationError::new("interpreter_activity", message);
        validate_generation_schema(self.schema_version, &self.host, [&self.process])?;
        if self.schema_version != EXACT_PROCESS_IDENTITY_SCHEMA_VERSION
            || self.host.operating_system != OperatingSystem::Linux
            || self.process.generation_domain
                != ProcessGenerationDomain::LinuxTaskBirthMonotonicNsV1
            || !valid_boot_session_id(&self.host.boot_session_id)
            || self.timestamp.observed_unix_ns == 0
            || self.execution_epoch == 0
            || !self.interpreter.valid()
        {
            return Err(fail(
                "requires exact Linux identity, an execution epoch and regular interpreter object",
            ));
        }
        validate_event_identifier("event_id", &self.event_id)?;
        validate_event_identifier("exec_event_id", &self.exec_event_id)?;
        if source_event_boot_session_id(&self.event_id) != Some(self.host.boot_session_id.as_str())
            || !self.exec_event_id.starts_with("exec:")
            || source_event_boot_session_id(&self.exec_event_id)
                != Some(self.host.boot_session_id.as_str())
        {
            return Err(fail(
                "source and exec identifiers must retain the same boot",
            ));
        }
        if let Some(id) = &self.host.host_id {
            validate_event_identifier("host.host_id", id)?;
        }
        validate_process_identity("process", &self.process)?;
        let birth = self
            .process
            .start_time_monotonic_ns
            .ok_or_else(|| fail("requires exact process birth"))?;
        let end = self
            .timestamp
            .source_monotonic_ns
            .filter(|v| *v > birth)
            .ok_or_else(|| fail("requires actual source time after birth"))?;
        let parts = self.event_id.split(':').collect::<Vec<_>>();
        let exec_parts = self.exec_event_id.split(':').collect::<Vec<_>>();
        if parts.first() != Some(&"interpreter")
            || parts.get(2).is_none_or(|value| *value != end.to_string())
            || parts.get(3).and_then(|p| p.parse::<u32>().ok()) != Some(self.process.pid)
            || exec_parts.get(3).and_then(|p| p.parse::<u32>().ok()) != Some(self.process.pid)
        {
            return Err(fail(
                "source identifiers must match this process and the actual source clock",
            ));
        }
        let path = |value: &FilePath| -> Result<(), EventValidationError> {
            value.validate()?;
            if !matches!(value, FilePath::UnixBytes {value,..} if value.len()<=511) {
                return Err(fail(
                    "Linux input names require at most 511 lossless Unix bytes",
                ));
            }
            Ok(())
        };
        match &self.evidence {
            InterpreterEvidence::KernelScriptLaunch {
                requested_path,
                handoffs,
                entry_monotonic_ns,
            } => {
                if *entry_monotonic_ns <= birth || handoffs.is_empty() || handoffs.len() > 4 {
                    return Err(fail("requires one to four ordered handoffs after entry"));
                }
                if let Some(value) = requested_path {
                    path(value)?;
                }
                let mut previous = *entry_monotonic_ns;
                for (index, handoff) in handoffs.iter().enumerate() {
                    if !handoff.script.valid()
                        || !handoff.interpreter.valid()
                        || handoff.script == handoff.interpreter
                        || handoff.source_monotonic_ns <= previous
                        || handoff.source_monotonic_ns >= end
                        || (index > 0 && handoffs[index - 1].interpreter != handoff.script)
                        || handoffs[..index]
                            .iter()
                            .any(|old| old.script == handoff.interpreter)
                    {
                        return Err(fail("handoff chain is inconsistent, cyclic or unordered"));
                    }
                    previous = handoff.source_monotonic_ns;
                }
                if handoffs
                    .last()
                    .is_none_or(|h| h.interpreter != self.interpreter)
                {
                    return Err(fail(
                        "final installed interpreter differs from loader chain",
                    ));
                }
            }
            InterpreterEvidence::InputRead {
                operand,
                interpreter_sha256,
                input_file,
                open_handle,
                exec_monotonic_ns,
                opened_monotonic_ns,
                ..
            } => {
                path(operand)?;
                if interpreter_sha256.len() != 64
                    || !interpreter_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || !input_file.valid()
                    || *open_handle == 0
                    || *exec_monotonic_ns <= birth
                    || *opened_monotonic_ns <= *exec_monotonic_ns
                    || end <= *opened_monotonic_ns
                {
                    return Err(fail(
                        "requires pinned runtime, exact open handle and ordered exec/open/positive read",
                    ));
                }
            }
        }
        Ok(())
    }
    /// Concise observation wording shared by local command and console views.
    pub fn summary(&self) -> String {
        match &self.evidence {
            InterpreterEvidence::KernelScriptLaunch { requested_path, .. } => format!(
                "Interpreter launch confirmed · {}",
                requested_path
                    .as_ref()
                    .map(FilePath::escaped_display)
                    .unwrap_or_else(|| "script path unavailable".into())
            ),
            InterpreterEvidence::InputRead { operand, .. } => {
                format!("Interpreter input read · {}", operand.escaped_display())
            }
        }
    }
    /// Material evidence limit, never rewritten as an execution/benign verdict.
    pub fn limitation(&self) -> &'static str {
        match self.evidence {
            InterpreterEvidence::KernelScriptLaunch { .. } => {
                "The kernel launched the interpreter. This does not confirm that script statements ran."
            }
            InterpreterEvidence::InputRead { .. } => {
                "The interpreter read its file operand. This does not confirm statement execution or unchanged file contents."
            }
        }
    }
}

pub(super) mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        let value = text.parse::<u64>().map_err(serde::de::Error::custom)?;
        if value.to_string() != text {
            return Err(serde::de::Error::custom(
                "requires canonical unsigned decimal text",
            ));
        }
        Ok(value)
    }
}
pub(super) mod timestamp_wire {
    use super::*;
    use serde::{Deserializer, Serializer};
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        observed_unix_ns: u64,
        source_monotonic_ns: Option<String>,
    }
    pub fn serialize<S: Serializer>(value: &EventTimestamp, s: S) -> Result<S::Ok, S::Error> {
        Wire {
            observed_unix_ns: value.observed_unix_ns,
            source_monotonic_ns: value.source_monotonic_ns.map(|n| n.to_string()),
        }
        .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<EventTimestamp, D::Error> {
        let wire = Wire::deserialize(d)?;
        let mono = wire
            .source_monotonic_ns
            .map(|s| {
                let n = s.parse::<u64>().map_err(serde::de::Error::custom)?;
                if n.to_string() != s {
                    return Err(serde::de::Error::custom(
                        "requires canonical unsigned decimal source clock",
                    ));
                }
                Ok(n)
            })
            .transpose()?;
        Ok(EventTimestamp {
            observed_unix_ns: wire.observed_unix_ns,
            source_monotonic_ns: mono,
        })
    }
}
