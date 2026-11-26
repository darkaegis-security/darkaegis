//! Admission boundary for opt-in alert-referenced fault storage.
//!
//! This module performs no collection or I/O. It projects only explicitly
//! inventoried metadata after opt-in, canonical
//! validation, reference, exact-generation, boot and retention checks.

use std::error::Error;
use std::fmt::{self, Display};

use darkaegis_events::{
    AlertEvidenceRole, EventTimestamp, EvidenceStrength, HostIdentity, LinuxProcessFaultMetadata,
    OperatingSystem, ProcessFaultCause, ProcessFaultEvent, ProcessFaultKind,
    ProcessFaultPlatformMetadata, ProcessIdentity, SecurityAlert,
};
use serde::{Deserialize, Serialize};

/// Version of the minimized candidate, not a canonical event/database version.
pub const FAULT_EVIDENCE_CANDIDATE_SCHEMA_VERSION: u32 = 1;
/// Maximum encoded candidate size, checked before decoding untrusted bytes.
pub const MAX_FAULT_EVIDENCE_CANDIDATE_BYTES: usize = 4096;
const MILLIS_PER_DAY: u64 = 86_400_000;
const MAX_FUTURE_MS: u64 = 300_000;

/// Explicit per-family admission policy, separately enabled by daemon configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultEvidencePolicy {
    /// Whether alert-referenced fault metadata may become a storage candidate.
    pub retain_process_faults: bool,
    /// Candidate lifetime from its observation, one through thirty days.
    pub retention_days: u16,
}

impl Default for FaultEvidencePolicy {
    fn default() -> Self {
        Self {
            retain_process_faults: false,
            retention_days: 7,
        }
    }
}

/// Why candidate admission/decoding was refused, without echoing input values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultEvidenceAdmissionError {
    /// Explicit family opt-in is absent.
    Disabled,
    /// Parent or evidence retention is outside the supported range.
    InvalidPolicy,
    /// The parent alert is not canonical.
    InvalidAlert,
    /// The supplied fault is not canonical Linux fault metadata.
    InvalidFault,
    /// The alert does not cite this exact source event.
    Unreferenced,
    /// Exact subject process generation is missing or differs.
    ProcessMismatch,
    /// Source boot differs from the caller's expected admission boot.
    BootMismatch,
    /// A source timestamp contradicts the available chronology/window.
    ChronologyMismatch,
    /// Parent or fault lifetime has ended.
    Expired,
    /// A supplied timestamp or deadline cannot be represented safely.
    TimestampRange,
    /// Candidate schema or fields do not match a revalidated admission.
    InvalidCandidate,
    /// Encoded input/output exceeds the fixed candidate byte limit.
    CandidateTooLarge,
}

impl Display for FaultEvidenceAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "process-fault evidence retention is not opted in",
            Self::InvalidPolicy => "fault-evidence retention policy is unsupported",
            Self::InvalidAlert => "fault-evidence parent alert is invalid",
            Self::InvalidFault => "fault-evidence source metadata is invalid",
            Self::Unreferenced => "fault-evidence source is not referenced by the alert",
            Self::ProcessMismatch => "fault-evidence exact process generation does not match",
            Self::BootMismatch => "fault-evidence boot does not match the admission context",
            Self::ChronologyMismatch => "fault-evidence chronology is inconsistent",
            Self::Expired => "fault-evidence retention window has ended",
            Self::TimestampRange => "fault-evidence timestamp exceeds the supported range",
            Self::InvalidCandidate => "fault-evidence candidate is malformed or inconsistent",
            Self::CandidateTooLarge => "fault-evidence candidate exceeds its byte limit",
        })
    }
}

impl Error for FaultEvidenceAdmissionError {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CandidateFields {
    schema_version: u32,
    alert_id: String,
    role: AlertEvidenceRole,
    source_schema_version: u32,
    event_id: String,
    boot_session_id: String,
    timestamp: EventTimestamp,
    process: ProcessIdentity,
    fault: ProcessFaultKind,
    cause: Option<ProcessFaultCause>,
    evidence: EvidenceStrength,
    linux: LinuxProcessFaultMetadata,
    retain_until_unix_ms: u64,
}

/// Immutable admitted metadata projection, not a persisted canonical event.
///
/// Construction and decoding require an explicit policy and parent context.
/// Stable host ID, executable, alert prose, ancestry and raw content are absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultEvidenceCandidate(CandidateFields);

impl FaultEvidenceCandidate {
    /// Exact parent alert referenced by this projection.
    pub fn alert_id(&self) -> &str {
        &self.0.alert_id
    }

    /// Exact canonical source-event ID, not a reconstructed identifier.
    pub fn event_id(&self) -> &str {
        &self.0.event_id
    }

    /// Role already present in the validated alert; admission does not promote it.
    pub fn role(&self) -> AlertEvidenceRole {
        self.0.role
    }

    /// Exact subject generation supplied by the canonical fault.
    pub fn process(&self) -> ProcessIdentity {
        self.0.process
    }

    /// Exclusive logical expiry, no later than either parent's or source's cap.
    pub fn retain_until_unix_ms(&self) -> u64 {
        self.0.retain_until_unix_ms
    }

    /// Encodes only the inventoried fields; does not write a file or database.
    pub fn encode_json(&self) -> Result<Vec<u8>, FaultEvidenceAdmissionError> {
        let encoded = serde_json::to_vec(&self.0)
            .map_err(|_| FaultEvidenceAdmissionError::InvalidCandidate)?;
        if encoded.len() > MAX_FAULT_EVIDENCE_CANDIDATE_BYTES {
            return Err(FaultEvidenceAdmissionError::CandidateTooLarge);
        }
        Ok(encoded)
    }
}

impl FaultEvidencePolicy {
    /// Admits one cited Linux fault for the same exact subject and expected boot.
    ///
    /// The caller supplies authoritative boot/time/parent-retention context.
    /// Validation is not source authentication or a malicious-intent decision.
    /// A future writer must still atomically retain alert/reference/evidence,
    /// enforce record/disk budgets and recheck consent, parent presence and
    /// expiry at actual commit/read.
    pub fn admit(
        self,
        alert: &SecurityAlert,
        event: &ProcessFaultEvent,
        expected_boot_session_id: &str,
        alert_retention_days: u16,
        now_unix_ms: u64,
    ) -> Result<FaultEvidenceCandidate, FaultEvidenceAdmissionError> {
        self.check_policy(alert_retention_days)?;
        alert
            .validate()
            .map_err(|_| FaultEvidenceAdmissionError::InvalidAlert)?;
        event
            .validate()
            .map_err(|_| FaultEvidenceAdmissionError::InvalidFault)?;
        let linux = match event.platform {
            ProcessFaultPlatformMetadata::Linux(metadata) => metadata,
            _ => return Err(FaultEvidenceAdmissionError::InvalidFault),
        };
        let role = alert
            .evidence
            .iter()
            .find(|reference| reference.event_id == event.event_id)
            .ok_or(FaultEvidenceAdmissionError::Unreferenced)?
            .role;
        if alert.process.pid != event.process.pid
            || alert.process.generation_domain != event.process.generation_domain
            || alert.process.start_time_monotonic_ns.is_none()
            || alert.process.start_time_monotonic_ns != event.process.start_time_monotonic_ns
        {
            return Err(FaultEvidenceAdmissionError::ProcessMismatch);
        }
        if event.host.boot_session_id != expected_boot_session_id {
            return Err(FaultEvidenceAdmissionError::BootMismatch);
        }
        let observed_ms = event.timestamp.observed_unix_ns / 1_000_000;
        let future_limit = now_unix_ms
            .checked_add(MAX_FUTURE_MS)
            .ok_or(FaultEvidenceAdmissionError::TimestampRange)?;
        if now_unix_ms == 0
            || observed_ms == 0
            || observed_ms > future_limit
            || alert.timestamp_unix_ms > future_limit
            || observed_ms > alert.timestamp_unix_ms.saturating_add(MAX_FUTURE_MS)
            || event
                .timestamp
                .source_monotonic_ns
                .is_some_and(|timestamp| {
                    event
                        .process
                        .start_time_monotonic_ns
                        .is_some_and(|start| timestamp < start)
                })
        {
            return Err(FaultEvidenceAdmissionError::ChronologyMismatch);
        }
        let source_deadline = observed_ms
            .checked_add(u64::from(self.retention_days) * MILLIS_PER_DAY)
            .ok_or(FaultEvidenceAdmissionError::TimestampRange)?;
        let parent_deadline = alert
            .timestamp_unix_ms
            .checked_add(u64::from(alert_retention_days) * MILLIS_PER_DAY)
            .ok_or(FaultEvidenceAdmissionError::TimestampRange)?;
        let deadline = source_deadline.min(parent_deadline);
        if now_unix_ms >= deadline {
            return Err(FaultEvidenceAdmissionError::Expired);
        }
        let candidate = FaultEvidenceCandidate(CandidateFields {
            schema_version: FAULT_EVIDENCE_CANDIDATE_SCHEMA_VERSION,
            alert_id: alert.alert_id.clone(),
            role,
            source_schema_version: event.schema_version,
            event_id: event.event_id.clone(),
            boot_session_id: event.host.boot_session_id.clone(),
            timestamp: event.timestamp,
            process: event.process,
            fault: event.fault,
            cause: event.cause,
            evidence: event.evidence,
            linux,
            retain_until_unix_ms: deadline,
        });
        candidate.encode_json()?;
        Ok(candidate)
    }

    /// Decodes at most 4 KiB, then repeats admission rather than trusting JSON.
    ///
    /// Unknown fields, payload-bearing additions, altered references/roles,
    /// deadlines and schema versions are refused without echoing input values.
    pub fn decode_for_alert(
        self,
        encoded: &[u8],
        alert: &SecurityAlert,
        expected_boot_session_id: &str,
        alert_retention_days: u16,
        now_unix_ms: u64,
    ) -> Result<FaultEvidenceCandidate, FaultEvidenceAdmissionError> {
        self.check_policy(alert_retention_days)?;
        if encoded.len() > MAX_FAULT_EVIDENCE_CANDIDATE_BYTES {
            return Err(FaultEvidenceAdmissionError::CandidateTooLarge);
        }
        let fields: CandidateFields = serde_json::from_slice(encoded)
            .map_err(|_| FaultEvidenceAdmissionError::InvalidCandidate)?;
        if fields.schema_version != FAULT_EVIDENCE_CANDIDATE_SCHEMA_VERSION {
            return Err(FaultEvidenceAdmissionError::InvalidCandidate);
        }
        let event = ProcessFaultEvent {
            schema_version: fields.source_schema_version,
            event_id: fields.event_id.clone(),
            timestamp: fields.timestamp,
            host: HostIdentity {
                operating_system: OperatingSystem::Linux,
                host_id: None,
                boot_session_id: fields.boot_session_id.clone(),
            },
            process: fields.process,
            fault: fields.fault,
            cause: fields.cause,
            evidence: fields.evidence,
            platform: ProcessFaultPlatformMetadata::Linux(fields.linux),
        };
        let candidate = self.admit(
            alert,
            &event,
            expected_boot_session_id,
            alert_retention_days,
            now_unix_ms,
        )?;
        if candidate.0 != fields {
            return Err(FaultEvidenceAdmissionError::InvalidCandidate);
        }
        Ok(candidate)
    }

    fn check_policy(self, alert_retention_days: u16) -> Result<(), FaultEvidenceAdmissionError> {
        if !self.retain_process_faults {
            return Err(FaultEvidenceAdmissionError::Disabled);
        }
        if !(1..=30).contains(&self.retention_days) || !(1..=30).contains(&alert_retention_days) {
            return Err(FaultEvidenceAdmissionError::InvalidPolicy);
        }
        Ok(())
    }
}
