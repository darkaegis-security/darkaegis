//! Bounded synchronous client for the local Unix control socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use darkaegis_behavior::{
    HostBaselineAssessment, HostBaselineDimension, HostFileBaselineAssessment,
    HostNetworkBaselineAssessment, SecuritySignalContext,
};
use darkaegis_events::{
    AlertSeverity, Event, HostIdentity, OperatingSystem, PROCESS_FAULT_EVENT_SCHEMA_VERSION,
    ProcessFaultEvent, ProcessFaultPlatformMetadata,
};
use darkaegis_protocol::{
    AlertDetailResponse, AlertPriorityResponse, AlertProcessFilter, AlertSummariesPageResponse,
    FaultEvidenceResponse, HostBaselineInspectionResponse, HostBaselineMaintenanceResponse,
    HostBaselineResetResponse, MAX_FRAME_BYTES, PROTOCOL_VERSION, ProcessFeaturesResponse,
    ProcessTreePageResponse, ProcessTreeResponse, ProtectionMode, ProtectionResponse,
    RecentAlertsResponse, Request, Response, StatusResponse, StoredAlertPageResponse,
    TestAlertResponse,
};

const IPC_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn authentication(
    socket: &Path,
    session: Option<darkaegis_protocol::authentication::Session>,
) -> Result<darkaegis_protocol::authentication::Page, String> {
    let mut stream = connect(socket)?;
    send_request(
        &mut stream,
        Request::Authentication {
            after: None,
            session: session.clone(),
        },
    )?;
    match read_response(&mut BufReader::new(stream))?
        .ok_or("authentication response unavailable")?
    {
        Response::Authentication(r) if r.valid(session.as_ref()) => Ok(*r),
        Response::Error(error) => Err(error.message),
        _ => Err("Invalid authentication response. Check paired agent and dactl versions.".into()),
    }
}

pub(crate) fn quarantine(
    socket_path: &Path,
    operation: darkaegis_protocol::quarantine::Action,
) -> Result<darkaegis_protocol::quarantine::Report, String> {
    let mut stream = connect(socket_path)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    send_request(
        &mut stream,
        Request::Quarantine {
            request: darkaegis_protocol::quarantine::Command { operation },
        },
    )?;
    match read_response(&mut BufReader::new(stream))?
        .ok_or("agent closed connection, verify the catalog")?
    {
        Response::Quarantine(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(*response)
        }
        Response::Quarantine(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!("{}: {}", error.code, error.message)),
        _ => Err("unexpected quarantine response".into()),
    }
}

pub(crate) fn network_isolation(
    socket_path: &Path,
    request: Request,
) -> Result<darkaegis_protocol::NetworkIsolationResponse, String> {
    let mut stream = connect(socket_path)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(35)))
        .map_err(|e| e.to_string())?;
    send_request(&mut stream, request)?;
    match read_response(&mut BufReader::new(stream))?.ok_or("agent closed isolation connection")? {
        Response::NetworkIsolation(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(response)
        }
        Response::NetworkIsolation(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!("{}: {}", error.code, error.message)),
        _ => Err("unexpected agent network-isolation response".into()),
    }
}

pub(crate) fn process_response(
    socket_path: &Path,
    request: Request,
) -> Result<darkaegis_protocol::ProcessResponse, String> {
    let mut stream = connect(socket_path)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(|e| e.to_string())?;
    send_request(&mut stream, request)?;
    match read_response(&mut BufReader::new(stream))?.ok_or("agent closed response connection")? {
        Response::ProcessResponse(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(response)
        }
        Response::ProcessResponse(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!("{}: {}", error.code, error.message)),
        _ => Err("unexpected agent process response".into()),
    }
}

/// One item received from the bounded live-event subscription.
pub(crate) enum EventStreamItem {
    /// A normalized event.
    Event(Box<Event>),
    /// Exact-generation context captured for a canonical security signal.
    SignalContext(Box<SecuritySignalContext>),
    /// Host-local frequency assessment derived from a process execution.
    HostBaselineAssessment(Box<HostBaselineAssessment>),
    /// Host-local destination-frequency assessment derived from a network event.
    HostNetworkBaselineAssessment(Box<HostNetworkBaselineAssessment>),
    /// Host-local process/file-path assessment derived from a filesystem event.
    HostFileBaselineAssessment(Box<HostFileBaselineAssessment>),
    /// Number of records missed because this subscriber was too slow.
    Lagged(u64),
}

pub(crate) fn query_identity_context(
    socket_path: &Path,
    process: &darkaegis_protocol::AlertProcessFilter,
) -> Result<darkaegis_protocol::IdentityContextResponse, String> {
    match exchange(
        socket_path,
        Request::IdentityContext {
            process: process.clone(),
        },
    )? {
        Response::IdentityContext(r)
            if r.protocol_version == PROTOCOL_VERSION && r.process == *process =>
        {
            if r.contexts.len() > 4
                || r.contexts.iter().any(|e| {
                    e.host.boot_session_id != process.boot_session_id
                        || e.process.pid != process.pid
                        || e.process.start_time_monotonic_ns
                            != Some(process.start_time_monotonic_ns)
                        || e.process.generation_domain != process.generation_domain
                        || darkaegis_events::Event::IdentityContext(e.clone())
                            .validate()
                            .is_err()
                })
            {
                return Err("agent returned inconsistent user/group context".into());
            }
            Ok(r)
        }
        Response::Error(e) => Err(format!(
            "identity context unavailable ({}): {}",
            e.code, e.message
        )),
        _ => Err("agent returned an incompatible identity context response".into()),
    }
}

pub(crate) fn query_digest(
    socket_path: &Path,
    query: &darkaegis_protocol::DigestQuery,
) -> Result<darkaegis_protocol::DigestPage, String> {
    if !query.valid() {
        return Err("Invalid SHA-256 query.".into());
    }
    match exchange(
        socket_path,
        Request::DigestHunt {
            query: query.clone(),
        },
    )? {
        Response::DigestHunt(page) if page.protocol_version == PROTOCOL_VERSION => {
            if page.sha256 != query.sha256
                || page.hits.len() > usize::from(query.limit)
                || page.hits.windows(2).any(|p| p[0].cursor <= p[1].cursor)
                || page.hits.iter().any(|h| !query.selects(h))
                || page
                    .next
                    .as_ref()
                    .is_some_and(|n| page.hits.last().is_none_or(|h| &h.cursor != n))
            {
                return Err("Agent returned inconsistent digest evidence.".into());
            }
            Ok(*page)
        }
        Response::DigestHunt(page) => Err(protocol_mismatch(page.protocol_version)),
        Response::Error(e) => Err(format!(
            "Digest lookup unavailable ({}): {}",
            e.code, e.message
        )),
        _ => Err("Agent returned an unrelated digest response.".into()),
    }
}

pub(crate) fn query_event_history(
    socket_path: &Path,
    process: Option<darkaegis_protocol::AlertProcessFilter>,
    before: Option<u64>,
) -> Result<darkaegis_protocol::EventHistoryResponse, String> {
    match exchange(
        socket_path,
        Request::EventHistory {
            process: process.clone(),
            before,
            limit: 32,
        },
    )? {
        Response::EventHistory(page) if page.protocol_version == PROTOCOL_VERSION => {
            if page.process != process
                || page.events.len() > 32
                || page.sessions.len() > 8
                || page
                    .events
                    .windows(2)
                    .any(|p| p[0].sequence <= p[1].sequence)
                || page
                    .events
                    .first()
                    .is_some_and(|e| before.is_some_and(|b| e.sequence >= b))
                || page
                    .next_before
                    .is_some_and(|b| page.events.last().is_none_or(|e| e.sequence != b))
            {
                return Err("agent returned an invalid or mismatched event history page".into());
            }
            Ok(page)
        }
        Response::EventHistory(page) => Err(protocol_mismatch(page.protocol_version)),
        Response::Error(e) => Err(format!(
            "agent rejected event history query ({}): {}",
            e.code, e.message
        )),
        _ => Err("agent returned an unrelated response to an event history request".into()),
    }
}

pub(crate) fn query_status(socket_path: &Path) -> Result<StatusResponse, String> {
    match exchange(socket_path, Request::Status)? {
        Response::Status(status) if status.protocol_version == PROTOCOL_VERSION => Ok(*status),
        Response::Status(status) => Err(protocol_mismatch(status.protocol_version)),
        Response::FileWriteStatus(_)
        | Response::Protection(_)
        | Response::Authentication(_)
        | Response::Quarantine(_)
        | Response::NetworkIsolation(_)
        | Response::ProcessResponse(_)
        | Response::IdentityContext(_)
        | Response::EventHistory(_)
        | Response::DigestHunt(_)
        | Response::WorkloadAudit(_) => {
            Err("agent returned a protection response to a status request".to_owned())
        }
        Response::TestAlert(_)
        | Response::RecentAlerts(_)
        | Response::AlertSummariesPage(_)
        | Response::StoredAlertPage(_)
        | Response::AlertPriority(_)
        | Response::AlertDetail(_)
        | Response::FaultEvidence(_) => {
            Err("agent returned an alert response to a status request".to_owned())
        }
        Response::EventStreamStarted(_)
        | Response::Event(_)
        | Response::SignalContext(_)
        | Response::HostBaselineAssessment(_)
        | Response::HostNetworkBaselineAssessment(_)
        | Response::HostFileBaselineAssessment(_)
        | Response::EventStreamLagged(_) => {
            Err("agent returned an event-stream response to a status request".to_owned())
        }
        Response::ProcessTree(_) | Response::ProcessTreePage(_) | Response::ProcessFeatures(_) => {
            Err("agent returned a process-query response to a status request".to_owned())
        }
        Response::HostBaselineInspection(_)
        | Response::HostBaselineReset(_)
        | Response::HostBaselineMaintenance(_) => {
            Err("agent returned a baseline-control response to a status request".to_owned())
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
    }
}

pub(crate) fn query_workload_profile(
    socket_path: &Path,
    profile: Option<&str>,
) -> Result<darkaegis_protocol::WorkloadAuditResponse, String> {
    let request = profile.map_or(Request::WorkloadAudit, |id| Request::WorkloadProfileAudit {
        profile: id.into(),
    });
    match exchange(socket_path, request)? {
        Response::WorkloadAudit(response)
            if response.protocol_version == PROTOCOL_VERSION
                && response.profile_id.as_deref() == profile =>
        {
            Ok(response)
        }
        Response::WorkloadAudit(response) if response.protocol_version == PROTOCOL_VERSION => {
            Err("agent returned a different workload profile".into())
        }
        Response::WorkloadAudit(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!("{}: {}", error.code, error.message)),
        _ => Err("unexpected workload response".into()),
    }
}
pub(crate) fn set_behavior_profile_mode(
    socket: &Path,
    profile: Option<&str>,
    mode: darkaegis_protocol::ProtectionMode,
    version: u64,
    generation: u64,
    fingerprint: &str,
) -> Result<darkaegis_protocol::WorkloadAuditResponse, String> {
    let expected_policy_sha256 = fingerprint.to_owned();
    let request = match profile {
        None => Request::BehaviorPolicySetMode {
            mode,
            expected_policy_version: version,
            expected_mode_generation: generation,
            expected_policy_sha256,
        },
        Some(id) => Request::WorkloadProfileSetMode {
            profile: id.into(),
            mode,
            expected_policy_version: version,
            expected_mode_generation: generation,
            expected_policy_sha256,
        },
    };
    match exchange(socket, request)? {
        Response::WorkloadAudit(response)
            if response.protocol_version == PROTOCOL_VERSION
                && response.profile_id.as_deref() == profile =>
        {
            Ok(response)
        }
        Response::WorkloadAudit(response) if response.protocol_version == PROTOCOL_VERSION => {
            Err("agent returned a different workload profile".into())
        }
        Response::WorkloadAudit(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!("{}: {}", error.code, error.message)),
        _ => Err("unexpected behavior mode response".into()),
    }
}

/// Used as an explicit service startup prerequisite on hosts requiring file protection.
pub(crate) fn require_file_write(socket: &Path, unit: &str, path: &Path) -> Result<(), String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match exchange(socket, Request::ProtectionWithFileWrites) {
            Ok(Response::FileWriteStatus(s)) => {
                if s.mode != "enforce"
                    || s.service_unit.as_deref() != Some(unit)
                    || s.protected_path.as_deref().map(Path::new) != Some(path)
                {
                    return Err(
                        "active Enforce policy for the requested service and file is required"
                            .into(),
                    );
                }
                if let Some(reason) = s.unavailable {
                    return Err(reason);
                }
                if s.active {
                    return Ok(());
                }
            }
            Ok(_) => return Err("agent does not report file-write readiness".into()),
            Err(reason) if std::time::Instant::now() >= deadline => return Err(reason),
            Err(_) => {}
        }
        if std::time::Instant::now() >= deadline {
            return Err("file-write policy attachment timed out".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// Coverage only needs a synchronization watermark. Avoid paging through
// detailed decisions and their private annotations to obtain it.
pub(crate) fn receipt_status(socket: &Path) -> Option<darkaegis_protocol::ProtectionDecisionStore> {
    match exchange(socket, Request::Protection).ok()? {
        Response::Protection(p) if p.protocol_version == PROTOCOL_VERSION => Some(p.decision_store),
        _ => None,
    }
}

pub(crate) fn query_protection(socket_path: &Path) -> Result<ProtectionResponse, String> {
    let mut with_approval = true;
    let mut with_reason = true;
    let mut response = exchange(
        socket_path,
        Request::ProtectionPathDecisions {
            before_sequence: None,
        },
    )?;
    if matches!(&response, Response::Error(e) if e.code == "invalid_request") {
        with_approval = false;
        response = exchange(
            socket_path,
            Request::ProtectionJustification {
                before_sequence: None,
            },
        )?;
    }
    if matches!(&response, Response::Error(e) if e.code == "invalid_request") {
        with_reason = false;
        response = exchange(
            socket_path,
            Request::ProtectionDetails {
                before_sequence: None,
            },
        )?;
        if matches!(&response, Response::Error(e) if e.code == "invalid_request") {
            response = exchange(socket_path, Request::Protection)?;
        }
    }
    match response {
        Response::Protection(mut response) if response.protocol_version == PROTOCOL_VERSION => {
            while let Some(before) = response.next_before_sequence.take() {
                let before_sequence = Some(before);
                let request = if with_approval {
                    Request::ProtectionPathDecisions { before_sequence }
                } else if with_reason {
                    Request::ProtectionJustification { before_sequence }
                } else {
                    Request::ProtectionDetails { before_sequence }
                };
                let Response::Protection(mut page) = exchange(socket_path, request)? else {
                    return Err("agent returned an invalid protection detail page".into());
                };
                if page.protocol_version != PROTOCOL_VERSION
                    || page.next_before_sequence.is_some_and(|next| next >= before)
                    || page.recent.len() + response.recent.len() > 16
                {
                    return Err("agent returned an inconsistent protection detail page".into());
                }
                response.next_before_sequence = page.next_before_sequence;
                page.recent.append(&mut response.recent);
                response.recent = page.recent;
            }
            match exchange(socket_path, Request::ProtectionWithFileWrites)? {
                Response::FileWriteStatus(status) => response.file_write = Some(status),
                Response::Error(error) if error.code == "invalid_request" => {}
                _ => return Err("invalid file-write status response".into()),
            }
            Ok(response)
        }
        Response::Protection(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a protection request".to_owned()),
    }
}

pub(crate) fn set_protection_mode(
    socket_path: &Path,
    mode: ProtectionMode,
    expected_policy_version: u64,
    expected_mode_generation: u64,
) -> Result<ProtectionResponse, String> {
    let mut stream = connect(socket_path)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| format!("failed to set protection control timeout: {error}"))?;
    send_request(
        &mut stream,
        Request::ProtectionSetMode {
            mode,
            expected_policy_version,
            expected_mode_generation,
        },
    )?;
    let response = read_response(&mut BufReader::new(stream))?
        .ok_or_else(|| "agent closed protection control without a response".to_owned())?;
    match response {
        Response::Protection(response)
            if response.protocol_version == PROTOCOL_VERSION && response.mode == mode.as_str() =>
        {
            Ok(response)
        }
        Response::Protection(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::Error(error) => Err(format!(
            "agent rejected protection change ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an inconsistent protection change response".to_owned()),
    }
}

pub(crate) fn query_alert_priority(socket_path: &Path) -> Result<AlertPriorityResponse, String> {
    match exchange(socket_path, Request::AlertPriority)? {
        Response::AlertPriority(response) if response.protocol_version == PROTOCOL_VERSION => {
            let expected = [
                AlertSeverity::Critical,
                AlertSeverity::High,
                AlertSeverity::Medium,
                AlertSeverity::Low,
                AlertSeverity::Informational,
            ];
            if !matches!(response.scope.as_str(), "stored_history" | "summary_ring")
                || response.bands.len() != expected.len()
                || response.bands.iter().zip(expected).any(|(band, severity)| {
                    band.severity != severity
                        || (band.count == 0) != band.latest.is_none()
                        || band
                            .latest
                            .as_ref()
                            .is_some_and(|latest| latest.test || latest.severity != severity)
                })
                || (response.scope == "stored_history" && response.evicted.is_some())
                || (response.scope == "summary_ring" && response.evicted.is_none())
            {
                return Err("agent returned an inconsistent alert-priority snapshot".to_owned());
            }
            Ok(response)
        }
        Response::AlertPriority(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to an alert-priority query".to_owned()),
    }
}

pub(crate) fn test_alert(
    socket_path: &Path,
    severity: Option<AlertSeverity>,
) -> Result<TestAlertResponse, String> {
    let request = severity.map_or(Request::TestAlert, |severity| Request::TestAlertSeverity {
        severity,
    });
    match exchange(socket_path, request)? {
        Response::TestAlert(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(response)
        }
        Response::TestAlert(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Status(_)
        | Response::IdentityContext(_)
        | Response::EventHistory(_)
        | Response::DigestHunt(_)
        | Response::WorkloadAudit(_)
        | Response::FileWriteStatus(_)
        | Response::Protection(_)
        | Response::Authentication(_)
        | Response::Quarantine(_)
        | Response::NetworkIsolation(_)
        | Response::ProcessResponse(_)
        | Response::RecentAlerts(_)
        | Response::AlertSummariesPage(_)
        | Response::StoredAlertPage(_)
        | Response::AlertPriority(_)
        | Response::AlertDetail(_)
        | Response::FaultEvidence(_) => {
            Err("agent returned a status response to an alert request".to_owned())
        }
        Response::EventStreamStarted(_)
        | Response::Event(_)
        | Response::SignalContext(_)
        | Response::HostBaselineAssessment(_)
        | Response::HostNetworkBaselineAssessment(_)
        | Response::HostFileBaselineAssessment(_)
        | Response::EventStreamLagged(_) => {
            Err("agent returned an event-stream response to an alert request".to_owned())
        }
        Response::ProcessTree(_) | Response::ProcessTreePage(_) | Response::ProcessFeatures(_) => {
            Err("agent returned a process-query response to an alert request".to_owned())
        }
        Response::HostBaselineInspection(_)
        | Response::HostBaselineReset(_)
        | Response::HostBaselineMaintenance(_) => {
            Err("agent returned a baseline-control response to an alert request".to_owned())
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
    }
}

pub(crate) fn recent_alerts(
    socket_path: &Path,
    limit: u16,
) -> Result<RecentAlertsResponse, String> {
    match exchange(socket_path, Request::RecentAlerts { limit })? {
        Response::RecentAlerts(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(response)
        }
        Response::RecentAlerts(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a recent-alert request".to_owned()),
    }
}

pub(crate) fn list_alerts(
    socket_path: &Path,
    before: Option<String>,
    limit: u16,
    severity: Option<AlertSeverity>,
    rule_id: Option<String>,
    process: Option<AlertProcessFilter>,
) -> Result<AlertSummariesPageResponse, String> {
    let expected_before = before.clone();
    let expected_rule_id = rule_id.clone();
    match exchange(
        socket_path,
        Request::AlertSummariesPage {
            before,
            limit,
            severity,
            rule_id,
            process: process.clone(),
        },
    )? {
        Response::AlertSummariesPage(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::AlertSummariesPage(response)
            if response.requested_before != expected_before
                || response.requested_limit != limit
                || response.requested_severity != severity
                || response.requested_rule_id != expected_rule_id
                || response.requested_process != process =>
        {
            Err("agent returned a page for a different alert query".to_owned())
        }
        Response::AlertSummariesPage(response) => Ok(response),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to an alert page request".to_owned()),
    }
}

pub(crate) fn stored_alerts(
    socket_path: &Path,
    before: Option<String>,
    limit: u16,
    severity: Option<AlertSeverity>,
    rule_id: Option<String>,
    process: Option<AlertProcessFilter>,
    source_event_id: Option<String>,
) -> Result<StoredAlertPageResponse, String> {
    let expected_before = before.clone();
    let expected_rule = rule_id.clone();
    let expected_source = source_event_id.clone();
    match exchange(
        socket_path,
        Request::StoredAlertPage {
            before,
            limit,
            severity,
            rule_id,
            process: process.clone(),
            source_event_id,
        },
    )? {
        Response::StoredAlertPage(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::StoredAlertPage(response)
            if response.requested_before != expected_before
                || response.requested_limit != limit
                || response.requested_severity != severity
                || response.requested_rule_id != expected_rule
                || response.requested_process != process
                || response.requested_source_event_id != expected_source =>
        {
            Err("agent returned a page for a different stored alert query".to_owned())
        }
        Response::StoredAlertPage(response) => Ok(response),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a stored alert query".to_owned()),
    }
}

pub(crate) fn show_alert(
    socket_path: &Path,
    alert_id: &str,
) -> Result<AlertDetailResponse, String> {
    match exchange(
        socket_path,
        Request::AlertDetail {
            alert_id: alert_id.to_owned(),
        },
    )? {
        Response::AlertDetail(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::AlertDetail(response) if response.requested_alert_id != alert_id => {
            Err("agent returned detail for a different alert ID".to_owned())
        }
        Response::AlertDetail(response) if response.alert.alert_id != alert_id => {
            Err("agent returned an alert with a mismatched ID".to_owned())
        }
        Response::AlertDetail(response) => {
            response
                .validate()
                .map_err(|error| format!("agent returned invalid alert detail: {error}"))?;
            let response = *response;

            Ok(response)
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to an alert-detail request".to_owned()),
    }
}

pub(crate) fn show_fault_evidence(
    socket_path: &Path,
    alert_id: &str,
    event_id: &str,
) -> Result<FaultEvidenceResponse, String> {
    match exchange(
        socket_path,
        Request::FaultEvidence {
            alert_id: alert_id.to_owned(),
            event_id: event_id.to_owned(),
        },
    )? {
        Response::FaultEvidence(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::FaultEvidence(response)
            if response.requested_alert_id != alert_id
                || response.requested_event_id != event_id
                || response.evidence.alert_id != alert_id
                || response.evidence.event_id != event_id =>
        {
            Err("agent returned fault evidence for different exact IDs".to_owned())
        }
        Response::FaultEvidence(response) => {
            let evidence = &response.evidence;
            let canonical_shape = ProcessFaultEvent {
                schema_version: evidence.source_schema_version,
                event_id: evidence.event_id.clone(),
                timestamp: evidence.timestamp,
                host: HostIdentity {
                    operating_system: OperatingSystem::Linux,
                    host_id: None,
                    boot_session_id: evidence.boot_session_id.clone(),
                },
                process: evidence.process,
                fault: evidence.fault,
                cause: evidence.cause,
                evidence: evidence.evidence,
                platform: ProcessFaultPlatformMetadata::Linux(evidence.linux),
            };
            if evidence.schema_version != 1
                || evidence.source_schema_version != PROCESS_FAULT_EVENT_SCHEMA_VERSION
                || evidence.retain_until_unix_ms <= evidence.timestamp.observed_unix_ns / 1_000_000
                || canonical_shape.validate().is_err()
            {
                return Err("agent returned an invalid minimized fault projection".to_owned());
            }
            Ok(*response)
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a fault-evidence request".to_owned()),
    }
}

pub(crate) fn query_process_tree(
    socket_path: &Path,
    requested_pid: Option<u32>,
) -> Result<ProcessTreeResponse, String> {
    match exchange(socket_path, Request::ProcessTree { pid: requested_pid })? {
        Response::ProcessTree(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::ProcessTree(response) if response.requested_pid != requested_pid => {
            Err("agent returned a process tree for a different PID".to_owned())
        }
        Response::ProcessTree(response) => Ok(response),
        Response::Status(_)
        | Response::FileWriteStatus(_)
        | Response::Protection(_)
        | Response::Authentication(_)
        | Response::Quarantine(_)
        | Response::NetworkIsolation(_)
        | Response::ProcessResponse(_)
        | Response::IdentityContext(_)
        | Response::EventHistory(_)
        | Response::DigestHunt(_)
        | Response::WorkloadAudit(_) => {
            Err("agent returned a status response to a process-tree request".to_owned())
        }
        Response::TestAlert(_)
        | Response::RecentAlerts(_)
        | Response::AlertSummariesPage(_)
        | Response::StoredAlertPage(_)
        | Response::AlertPriority(_)
        | Response::AlertDetail(_)
        | Response::FaultEvidence(_) => {
            Err("agent returned an alert response to a process-tree request".to_owned())
        }
        Response::EventStreamStarted(_)
        | Response::Event(_)
        | Response::SignalContext(_)
        | Response::HostBaselineAssessment(_)
        | Response::HostNetworkBaselineAssessment(_)
        | Response::HostFileBaselineAssessment(_)
        | Response::EventStreamLagged(_) => {
            Err("agent returned an event-stream response to a process-tree request".to_owned())
        }
        Response::HostBaselineInspection(_)
        | Response::HostBaselineReset(_)
        | Response::HostBaselineMaintenance(_) => {
            Err("agent returned a baseline-control response to a process-tree request".to_owned())
        }
        Response::ProcessTreePage(_) => {
            Err("agent returned a paginated process-tree response to a legacy request".to_owned())
        }
        Response::ProcessFeatures(_) => {
            Err("agent returned a feature response to a process-tree request".to_owned())
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
    }
}

pub(crate) fn query_process_features(
    socket_path: &Path,
    requested_pid: u32,
) -> Result<ProcessFeaturesResponse, String> {
    match exchange(socket_path, Request::ProcessFeatures { pid: requested_pid })? {
        Response::ProcessFeatures(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::ProcessFeatures(response) if response.requested_pid != requested_pid => {
            Err("agent returned features for a different PID".to_owned())
        }
        Response::ProcessFeatures(response) if response.vector.process.pid != requested_pid => {
            Err("agent returned a feature vector for a different PID".to_owned())
        }
        Response::ProcessFeatures(response) => {
            response
                .vector
                .validate()
                .map_err(|error| format!("agent returned an invalid feature vector: {error}"))?;
            Ok(response)
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a feature request".to_owned()),
    }
}

pub(crate) fn query_process_tree_page(
    socket_path: &Path,
    requested_pid: Option<u32>,
    offset: u32,
    limit: u16,
) -> Result<ProcessTreePageResponse, String> {
    match exchange(
        socket_path,
        Request::ProcessTreePage {
            pid: requested_pid,
            offset,
            limit,
        },
    )? {
        Response::ProcessTreePage(response) if response.protocol_version != PROTOCOL_VERSION => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::ProcessTreePage(response) if response.requested_pid != requested_pid => {
            Err("agent returned a process-tree page for a different PID".to_owned())
        }
        Response::ProcessTreePage(response)
            if response.page.offset != usize::try_from(offset).unwrap_or(usize::MAX) =>
        {
            Err("agent returned a process-tree page for a different offset".to_owned())
        }
        Response::ProcessTreePage(response) => Ok(response),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a process-tree page request".to_owned()),
    }
}

pub(crate) fn inspect_host_baseline(
    socket_path: &Path,
    dimension: HostBaselineDimension,
    offset: u32,
    limit: u16,
) -> Result<HostBaselineInspectionResponse, String> {
    match exchange(
        socket_path,
        Request::HostBaselineInspect {
            dimension,
            offset,
            limit,
        },
    )? {
        Response::HostBaselineInspection(response)
            if response.protocol_version == PROTOCOL_VERSION =>
        {
            Ok(*response)
        }
        Response::HostBaselineInspection(response) => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => {
            Err("agent returned an unrelated response to a baseline inspection request".to_owned())
        }
    }
}

pub(crate) fn reset_host_baseline(socket_path: &Path) -> Result<HostBaselineResetResponse, String> {
    match exchange(socket_path, Request::HostBaselineReset)? {
        Response::HostBaselineReset(response) if response.protocol_version == PROTOCOL_VERSION => {
            Ok(*response)
        }
        Response::HostBaselineReset(response) => Err(protocol_mismatch(response.protocol_version)),
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => Err("agent returned an unrelated response to a baseline reset request".to_owned()),
    }
}

pub(crate) fn start_host_baseline_maintenance(
    socket_path: &Path,
    duration_seconds: u32,
    executable_paths: Vec<String>,
) -> Result<HostBaselineMaintenanceResponse, String> {
    baseline_maintenance_exchange(
        socket_path,
        Request::HostBaselineMaintenanceStart {
            duration_seconds,
            executable_paths,
        },
    )
}

pub(crate) fn stop_host_baseline_maintenance(
    socket_path: &Path,
) -> Result<HostBaselineMaintenanceResponse, String> {
    baseline_maintenance_exchange(socket_path, Request::HostBaselineMaintenanceStop)
}

fn baseline_maintenance_exchange(
    socket_path: &Path,
    request: Request,
) -> Result<HostBaselineMaintenanceResponse, String> {
    match exchange(socket_path, request)? {
        Response::HostBaselineMaintenance(response)
            if response.protocol_version == PROTOCOL_VERSION =>
        {
            Ok(*response)
        }
        Response::HostBaselineMaintenance(response) => {
            Err(protocol_mismatch(response.protocol_version))
        }
        Response::Error(error) => Err(format!(
            "agent rejected request ({}): {}",
            error.code, error.message
        )),
        _ => {
            Err("agent returned an unrelated response to a baseline maintenance request".to_owned())
        }
    }
}

fn start_stream(socket_path: &Path) -> Result<BufReader<UnixStream>, String> {
    let mut stream = connect(socket_path)?;
    send_request(&mut stream, Request::Events)?;
    let mut reader = BufReader::new(stream);

    match read_response(&mut reader)? {
        Some(Response::EventStreamStarted(response))
            if response.protocol_version == PROTOCOL_VERSION => {}
        Some(Response::EventStreamStarted(response)) => {
            return Err(protocol_mismatch(response.protocol_version));
        }
        Some(Response::Error(error)) => {
            return Err(format!(
                "agent rejected request ({}): {}",
                error.code, error.message
            ));
        }
        Some(_) => return Err("agent did not acknowledge the event stream".to_owned()),
        None => return Err("agent closed the connection before starting the stream".to_owned()),
    }
    Ok(reader)
}

pub(crate) struct ProcessCheck {
    pub pid: u32,
    pub event_id: String,
    pub observed_unix_ms: u64,
}

/// Subscribe first. Keep the child unreaped until the event matches so its
/// PID cannot be recycled. Never print or persist other subscribers' data.
pub(crate) fn verify_process(socket: &Path) -> Result<ProcessCheck, String> {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "cannot establish the local boot identity")?;
    let mut reader = start_stream(socket)?;
    let mut child = Command::new("/proc/self/exe")
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not launch the version check: {error}"))?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(3);
    let observed = (|| -> Result<Option<ProcessCheck>, String> {
        // Stop after either limit even on a busy host. No event counters
        // from unrelated processes can satisfy this check.
        for _ in 0..4096 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            reader
                .get_ref()
                .set_read_timeout(Some(remaining))
                .map_err(|_| "could not set process observation timeout")?;
            match read_response(&mut reader) {
                Ok(Some(Response::Event(event))) if event.protocol_version == PROTOCOL_VERSION => {
                    if let Event::ProcessExec(exec) = &event.event {
                        if exec.process.pid == pid
                            && exec
                                .parent
                                .as_ref()
                                .is_some_and(|parent| parent.pid == std::process::id())
                            && exec.host.boot_session_id == boot.trim()
                            && event.event.validate().is_ok()
                        {
                            return Ok(Some(ProcessCheck {
                                pid,
                                event_id: exec.event_id.clone(),
                                observed_unix_ms: exec.timestamp.observed_unix_ns / 1_000_000,
                            }));
                        }
                    }
                }
                Ok(Some(Response::SignalContext(context)))
                    if context.protocol_version == PROTOCOL_VERSION => {}
                Err(_) if Instant::now() >= deadline => break,
                _ => return Err("process check interrupted by an event stream gap or error".into()),
            }
        }
        Ok(None)
    })();
    drop(reader);
    // Keep the PID reserved until observation finishes. Never let a suspended
    // version check wait indefinitely or escape into the background.
    let child_ok = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status.success();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break false;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    match observed? {
        Some(matched) if child_ok => Ok(matched),
        _ => {
            Err("the agent did not confirm this version check within the observation limits".into())
        }
    }
}

pub(crate) fn stream_events(
    socket_path: &Path,
    mut handle: impl FnMut(EventStreamItem) -> Result<(), String>,
) -> Result<(), String> {
    let mut reader = start_stream(socket_path)?;
    reader
        .get_mut()
        .set_read_timeout(None)
        .map_err(|error| format!("failed to clear IPC read timeout: {error}"))?;

    loop {
        match read_response(&mut reader)? {
            Some(Response::Event(response)) if response.protocol_version == PROTOCOL_VERSION => {
                response.event.validate().map_err(|error| {
                    format!("agent returned an invalid normalized event: {error}")
                })?;
                handle(EventStreamItem::Event(Box::new(response.event)))?;
            }
            Some(Response::Event(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::SignalContext(response))
                if response.protocol_version == PROTOCOL_VERSION =>
            {
                handle(EventStreamItem::SignalContext(Box::new(response.context)))?;
            }
            Some(Response::SignalContext(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::HostBaselineAssessment(response))
                if response.protocol_version == PROTOCOL_VERSION =>
            {
                handle(EventStreamItem::HostBaselineAssessment(Box::new(
                    response.assessment,
                )))?;
            }
            Some(Response::HostBaselineAssessment(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::HostNetworkBaselineAssessment(response))
                if response.protocol_version == PROTOCOL_VERSION =>
            {
                handle(EventStreamItem::HostNetworkBaselineAssessment(Box::new(
                    response.assessment,
                )))?;
            }
            Some(Response::HostNetworkBaselineAssessment(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::HostFileBaselineAssessment(response))
                if response.protocol_version == PROTOCOL_VERSION =>
            {
                handle(EventStreamItem::HostFileBaselineAssessment(Box::new(
                    response.assessment,
                )))?;
            }
            Some(Response::HostFileBaselineAssessment(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::EventStreamLagged(response))
                if response.protocol_version == PROTOCOL_VERSION =>
            {
                handle(EventStreamItem::Lagged(response.missed_events))?;
            }
            Some(Response::EventStreamLagged(response)) => {
                return Err(protocol_mismatch(response.protocol_version));
            }
            Some(Response::Error(error)) => {
                return Err(format!(
                    "agent ended stream ({}): {}",
                    error.code, error.message
                ));
            }
            Some(
                Response::EventStreamStarted(_)
                | Response::IdentityContext(_)
                | Response::EventHistory(_)
                | Response::DigestHunt(_)
                | Response::WorkloadAudit(_)
                | Response::Status(_)
                | Response::FileWriteStatus(_)
                | Response::Protection(_)
                | Response::Authentication(_)
                | Response::Quarantine(_)
                | Response::NetworkIsolation(_)
                | Response::ProcessResponse(_)
                | Response::TestAlert(_)
                | Response::RecentAlerts(_)
                | Response::AlertSummariesPage(_)
                | Response::StoredAlertPage(_)
                | Response::AlertPriority(_)
                | Response::AlertDetail(_)
                | Response::FaultEvidence(_)
                | Response::ProcessTree(_)
                | Response::ProcessTreePage(_)
                | Response::ProcessFeatures(_)
                | Response::HostBaselineInspection(_)
                | Response::HostBaselineReset(_)
                | Response::HostBaselineMaintenance(_),
            ) => {
                return Err("agent returned an invalid frame in the event stream".to_owned());
            }
            None => return Ok(()),
        }
    }
}

fn exchange(socket_path: &Path, request: Request) -> Result<Response, String> {
    let mut stream = connect(socket_path)?;
    send_request(&mut stream, request)?;
    let mut reader = BufReader::new(stream);
    read_response(&mut reader)?
        .ok_or_else(|| "agent closed the connection without a response".to_owned())
}

fn connect(socket_path: &Path) -> Result<UnixStream, String> {
    let stream = UnixStream::connect(socket_path).map_err(|error| {
        format!(
            "failed to connect to agent socket {}: {error}",
            socket_path.display()
        )
    })?;
    stream
        .set_read_timeout(Some(IPC_TIMEOUT))
        .map_err(|error| format!("failed to set IPC read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(IPC_TIMEOUT))
        .map_err(|error| format!("failed to set IPC write timeout: {error}"))?;
    Ok(stream)
}

fn send_request(stream: &mut UnixStream, request: Request) -> Result<(), String> {
    let mut request = serde_json::to_vec(&request)
        .map_err(|error| format!("failed to encode request: {error}"))?;
    request.push(b'\n');
    stream
        .write_all(&request)
        .map_err(|error| format!("failed to write IPC request: {error}"))
}

fn read_response(reader: &mut BufReader<UnixStream>) -> Result<Option<Response>, String> {
    let mut response = Vec::with_capacity(1_024);
    let bytes_read = (&mut *reader)
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut response)
        .map_err(|error| format!("failed to read response: {error}"))?;
    if bytes_read == 0 {
        return Ok(None);
    }
    if bytes_read > MAX_FRAME_BYTES {
        return Err(format!("agent response exceeds {MAX_FRAME_BYTES} bytes"));
    }

    decode_response_frame(&response).map(Some)
}

fn decode_response_frame(frame: &[u8]) -> Result<Response, String> {
    match serde_json::from_slice::<Response>(frame) {
        Ok(response) => Ok(response),
        Err(error) => {
            // A prior agent may have a valid envelope but lack fields that
            // this version's strict response type requires. Diagnose that
            // version mismatch before calling the frame malformed. Do not
            // accept or reinterpret any old payload as current data.
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(frame)
                && value.get("response").and_then(serde_json::Value::as_str) != Some("error")
                && let Some(actual) = value
                    .get("protocol_version")
                    .and_then(serde_json::Value::as_u64)
                && actual != u64::from(PROTOCOL_VERSION)
                && let Ok(actual) = u32::try_from(actual)
            {
                return Err(protocol_mismatch(actual));
            }
            Err(format!("agent returned invalid JSON: {error}"))
        }
    }
}

fn protocol_mismatch(actual: u32) -> String {
    format!("unsupported agent protocol {actual}; dactl expects {PROTOCOL_VERSION}")
}
