//! Shared bounded verification diagnostics; readiness comes from native guards.
use darkaegis_protocol::{
    ServiceVerificationFailureKind as Kind, ServiceVerificationStage as Stage,
    ServiceVerificationStatus,
};
pub(crate) fn lines(status: Option<&ServiceVerificationStatus>) -> Vec<String> {
    let Some(s) = status else { return vec![] };
    if !s.valid() {
        return vec!["Service verification diagnostics unavailable.".into()];
    }
    let mut result = vec![format!(
        "Service verification reads: {} checks | {} recovered | {} failed | {} retries (this agent run)",
        s.checks, s.recovered_checks, s.failed_checks, s.retries
    )];
    if let Some(f) = &s.last_failure {
        let cause = match f.kind {
            Kind::Timeout => "timed out",
            Kind::Disconnected => "connection closed",
            Kind::MissingService => "service not loaded",
            Kind::AccessDenied => "access denied",
            Kind::PeerMismatch => "manager identity rejected",
            Kind::InvalidReply => "invalid reply",
            Kind::ActivationChanged => "activation changed",
            Kind::InvalidMetadata => "invalid metadata",
            Kind::Unavailable => "verification unavailable",
            Kind::OtherMethodError => "manager method error",
        };
        let phase = match f.stage {
            Stage::Connection => "broker connection",
            Stage::ManagerOwner => "manager authentication",
            Stage::UnitLookup => "unit lookup",
            Stage::UnitProperties => "unit metadata",
            Stage::ServiceProperties => "service metadata",
            Stage::ActivationCheck => "activation recheck",
        };
        let time = f
            .observed_unix_ms
            .map(crate::timestamp::local_datetime)
            .unwrap_or_else(|| "time unavailable".into());
        result.push(format!(
            "Last failed attempt: {cause} during {phase} | {time}. Recorded gaps remain separate."
        ));
    }
    result
}
