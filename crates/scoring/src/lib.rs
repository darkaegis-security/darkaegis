//! Transparent deterministic local risk scoring for validated alerts.

use darkaegis_events::{
    AlertConfidence, AlertRiskAssessment, AlertSeverity, BehaviorCategory,
    RISK_SCORE_MODEL_VERSION, RiskBand, RiskFactor, RiskFactorKind,
};

/// Scores alert metadata with version-1 fixed weights.
///
/// This model deliberately uses only inputs already present in a canonical
/// detection finding. It does not claim path risk, rarity, user novelty,
/// malicious intent, or model inference. `supporting_evidence_count` excludes
/// the one primary record and is capped before it contributes points.
#[must_use]
pub fn score_alert(
    severity: AlertSeverity,
    confidence: AlertConfidence,
    category: BehaviorCategory,
    supporting_evidence_count: usize,
) -> AlertRiskAssessment {
    let severity_points = match severity {
        AlertSeverity::Informational => 0,
        AlertSeverity::Low => 20,
        AlertSeverity::Medium => 40,
        AlertSeverity::High => 60,
        AlertSeverity::Critical => 80,
    };
    let confidence_points = if severity == AlertSeverity::Informational {
        0
    } else {
        match confidence {
            AlertConfidence::Low => -10,
            AlertConfidence::Medium => 0,
            AlertConfidence::High => 5,
        }
    };
    let category_points = match category {
        BehaviorCategory::ExploitationAndMemoryAbuse | BehaviorCategory::PrivilegeEscalation => 10,
        BehaviorCategory::Persistence => 5,
        BehaviorCategory::Diagnostic
        | BehaviorCategory::Execution
        | BehaviorCategory::CredentialAccess
        | BehaviorCategory::Discovery
        | BehaviorCategory::CommandAndControl
        | BehaviorCategory::DefenseEvasion
        | BehaviorCategory::Collection
        | BehaviorCategory::LateralMovement
        | BehaviorCategory::Impact => 0,
    };
    let corroborating_count = supporting_evidence_count.min(4);
    let corroborating_points = i16::try_from(corroborating_count)
        .unwrap_or_default()
        .saturating_mul(5);
    let factors = vec![
        RiskFactor {
            kind: RiskFactorKind::RuleSeverity,
            points: severity_points,
            reason: format!("Rule severity '{severity}' contributes {severity_points} points."),
        },
        RiskFactor {
            kind: RiskFactorKind::DetectionConfidence,
            points: confidence_points,
            reason: format!(
                "Detection confidence '{confidence}' contributes {confidence_points} points; confidence describes rule satisfaction, not malicious certainty."
            ),
        },
        RiskFactor {
            kind: RiskFactorKind::BehaviorCategory,
            points: category_points,
            reason: format!(
                "Behavior category '{category}' contributes {category_points} points under risk model version {RISK_SCORE_MODEL_VERSION}."
            ),
        },
        RiskFactor {
            kind: RiskFactorKind::CorroboratingEvidence,
            points: corroborating_points,
            reason: format!(
                "{supporting_evidence_count} distinct supporting canonical records contribute {corroborating_points} points at 5 points each, capped at 20."
            ),
        },
    ];
    let total = factors
        .iter()
        .fold(0_i32, |sum, factor| {
            sum.saturating_add(i32::from(factor.points))
        })
        .clamp(0, 100);
    let score = u8::try_from(total).unwrap_or_default();

    AlertRiskAssessment {
        model_version: RISK_SCORE_MODEL_VERSION,
        score,
        band: RiskBand::from_score(score),
        factors,
    }
}

#[cfg(test)]
mod tests {
    use darkaegis_events::{AlertConfidence, AlertSeverity, BehaviorCategory, RiskBand};

    use super::score_alert;

    #[test]
    fn identical_inputs_are_reproducible() {
        let first = score_alert(
            AlertSeverity::High,
            AlertConfidence::Medium,
            BehaviorCategory::ExploitationAndMemoryAbuse,
            5,
        );
        let second = score_alert(
            AlertSeverity::High,
            AlertConfidence::Medium,
            BehaviorCategory::ExploitationAndMemoryAbuse,
            5,
        );

        assert_eq!(first, second);
        assert_eq!(first.score, 90);
        assert_eq!(first.band, RiskBand::Critical);
        assert_eq!(
            first
                .factors
                .iter()
                .map(|factor| factor.points)
                .sum::<i16>(),
            90
        );
    }

    #[test]
    fn weights_distinguish_current_rule_shapes() {
        let persistence = score_alert(
            AlertSeverity::Medium,
            AlertConfidence::High,
            BehaviorCategory::Persistence,
            0,
        );
        let web_shell = score_alert(
            AlertSeverity::High,
            AlertConfidence::High,
            BehaviorCategory::Execution,
            1,
        );
        let effective_root = score_alert(
            AlertSeverity::High,
            AlertConfidence::High,
            BehaviorCategory::PrivilegeEscalation,
            0,
        );

        assert_eq!(
            (persistence.score, persistence.band),
            (50, RiskBand::Medium)
        );
        assert_eq!((web_shell.score, web_shell.band), (70, RiskBand::High));
        assert_eq!(
            (effective_root.score, effective_root.band),
            (75, RiskBand::High)
        );
    }

    #[test]
    fn corroboration_is_capped_and_scores_are_bounded() {
        let low = score_alert(
            AlertSeverity::Low,
            AlertConfidence::Low,
            BehaviorCategory::Execution,
            0,
        );
        let critical = score_alert(
            AlertSeverity::Critical,
            AlertConfidence::High,
            BehaviorCategory::ExploitationAndMemoryAbuse,
            usize::MAX,
        );

        assert_eq!((low.score, low.band), (10, RiskBand::Informational));
        assert_eq!((critical.score, critical.band), (100, RiskBand::Critical));
        assert_eq!(critical.factors[3].points, 20);
    }

    #[test]
    fn diagnostic_self_test_stays_informational() {
        let assessment = score_alert(
            AlertSeverity::Informational,
            AlertConfidence::High,
            BehaviorCategory::Diagnostic,
            0,
        );

        assert_eq!(assessment.score, 0);
        assert_eq!(assessment.band, RiskBand::Informational);
    }
}
