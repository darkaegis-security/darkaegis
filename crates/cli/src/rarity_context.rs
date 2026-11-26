//! Presentation-only coverage of existing deterministic local-history features.
//!
//! This is not model inference, a threat score, or a new agent assessment.

use darkaegis_features::{FeatureObservation, FeatureValue, ProcessFeatureName};

const LOCAL_HISTORY_FEATURES: [ProcessFeatureName; 5] = [
    ProcessFeatureName::ParentChildRarity,
    ProcessFeatureName::DestinationPortRare,
    ProcessFeatureName::NetworkDestinationRarity,
    ProcessFeatureName::ProcessPathRarity,
    ProcessFeatureName::PrivilegeTargetUserRarity,
];

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct LocalHistoryCoverage {
    pub(crate) available: usize,
    pub(crate) total: usize,
}

pub(crate) fn coverage(values: &[FeatureValue]) -> LocalHistoryCoverage {
    let available = LOCAL_HISTORY_FEATURES
        .iter()
        .filter(|name| {
            values.iter().any(|value| {
                value.name == **name
                    && matches!(
                        value.observation,
                        FeatureObservation::NormalizedContinuous { .. }
                    )
            })
        })
        .count();
    LocalHistoryCoverage {
        available,
        total: LOCAL_HISTORY_FEATURES.len(),
    }
}
