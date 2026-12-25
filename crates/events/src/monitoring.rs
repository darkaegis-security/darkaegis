//! Stable names for the independently selectable sources of investigation evidence.

use serde::{Deserialize, Serialize};

/// A source requirement describes operator intent. It never enables collection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitoringSource {
    /// Process lifecycle observations.
    Processes,
    /// Network connections and flows.
    Network,
    /// File operations in the selected scope.
    Filesystem,
    /// Selected privilege, fault, image, memory or process-access observations.
    SignalContext,
    /// Account and credential context.
    IdentityContext,
    /// Scoped interpreter observations.
    InterpreterEvidence,
    /// Scoped persistence mutations.
    PersistenceEvidence,
}

impl MonitoringSource {
    /// Stable presentation order, also used to validate complete reports.
    pub const ALL: [Self; 7] = [
        Self::Processes,
        Self::Network,
        Self::Filesystem,
        Self::SignalContext,
        Self::IdentityContext,
        Self::InterpreterEvidence,
        Self::PersistenceEvidence,
    ];

    /// Name used by the configuration and requested module list.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::Network => "network",
            Self::Filesystem => "filesystem",
            Self::SignalContext => "signal_context",
            Self::IdentityContext => "identity_context",
            Self::InterpreterEvidence => "interpreter_evidence",
            Self::PersistenceEvidence => "persistence_evidence",
        }
    }
}
