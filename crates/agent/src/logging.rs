//! Structured stdout logging for capture by `journald` under `systemd`.

use darkaegis_common::config::{AgentConfig, LogFormat};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Installs the process-global subscriber exactly once during startup.
pub(crate) fn init(config: &AgentConfig) -> Result<(), String> {
    // Security alerts remain visible even when an administrator raises the
    // operational log threshold. Alert severity is carried in a separate,
    // stable field and is not inferred from the tracing transport level.
    let filter = build_filter(config)?;

    match config.log_format {
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .flatten_event(true),
            )
            .try_init()
            .map_err(|error| error.to_string()),
        LogFormat::Compact => tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().compact().with_ansi(false))
            .try_init()
            .map_err(|error| error.to_string()),
    }
}

fn build_filter(config: &AgentConfig) -> Result<EnvFilter, String> {
    EnvFilter::try_new(format!(
        "{},{}=trace",
        config.log_level,
        crate::alerts::SECURITY_LOG_TARGET
    ))
    .map_err(|error| format!("invalid log filter: {error}"))
}
