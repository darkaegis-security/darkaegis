//! DarkAegis agent process entry point.

mod alert_rate_limit;
#[cfg(feature = "local-alert-sqlite")]
mod alert_store;
mod alerts;
mod args;
mod authorization;
mod event_history;
mod identity_context;
mod interpreter_evidence;
mod logging;
mod persistence_evidence;
mod prevention;
mod resolved_exec_observer;
mod server;

use std::process::ExitCode;

use args::{Args, StartupAction};
use darkaegis_common::config::Config;

#[tokio::main]
async fn main() -> ExitCode {
    let action = match Args::parse(std::env::args_os().skip(1)) {
        Ok(action) => action,
        Err(error) => {
            eprintln!("{error}\n\n{}", Args::usage());
            return ExitCode::from(2);
        }
    };

    match action {
        StartupAction::Help => {
            println!("{}", Args::usage());
            ExitCode::SUCCESS
        }
        StartupAction::Version => {
            println!("darkaegis-agent {}", darkaegis_common::VERSION);
            ExitCode::SUCCESS
        }
        StartupAction::Run(args) => run(args).await,
    }
}

async fn run(args: Args) -> ExitCode {
    let loaded = match Config::load(args.config_path.as_deref()) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("failed to start darkaegis-agent: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(error) = logging::init(&loaded.config.agent) {
        eprintln!("failed to initialize logging: {error}");
        return ExitCode::FAILURE;
    }

    match server::run(loaded).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(event = "agent_failure", error = %error, "agent stopped unexpectedly");
            ExitCode::FAILURE
        }
    }
}
