//! DarkAegis agent process entry point.

mod alert_rate_limit;
#[cfg(feature = "local-alert-sqlite")]
mod alert_store;
mod file_write;
mod alerts;
mod args;
mod authorization;
mod event_history;
mod authentication;
mod quarantine;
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

fn main() -> ExitCode {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from(file_write::continuity::ARG)]) {
        return match file_write::continuity::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("file guard: {e}");
                ExitCode::FAILURE
            }
        };
    }
    agent_main()
}

#[tokio::main]
async fn agent_main() -> ExitCode {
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
