//! Strict command-line parsing for the local control interface.

use std::ffi::OsString;
use std::path::PathBuf;

use darkaegis_behavior::{
    DEFAULT_HOST_BASELINE_INSPECTION_ENTRIES, HostBaselineDimension,
    MAX_HOST_BASELINE_INSPECTION_ENTRIES, MAX_PROCESS_TREE_PAGE_NODES,
};
use darkaegis_common::config::DEFAULT_SOCKET_PATH;
use darkaegis_events::AlertSeverity;
use darkaegis_protocol::{
    AlertProcessFilter, MAX_ALERT_QUERY_ID_BYTES, MAX_ALERT_SOURCE_EVENT_ID_BYTES,
    MAX_ALERT_SUMMARY_PAGE_SIZE, MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES,
    MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES, MAX_HOST_BASELINE_MAINTENANCE_PATHS,
    MAX_HOST_BASELINE_MAINTENANCE_SECONDS, MAX_RECENT_ALERTS,
    MIN_HOST_BASELINE_MAINTENANCE_SECONDS,
};

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Command {
    Coverage {
        socket_path: PathBuf,
        json: bool,
        verify_process: bool,
    },
    Maintenance {
        arguments: Vec<OsString>,
    },
    Runtime {
        arguments: Vec<OsString>,
    },
    Behavior {
        arguments: Vec<OsString>,
    },
    /// Explicit leased network containment and recovery.
    Quarantine {
        arguments: Vec<OsString>,
    },
    Authentication {
        arguments: Vec<OsString>,
    },
    Isolation {
        arguments: Vec<OsString>,
    },
    Workload {
        socket_path: PathBuf,
        json: bool,
        profile: Option<String>,
    },
    Response {
        arguments: Vec<OsString>,
    },
    Help,

    Console {
        socket_path: PathBuf,
    },
    Version {
        json: bool,
    },
    Status {
        socket_path: PathBuf,
        json: bool,
    },
    RequireFileWrite {
        unit: String,
        path: PathBuf,
        socket_path: PathBuf,
    },
    Protection {
        socket_path: PathBuf,
        json: bool,
    },
    ConfigDiff {
        current: PathBuf,
        candidate: PathBuf,
        json: bool,
    },
    ConfigCheck {
        config_path: Option<PathBuf>,
        json: bool,
    },
    AlertsTest {
        socket_path: PathBuf,
        severity: Option<AlertSeverity>,
        json: bool,
    },
    AlertsRecent {
        socket_path: PathBuf,
        limit: u16,
        json: bool,
    },
    AlertsList {
        socket_path: PathBuf,
        before: Option<String>,
        limit: u16,
        severity: Option<AlertSeverity>,
        rule_id: Option<String>,
        process: Option<AlertProcessFilter>,
        json: bool,
    },
    AlertsHistory {
        socket_path: PathBuf,
        before: Option<String>,
        limit: u16,
        severity: Option<AlertSeverity>,
        rule_id: Option<String>,
        process: Option<AlertProcessFilter>,
        source_event_id: Option<String>,
        json: bool,
    },
    Digest {
        watch: bool,
        arguments: Vec<OsString>,
    },
    FollowUp {
        arguments: Vec<OsString>,
    },
    Evidence {
        arguments: Vec<OsString>,
    },
    AlertsShow {
        socket_path: PathBuf,
        alert_id: String,
        json: bool,
    },
    AlertsEvidence {
        socket_path: PathBuf,
        alert_id: String,
        event_id: String,
        json: bool,
    },
    Events {
        socket_path: PathBuf,
        json: bool,
    },
    Tree {
        pid: Option<u32>,
        offset: Option<u32>,
        limit: Option<u16>,
        socket_path: PathBuf,
        json: bool,
    },
    Features {
        pid: u32,
        socket_path: PathBuf,
        json: bool,
    },
    BaselineInspect {
        dimension: HostBaselineDimension,
        offset: u32,
        limit: u16,
        socket_path: PathBuf,
        json: bool,
    },
    BaselineReset {
        socket_path: PathBuf,
        json: bool,
    },
    BaselineMaintenanceStart {
        duration_seconds: u32,
        executable_paths: Vec<String>,
        socket_path: PathBuf,
        json: bool,
    },
    BaselineMaintenanceStop {
        socket_path: PathBuf,
        json: bool,
    },
}

pub(crate) struct Args;

impl Args {
    pub(crate) fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
        let mut arguments = arguments.into_iter();
        let Some(command) = arguments.next() else {
            return Ok(Command::Help);
        };
        let command = command
            .to_str()
            .ok_or_else(|| "command must be valid UTF-8".to_owned())?;

        match command {
            "maintenance" => Ok(Command::Maintenance {
                arguments: arguments.collect(),
            }),
            "runtime" => Ok(Command::Runtime {
                arguments: arguments.collect(),
            }),
            "behavior" => Ok(Command::Behavior {
                arguments: arguments.collect(),
            }),
            "authentication" => Ok(Command::Authentication {
                arguments: arguments.collect(),
            }),
            "quarantine" => Ok(Command::Quarantine {
                arguments: arguments.collect(),
            }),
            "isolation" => Ok(Command::Isolation {
                arguments: arguments.collect(),
            }),
            "hunt" | "watch" => Ok(Command::Digest {
                watch: command == "watch",
                arguments: arguments.collect(),
            }),
            "evidence" => Ok(Command::Evidence {
                arguments: arguments.collect(),
            }),
            "follow-up" => Ok(Command::FollowUp {
                arguments: arguments.collect(),
            }),
            "response" => Ok(Command::Response {
                arguments: arguments.collect(),
            }),
            "help" | "--help" | "-h" => no_remaining(arguments, Command::Help),
            "version" => parse_version(arguments),
            "status" => parse_status(arguments),
            "coverage" => parse_coverage(arguments),
            "protection" => parse_protection(arguments),
            "workload" => {
                let mut profile = None;
                let mut remaining = Vec::new();
                while let Some(arg) = arguments.next() {
                    if arg == "--profile" {
                        let id = arguments
                            .next()
                            .and_then(|v| v.into_string().ok())
                            .ok_or("--profile requires an ID")?;
                        profile = if id == "default" { None } else { Some(id) };
                    } else {
                        remaining.push(arg);
                    }
                }
                match parse_status(remaining.into_iter())? {
                    Command::Status { socket_path, json } => Ok(Command::Workload {
                        socket_path,
                        json,
                        profile,
                    }),
                    _ => Err("invalid workload options".into()),
                }
            }
            "console" => parse_console(arguments),
            "config" => parse_config(arguments),
            "alerts" => parse_alerts(arguments),
            "events" => parse_events(arguments),
            "tree" => parse_tree(arguments),
            "features" => parse_features(arguments),
            "baseline" => parse_baseline(arguments),
            value => Err(format!("unknown command: {value}")),
        }
    }

    pub(crate) const fn usage() -> &'static str {
        concat!(
            "Package reference: dactl maintenance verify --plan FILE --output REPORT.md [--scratch-directory PRIVATE_DIRECTORY] [--json]. Offline subsequent-file evidence; no benign verdict or transaction authorization.\n",
            "Runtime review: dactl runtime review [--runtime shell|python] [--config PATH] [--output FILE] [--json]\nReapproval: dactl runtime approve --review FILE --expected-sha256 HASH --reason TEXT --confirm [--config PATH] [--restart] [--json]\nRecovery: dactl runtime recover --config PATH --confirm [--json]. Observed hashes do not authenticate packages.\n",
            "Behavior policy: dactl behavior [status|history] [--profile ID] [--socket PATH] [--json]\nMode: dactl behavior mode off|audit|enforce [--profile ID] [--confirm] [--socket PATH] [--json]\n",
            "Workload profiles: omit --profile or use default for the legacy policy. Console Health -> b uses [ and ] to select a profile.\nPreview local configuration: dactl config diff CURRENT.toml CANDIDATE.toml [--json]\nLogin outcomes: dactl authentication [--json] [--socket PATH]\nFile quarantine: dactl quarantine list|inspect|hold|check|restore|sign-off (use --help for details)\nNetwork containment: dactl isolation status|inspect|history|isolate|release [--socket PATH] [--json] [--seconds N] [--reason TEXT --confirm]. Isolation uses a finite lease.\n",
            "Digest hunt: dactl hunt sha256 DIGEST [--hours N] [--uid UID] [--kind KIND] [--json]\n",
            "Advisory watches: dactl watch add|list|matches|remove [DIGEST] (dactl watch --help)\n",
            "Portable evidence · dactl evidence preview|export ALERT_ID | list | remove ID | verify|show FILE --key KEY_FILE (see dactl evidence --help)\n",
            "Local follow-up: dactl follow-up list | save ALERT_ID [--note-stdin] | show|receipts|remove ALERT_ID | link|unlink ALERT_ID process|network REQUEST_ID [--socket PATH] [--json]\n",
            "Process response: dactl response inspect|terminate|kill|history --pid PID --start-monotonic-ns NS --boot-session-id UUID [--generation-domain DOMAIN] [--socket PATH] [--json]\nTerminate (SIGTERM) and kill (SIGKILL) require --reason TEXT --confirm. Kill also needs separate host consent and exact execution identity. History accepts an omitted target.\n",
            "Usage:\n  dactl version [--json]\n  dactl status [--socket PATH] [--json]\n  dactl coverage [--socket PATH] [--json] [--verify-process]\n  dactl workload [--profile ID] [--socket PATH] [--json]\n  dactl protection [--socket PATH] [--json]\n  dactl protection require-file-write UNIT /absolute/file [--socket PATH]\n  dactl config check [--config PATH] [--json]\n  dactl alerts test [--severity LEVEL] [--socket PATH] [--json]\n  dactl alerts recent [--limit N] [--socket PATH] [--json]\n  dactl alerts list [--before ALERT_ID] [--limit N] [--severity LEVEL] [--rule RULE_ID] [--pid PID --start-monotonic-ns NS --boot-session-id BOOT [--generation-domain DOMAIN]] [--socket PATH] [--json]\n  dactl alerts history [--before ALERT_ID] [--limit N] [--severity LEVEL] [--rule RULE_ID] [--source-event-id EVENT_ID] [--pid PID --start-monotonic-ns NS --boot-session-id BOOT [--generation-domain DOMAIN]] [--socket PATH] [--json]\n  dactl alerts show ALERT_ID [--socket PATH] [--json]\n  dactl events [--socket PATH] [--json]\n  dactl tree [PID] [--offset N] [--limit N] [--socket PATH] [--json]\n  dactl features PID [--socket PATH] [--json]\n  dactl baseline inspect DIMENSION [--offset N] [--limit N] [--socket PATH] [--json]\n  dactl baseline reset --confirm [--socket PATH] [--json]\n  dactl baseline maintenance start --duration SECONDS --path PATH [--path PATH ...] [--socket PATH] [--json]\n  dactl baseline maintenance stop [--socket PATH] [--json]\n\nAlert test with --severity emits a labeled diagnostic, not a detection. Alert list/recent/history limits are 1 through 4; severities: informational, low, medium, high, critical. Process filtering requires PID, birth and boot. Omitted generation domain means legacy; use linux_task_birth_monotonic_ns_v1 for exact kernel birth. Full show detail is process-lifetime unless a separately opt-in local store retains it; protected history checkpoints summaries only. Stored history requires the separately opt-in local full-alert store; pages are live, not snapshots.\nTree pagination is activated by --offset or --limit; page limits are 1 through 16.\nBaseline dimensions: process, executable-path, parent-child, user-process, process-destination, destination-ip, destination-port, process-file-path",
            "\nExact retained fault: dactl alerts evidence ALERT_ID EVENT_ID [--socket PATH] [--json] (requires separate local fault-evidence opt-in)\nInteractive: dactl console [--socket PATH] (Health can change staged protection mode; requires a terminal)\n"
        )
    }
}

fn parse_console(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut socket_path = None;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let value = arguments.next().ok_or("--socket requires a path")?;
                if socket_path.replace(PathBuf::from(value)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some(value) => return Err(format!("unknown console option: {value}")),
            None => return Err("console options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::Console {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
    })
}

fn parse_version(arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut json = false;
    for argument in arguments {
        match argument.to_str() {
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown version option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::Version { json })
}

fn parse_coverage(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut options = Vec::new();
    let mut verify_process = false;
    while let Some(arg) = arguments.next() {
        if arg == "--verify-process" {
            if verify_process {
                return Err("--verify-process may only be specified once".to_owned());
            }
            verify_process = true;
        } else {
            let socket = arg == "--socket";
            options.push(arg);
            if socket {
                options.push(arguments.next().ok_or("--socket requires a path")?);
            }
        }
    }
    let Command::Status { socket_path, json } = parse_status(options.into_iter())? else {
        return Err("invalid coverage options".to_owned());
    };
    Ok(Command::Coverage {
        socket_path,
        json,
        verify_process,
    })
}

fn parse_status(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut socket_path = None;
    let mut json = false;

    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown status option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }

    Ok(Command::Status {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_protection(arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut arguments = arguments.peekable();
    if arguments.peek().and_then(|v| v.to_str()) == Some("require-file-write") {
        arguments.next();
        let usage =
            "usage: dactl protection require-file-write UNIT /absolute/file [--socket PATH]";
        let unit = arguments
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or(usage)?;
        let path = PathBuf::from(arguments.next().ok_or(usage)?);
        let Command::Status {
            socket_path,
            json: false,
        } = parse_status(arguments)?
        else {
            return Err(usage.into());
        };
        if !unit.ends_with(".service") || !path.is_absolute() {
            return Err(usage.into());
        }
        return Ok(Command::RequireFileWrite {
            unit,
            path,
            socket_path,
        });
    }
    match parse_status(arguments)
        .map_err(|error| error.replace("unknown status option", "unknown protection option"))?
    {
        Command::Status { socket_path, json } => Ok(Command::Protection { socket_path, json }),
        _ => Err("invalid protection options".to_owned()),
    }
}

fn parse_config(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let subcommand = arguments
        .next()
        .ok_or_else(|| "config requires the 'check' subcommand".to_owned())?;
    if subcommand.to_str() == Some("diff") {
        let usage = "dactl config diff CURRENT.toml CANDIDATE.toml [--json]";
        let current = PathBuf::from(arguments.next().ok_or(usage)?);
        let candidate = PathBuf::from(arguments.next().ok_or(usage)?);
        let json = match arguments.next() {
            None => false,
            Some(flag) if flag == "--json" && arguments.next().is_none() => true,
            _ => return Err(usage.into()),
        };
        return Ok(Command::ConfigDiff {
            current,
            candidate,
            json,
        });
    }
    if subcommand.to_str() != Some("check") {
        return Err("config supports check or diff".to_owned());
    }

    let mut config_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--config") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--config requires a path".to_owned())?;
                if config_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--config may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown config check option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }

    Ok(Command::ConfigCheck { config_path, json })
}

fn parse_alerts(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let subcommand = arguments.next().ok_or_else(|| {
        "alerts requires 'test', 'recent', 'list', 'history', 'show', or 'evidence'".to_owned()
    })?;
    if subcommand.to_str() == Some("show") {
        return parse_alert_show(arguments);
    }
    if subcommand.to_str() == Some("evidence") {
        return parse_alert_evidence(arguments);
    }
    let mode = match subcommand.to_str() {
        Some("test") => "test",
        Some("recent") => "recent",
        Some("list") => "list",
        Some("history") => "history",
        _ => {
            return Err(
                "alerts only supports 'test', 'recent', 'list', 'history', 'show', and 'evidence'"
                    .to_owned(),
            );
        }
    };

    let mut socket_path = None;
    let mut json = false;
    let mut limit = None;
    let mut before = None;
    let mut severity = None;
    let mut rule_id = None;
    let mut source_event_id = None;
    let mut pid = None;
    let mut start_time_monotonic_ns = None;
    let mut generation_domain = None;
    let mut boot_session_id = None;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some("--limit") if mode != "test" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--limit requires a number".to_owned())?;
                let parsed = value
                    .to_str()
                    .ok_or_else(|| "--limit must be valid UTF-8".to_owned())?
                    .parse::<u16>()
                    .map_err(|_| "--limit must be a positive integer".to_owned())?;
                let maximum = if mode == "recent" {
                    MAX_RECENT_ALERTS
                } else {
                    MAX_ALERT_SUMMARY_PAGE_SIZE
                };
                if parsed == 0 || parsed > maximum {
                    return Err(format!("--limit must be between 1 and {maximum}"));
                }
                if limit.replace(parsed).is_some() {
                    return Err("--limit may only be specified once".to_owned());
                }
            }
            Some("--before") if mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--before requires an alert ID".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--before must be valid UTF-8".to_owned())?;
                if !valid_alert_query_id(value) {
                    return Err("--before requires a valid exact alert ID".to_owned());
                }
                if before.replace(value.to_owned()).is_some() {
                    return Err("--before may only be specified once".to_owned());
                }
            }
            Some("--severity") if mode == "test" || mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--severity requires a level".to_owned())?;
                let parsed = match value.to_str() {
                    Some("informational") => AlertSeverity::Informational,
                    Some("low") => AlertSeverity::Low,
                    Some("medium") => AlertSeverity::Medium,
                    Some("high") => AlertSeverity::High,
                    Some("critical") => AlertSeverity::Critical,
                    _ => {
                        return Err(
                            "--severity requires informational, low, medium, high, or critical"
                                .to_owned(),
                        );
                    }
                };
                if severity.replace(parsed).is_some() {
                    return Err("--severity may only be specified once".to_owned());
                }
            }
            Some("--rule") if mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--rule requires a detector ID".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--rule must be valid UTF-8".to_owned())?;
                if !valid_alert_query_id(value) {
                    return Err("--rule requires a valid exact detector ID".to_owned());
                }
                if rule_id.replace(value.to_owned()).is_some() {
                    return Err("--rule may only be specified once".to_owned());
                }
            }
            Some("--source-event-id") if mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--source-event-id requires an exact event ID".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--source-event-id must be valid UTF-8".to_owned())?;
                if value.is_empty()
                    || value.len() > MAX_ALERT_SOURCE_EVENT_ID_BYTES
                    || !value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                    })
                {
                    return Err("--source-event-id requires a valid exact event ID".to_owned());
                }
                if source_event_id.replace(value.to_owned()).is_some() {
                    return Err("--source-event-id may only be specified once".to_owned());
                }
            }
            Some("--pid") if mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--pid requires a positive process ID".to_owned())?;
                let parsed = value
                    .to_str()
                    .and_then(|value| value.parse::<u32>().ok())
                    .filter(|value| *value > 0)
                    .ok_or_else(|| "--pid requires a positive process ID".to_owned())?;
                if pid.replace(parsed).is_some() {
                    return Err("--pid may only be specified once".to_owned());
                }
            }
            Some("--start-monotonic-ns") if mode == "list" || mode == "history" => {
                let value = arguments.next().ok_or_else(|| {
                    "--start-monotonic-ns requires a positive nanosecond value".to_owned()
                })?;
                let parsed = value
                    .to_str()
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value > 0)
                    .ok_or_else(|| {
                        "--start-monotonic-ns requires a positive nanosecond value".to_owned()
                    })?;
                if start_time_monotonic_ns.replace(parsed).is_some() {
                    return Err("--start-monotonic-ns may only be specified once".to_owned());
                }
            }
            Some("--generation-domain") if mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .ok_or("--generation-domain requires a source contract")?;
                let parsed = value
                    .to_str()
                    .ok_or("invalid generation domain")?
                    .parse::<darkaegis_events::ProcessGenerationDomain>()?;
                if generation_domain.replace(parsed).is_some() {
                    return Err("--generation-domain may only be specified once".to_owned());
                }
            }
            Some("--boot-session-id") if mode == "list" || mode == "history" => {
                let value = arguments
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .filter(|s| darkaegis_events::valid_boot_session_id(s))
                    .ok_or("--boot-session-id requires a canonical boot token")?;
                if boot_session_id.replace(value).is_some() {
                    return Err("--boot-session-id may only be specified once".into());
                }
            }
            Some(value) => return Err(format!("unknown alerts option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }

    let socket_path = socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    if mode == "recent" {
        Ok(Command::AlertsRecent {
            socket_path,
            limit: limit.unwrap_or(MAX_RECENT_ALERTS),
            json,
        })
    } else if mode == "list" || mode == "history" {
        let process = match (pid, start_time_monotonic_ns) {
            (Some(pid), Some(start_time_monotonic_ns)) => Some(AlertProcessFilter {
                boot_session_id: boot_session_id
                    .ok_or("process filters require --boot-session-id")?,
                generation_domain: generation_domain.unwrap_or_default(),
                pid,
                start_time_monotonic_ns,
            }),
            (None, None) if generation_domain.is_none() && boot_session_id.is_none() => None,
            _ => {
                return Err("--pid and --start-monotonic-ns must be specified together".to_owned());
            }
        };
        if mode == "history" {
            Ok(Command::AlertsHistory {
                socket_path,
                before,
                limit: limit.unwrap_or(MAX_ALERT_SUMMARY_PAGE_SIZE),
                severity,
                rule_id,
                process,
                source_event_id,
                json,
            })
        } else {
            Ok(Command::AlertsList {
                socket_path,
                before,
                limit: limit.unwrap_or(MAX_ALERT_SUMMARY_PAGE_SIZE),
                severity,
                rule_id,
                process,
                json,
            })
        }
    } else {
        Ok(Command::AlertsTest {
            socket_path,
            severity,
            json,
        })
    }
}

fn parse_alert_show(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let alert_id = arguments
        .next()
        .ok_or_else(|| "alerts show requires an exact alert ID".to_owned())?;
    let alert_id = alert_id
        .to_str()
        .ok_or_else(|| "alert ID must be valid UTF-8".to_owned())?;
    if !valid_alert_query_id(alert_id) {
        return Err("alerts show requires a valid exact alert ID".to_owned());
    }
    let alert_id = alert_id.to_owned();
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown alerts show option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::AlertsShow {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        alert_id,
        json,
    })
}

fn parse_alert_evidence(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let alert_id = arguments
        .next()
        .ok_or_else(|| "alerts evidence requires an exact alert ID".to_owned())?;
    let event_id = arguments
        .next()
        .ok_or_else(|| "alerts evidence requires an exact source-event ID".to_owned())?;
    let alert_id = alert_id
        .to_str()
        .filter(|value| valid_alert_query_id(value))
        .ok_or_else(|| "alerts evidence requires a valid exact alert ID".to_owned())?
        .to_owned();
    let event_id = event_id
        .to_str()
        .filter(|value| {
            !value.is_empty()
                && value.len() <= MAX_ALERT_SOURCE_EVENT_ID_BYTES
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                })
        })
        .ok_or_else(|| "alerts evidence requires a valid exact source-event ID".to_owned())?
        .to_owned();
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown alerts evidence option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::AlertsEvidence {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        alert_id,
        event_id,
        json,
    })
}

fn valid_alert_query_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ALERT_QUERY_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn parse_events(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown events option: {value}")),
            None => return Err("options must be valid UTF-8".to_owned()),
        }
    }

    Ok(Command::Events {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_tree(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut pid = None;
    let mut offset = None;
    let mut limit = None;
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--offset") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--offset requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--offset must be valid UTF-8".to_owned())?
                    .parse::<u32>()
                    .map_err(|_| "--offset must be an unsigned integer".to_owned())?;
                if offset.replace(value).is_some() {
                    return Err("--offset may only be specified once".to_owned());
                }
            }
            Some("--limit") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--limit requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--limit must be valid UTF-8".to_owned())?
                    .parse::<usize>()
                    .map_err(|_| "--limit must be an unsigned integer".to_owned())?;
                if value == 0 || value > MAX_PROCESS_TREE_PAGE_NODES {
                    return Err(format!(
                        "--limit must be between 1 and {MAX_PROCESS_TREE_PAGE_NODES}"
                    ));
                }
                let value = u16::try_from(value)
                    .map_err(|_| "--limit is outside the supported range".to_owned())?;
                if limit.replace(value).is_some() {
                    return Err("--limit may only be specified once".to_owned());
                }
            }
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) if value.starts_with('-') => {
                return Err(format!("unknown tree option: {value}"));
            }
            Some(value) => {
                if pid.is_some() {
                    return Err("tree accepts at most one PID".to_owned());
                }
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid process PID: {value}"))?;
                if parsed == 0 {
                    return Err("process PID must be non-zero".to_owned());
                }
                pid = Some(parsed);
            }
            None => return Err("options and PID must be valid UTF-8".to_owned()),
        }
    }

    Ok(Command::Tree {
        pid,
        offset,
        limit,
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_features(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut pid = None;
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) if value.starts_with('-') => {
                return Err(format!("unknown features option: {value}"));
            }
            Some(value) => {
                if pid.is_some() {
                    return Err("features requires exactly one PID".to_owned());
                }
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid process PID: {value}"))?;
                if parsed == 0 {
                    return Err("process PID must be non-zero".to_owned());
                }
                pid = Some(parsed);
            }
            None => return Err("options and PID must be valid UTF-8".to_owned()),
        }
    }

    Ok(Command::Features {
        pid: pid.ok_or_else(|| "features requires exactly one PID".to_owned())?,
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_baseline(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let subcommand = arguments.next().ok_or_else(|| {
        "baseline requires the 'inspect', 'reset', or 'maintenance' subcommand".to_owned()
    })?;
    match subcommand.to_str() {
        Some("inspect") => parse_baseline_inspect(arguments),
        Some("reset") => parse_baseline_reset(arguments),
        Some("maintenance") => parse_baseline_maintenance(arguments),
        Some(_) => Err(
            "baseline only supports the 'inspect', 'reset', and 'maintenance' subcommands"
                .to_owned(),
        ),
        None => Err("baseline subcommand must be valid UTF-8".to_owned()),
    }
}

fn parse_baseline_maintenance(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<Command, String> {
    let action = arguments
        .next()
        .ok_or_else(|| "baseline maintenance requires 'start' or 'stop'".to_owned())?;
    match action.to_str() {
        Some("start") => parse_baseline_maintenance_start(arguments),
        Some("stop") => parse_baseline_maintenance_stop(arguments),
        Some(_) => Err("baseline maintenance only supports 'start' and 'stop'".to_owned()),
        None => Err("baseline maintenance action must be valid UTF-8".to_owned()),
    }
}

fn parse_baseline_maintenance_start(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<Command, String> {
    let mut duration_seconds = None;
    let mut executable_paths = Vec::new();
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--duration") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--duration requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--duration must be valid UTF-8".to_owned())?
                    .parse::<u32>()
                    .map_err(|_| "--duration must be an unsigned integer".to_owned())?;
                if !(MIN_HOST_BASELINE_MAINTENANCE_SECONDS..=MAX_HOST_BASELINE_MAINTENANCE_SECONDS)
                    .contains(&value)
                {
                    return Err(format!(
                        "--duration must be between {MIN_HOST_BASELINE_MAINTENANCE_SECONDS} and {MAX_HOST_BASELINE_MAINTENANCE_SECONDS} seconds"
                    ));
                }
                if duration_seconds.replace(value).is_some() {
                    return Err("--duration may only be specified once".to_owned());
                }
            }
            Some("--path") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--path requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--path must be valid UTF-8".to_owned())?;
                validate_maintenance_path(value)?;
                if executable_paths.iter().any(|path| path == value) {
                    return Err("--path values must be unique".to_owned());
                }
                executable_paths.push(value.to_owned());
                if executable_paths.len() > MAX_HOST_BASELINE_MAINTENANCE_PATHS {
                    return Err(format!(
                        "--path may be specified at most {MAX_HOST_BASELINE_MAINTENANCE_PATHS} times"
                    ));
                }
                if executable_paths.iter().map(String::len).sum::<usize>()
                    > MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES
                {
                    return Err(format!(
                        "--path values cannot exceed {MAX_HOST_BASELINE_MAINTENANCE_PATH_TOTAL_BYTES} total bytes"
                    ));
                }
            }
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => {
                return Err(format!(
                    "unknown baseline maintenance start option: {value}"
                ));
            }
            None => return Err("baseline maintenance options must be valid UTF-8".to_owned()),
        }
    }
    let duration_seconds = duration_seconds
        .ok_or_else(|| "baseline maintenance start requires --duration".to_owned())?;
    if executable_paths.is_empty() {
        return Err("baseline maintenance start requires at least one --path".to_owned());
    }
    Ok(Command::BaselineMaintenanceStart {
        duration_seconds,
        executable_paths,
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_baseline_maintenance_stop(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<Command, String> {
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => {
                return Err(format!("unknown baseline maintenance stop option: {value}"));
            }
            None => return Err("baseline maintenance options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::BaselineMaintenanceStop {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn validate_maintenance_path(value: &str) -> Result<(), String> {
    let path = std::path::Path::new(value);
    if value.is_empty()
        || value.len() > MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES
        || !path.is_absolute()
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        || value.chars().any(char::is_control)
    {
        return Err(format!(
            "--path must be absolute, contain no '..' or control characters, and use at most {MAX_HOST_BASELINE_MAINTENANCE_PATH_BYTES} bytes"
        ));
    }
    Ok(())
}

fn parse_baseline_inspect(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<Command, String> {
    let dimension = arguments
        .next()
        .ok_or_else(|| "baseline inspect requires a dimension".to_owned())?;
    let dimension = match dimension.to_str() {
        Some("process") => HostBaselineDimension::Process,
        Some("executable-path") => HostBaselineDimension::ExecutablePath,
        Some("parent-child") => HostBaselineDimension::ParentChild,
        Some("user-process") => HostBaselineDimension::UserProcess,
        Some("process-destination") => HostBaselineDimension::ProcessDestination,
        Some("destination-ip") => HostBaselineDimension::DestinationIp,
        Some("destination-port") => HostBaselineDimension::DestinationPort,
        Some("process-file-path") => HostBaselineDimension::ProcessFilePath,
        Some(value) => return Err(format!("unknown baseline dimension: {value}")),
        None => return Err("baseline dimension must be valid UTF-8".to_owned()),
    };
    let mut offset = None;
    let mut limit = None;
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--offset") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--offset requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--offset must be valid UTF-8".to_owned())?
                    .parse::<u32>()
                    .map_err(|_| "--offset must be an unsigned integer".to_owned())?;
                if offset.replace(value).is_some() {
                    return Err("--offset may only be specified once".to_owned());
                }
            }
            Some("--limit") => {
                let value = arguments
                    .next()
                    .ok_or_else(|| "--limit requires a value".to_owned())?;
                let value = value
                    .to_str()
                    .ok_or_else(|| "--limit must be valid UTF-8".to_owned())?
                    .parse::<usize>()
                    .map_err(|_| "--limit must be an unsigned integer".to_owned())?;
                if value == 0 || value > MAX_HOST_BASELINE_INSPECTION_ENTRIES {
                    return Err(format!(
                        "--limit must be between 1 and {MAX_HOST_BASELINE_INSPECTION_ENTRIES}"
                    ));
                }
                let value = u16::try_from(value)
                    .map_err(|_| "--limit is outside the supported range".to_owned())?;
                if limit.replace(value).is_some() {
                    return Err("--limit may only be specified once".to_owned());
                }
            }
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown baseline inspect option: {value}")),
            None => return Err("baseline inspect options must be valid UTF-8".to_owned()),
        }
    }
    Ok(Command::BaselineInspect {
        dimension,
        offset: offset.unwrap_or(0),
        limit: limit.unwrap_or(DEFAULT_HOST_BASELINE_INSPECTION_ENTRIES as u16),
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn parse_baseline_reset(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut confirmed = false;
    let mut socket_path = None;
    let mut json = false;
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--confirm") if !confirmed => confirmed = true,
            Some("--confirm") => return Err("--confirm may only be specified once".to_owned()),
            Some("--socket") => {
                let path = arguments
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_owned())?;
                if socket_path.replace(PathBuf::from(path)).is_some() {
                    return Err("--socket may only be specified once".to_owned());
                }
            }
            Some("--json") if !json => json = true,
            Some("--json") => return Err("--json may only be specified once".to_owned()),
            Some(value) => return Err(format!("unknown baseline reset option: {value}")),
            None => return Err("baseline reset options must be valid UTF-8".to_owned()),
        }
    }
    if !confirmed {
        return Err("baseline reset requires --confirm".to_owned());
    }
    Ok(Command::BaselineReset {
        socket_path: socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        json,
    })
}

fn no_remaining(
    mut arguments: impl Iterator<Item = OsString>,
    command: Command,
) -> Result<Command, String> {
    match arguments.next() {
        Some(argument) => Err(format!(
            "unexpected argument: {}",
            argument.to_string_lossy()
        )),
        None => Ok(command),
    }
}
