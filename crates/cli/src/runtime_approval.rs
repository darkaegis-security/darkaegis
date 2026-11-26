//! Local reviewed runtime approval.
use crate::client;
use darkaegis_common::{
    config::{Config, DEFAULT_CONFIG_PATH},
    runtime_approval as approval,
};
use std::{
    cell::Cell,
    ffi::OsString,
    fs,
    io::Read,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn systemctl(action: &str) -> Result<(), String> {
    unit(action, "darkaegis-agent.service").map(|_| ())
}
fn unit(action: &str, service: &str) -> Result<String, String> {
    unit_args(&[action, service])
}
fn unit_args(args: &[&str]) -> Result<String, String> {
    let mut child = Command::new("/usr/bin/systemctl")
        .arg("--no-ask-password")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start systemctl")?;
    let until = Instant::now() + Duration::from_secs(40);
    loop {
        match child.try_wait().map_err(|_| "cannot observe systemctl")? {
            Some(status) => {
                if !status.success() {
                    return Err("systemctl operation failed".into());
                }
                let mut body = vec![];
                child
                    .stdout
                    .take()
                    .ok_or("systemctl output unavailable")?
                    .take(4097)
                    .read_to_end(&mut body)
                    .map_err(|_| "cannot read systemctl output")?;
                if body.len() > 4096 {
                    return Err("systemctl output exceeds limit".into());
                }
                return String::from_utf8(body).map_err(|_| "systemctl output is not UTF-8".into());
            }
            None if Instant::now() < until => thread::sleep(Duration::from_millis(50)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("systemctl operation timed out".into());
            }
        }
    }
}
fn ready(path: &Path, config_path: &Path, runtime: &str, digest: &str) -> Result<(), String> {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if let Ok(status) = client::query_status(path) {
            if status.config_source == config_path.to_string_lossy()
                && status.process_identity.healthy
                && status.interpreter_evidence.active
                && status.interpreter_evidence.runtime_checks.iter().any(|c| {
                    c.kind == runtime && c.verified && c.observed_sha256.as_deref() == Some(digest)
                })
            {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err("reapproved runtime did not recover after restart".into())
}

pub(crate) fn run(arguments: Vec<OsString>) -> Result<(), String> {
    let mut args = arguments.into_iter();
    let operation = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("runtime requires review, approve or recover")?;
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut runtime = None;
    let mut output = None;
    let mut review_path = None;
    let mut expected = None;
    let mut reason = None;
    let mut confirm = false;
    let mut restart = false;
    let mut json = false;
    let mut seen = std::collections::HashSet::new();
    while let Some(option) = args.next() {
        let option = option
            .into_string()
            .map_err(|_| "runtime option must be UTF-8")?;
        if !seen.insert(option.clone()) {
            return Err(format!("duplicate runtime option {option}"));
        }
        match option.as_str() {
            "--json" => json = true,
            "--confirm" => confirm = true,
            "--restart" => restart = true,
            "--config" | "--runtime" | "--output" | "--review" | "--expected-sha256"
            | "--reason" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{option} needs a value"))?;
                match option.as_str() {
                    "--config" => config_path = value.into(),
                    "--output" => output = Some(PathBuf::from(value)),
                    "--review" => review_path = Some(PathBuf::from(value)),
                    "--runtime" => {
                        runtime = Some(value.into_string().map_err(|_| "runtime must be UTF-8")?)
                    }
                    "--expected-sha256" => {
                        expected = Some(value.into_string().map_err(|_| "digest must be UTF-8")?)
                    }
                    _ => reason = Some(value.into_string().map_err(|_| "reason must be UTF-8")?),
                }
            }
            _ => return Err(format!("unknown runtime option {option}")),
        }
    }
    let uid = rustix::process::geteuid().as_raw();
    if operation == "review" {
        if review_path.is_some() || expected.is_some() || reason.is_some() || confirm || restart {
            return Err("review does not accept approval/recovery options".into());
        }
        if output.is_some() && runtime.is_none() {
            return Err("saving a review requires --runtime shell or python".into());
        }
        let names = runtime.map_or_else(
            || vec!["shell".into(), "python".into()],
            |runtime| vec![runtime],
        );
        let mut reviews = vec![];
        let config = Config::load(Some(&config_path))
            .map_err(|e| e.to_string())?
            .config;
        for name in names {
            if name != "shell" && name != "python" {
                return Err("runtime must be shell or python".into());
            }
            let selected = if name == "shell" {
                config
                    .telemetry
                    .interpreter_evidence
                    .shell_executable
                    .is_some()
            } else {
                config
                    .telemetry
                    .interpreter_evidence
                    .python_executable
                    .is_some()
            };
            if selected {
                let mut review = approval::review(&config_path, &name, uid)?;
                review.package_record =
                    darkaegis_common::runtime_package::installed_record(&review.resolved_path);
                reviews.push(review);
            }
        }
        if let Some(output) = output {
            approval::save_review(
                &output,
                reviews.first().ok_or("runtime is not selected")?,
                uid,
            )?;
        }
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&reviews).map_err(|e| e.to_string())?
            );
        } else {
            if reviews.is_empty() {
                println!("No runtime selections are configured.");
            }
            for review in reviews {
                println!(
                    "{}: {}\n  Approved: {}\n  Observed: {}\n  {}",
                    review.runtime,
                    review.configured_path.display(),
                    review.approved_sha256,
                    review.observed_sha256,
                    if review.approved_sha256 == review.observed_sha256 {
                        "Approval matches these bytes; restart may be needed to restore attachment."
                    } else {
                        "Image changed. Verify the replacement independently before approving its digest."
                    }
                );
                if let Some(package) = review.package_record {
                    println!(
                        "  Package: {} {} ({}) — local record only",
                        package.name, package.version, package.manager
                    );
                }
            }
            println!(
                "This command does not authenticate packages or modify approval. A filename and local package records are insufficient."
            );
        }
        return Ok(());
    }
    if uid != 0 || !confirm {
        return Err("runtime changes require root and --confirm".into());
    }
    if operation == "recover" {
        if runtime.is_some()
            || output.is_some()
            || review_path.is_some()
            || expected.is_some()
            || reason.is_some()
            || restart
        {
            return Err("recover accepts --config, --confirm and --json; restart the restored service separately".into());
        }
        let result = approval::recover(&config_path, uid)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if operation != "approve" || runtime.is_some() || output.is_some() {
        return Err("approve requires --review, --expected-sha256, --reason and --confirm".into());
    }
    let reviewed = approval::load_review(&review_path.ok_or("approve requires --review")?, uid)?;
    let digest = expected.ok_or("approve requires an independently verified --expected-sha256")?;
    let reason = reason.ok_or("approve requires --reason")?;
    let config = Config::load(Some(&config_path))
        .map_err(|e| e.to_string())?
        .config;
    let live = client::query_status(&config.agent.socket_path);
    if restart {
        let status=live.map_err(|_|"cannot verify the running agent; approve offline without --restart only when its socket is absent")?;
        if status.config_source != config_path.to_string_lossy() {
            return Err("running agent uses a different configuration".into());
        }
        let main_pid = unit_args(&[
            "show",
            "darkaegis-agent.service",
            "--property=MainPID",
            "--value",
        ])?;
        if main_pid.trim().parse::<u32>().ok() != Some(status.pid) {
            return Err("selected agent is not the installed service; use offline approval for private instances".into());
        }
    } else if live.is_ok() || config.agent.socket_path.exists() {
        return Err("agent is running or its socket remains; use --restart or stop it before offline approval".into());
    }
    let audit = if config_path == Path::new(DEFAULT_CONFIG_PATH) {
        PathBuf::from("/var/lib/darkaegis/runtime-approvals")
    } else {
        config_path
            .parent()
            .ok_or("configuration parent unavailable")?
            .join("runtime-approvals")
    };
    if !audit.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&audit)
            .map_err(|_| "cannot create protected runtime audit directory")?;
    }
    let stopped = Cell::new(false);
    let result = approval::approve(
        &config_path,
        &reviewed,
        &digest,
        &reason,
        uid,
        &audit,
        || {
            if restart {
                stopped.set(true);
                systemctl("stop")?;
            }
            Ok(())
        },
        || {
            if restart {
                systemctl("start")?;
                ready(
                    &config.agent.socket_path,
                    &config_path,
                    &reviewed.runtime,
                    &digest,
                )?;
            }
            Ok(())
        },
    );
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            if stopped.get() {
                systemctl("restart").map_err(|_| {
                    format!("{error}; restored service failed to restart; inspect host locally")
                })?;
            }
            return Err(error);
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Runtime approval applied. {}\nAudit: {}",
            if restart {
                "Reviewed runtime verified after restart."
            } else {
                "Agent restart required before coverage can recover."
            },
            result["audit_path"].as_str().unwrap_or("unavailable")
        );
    }
    Ok(())
}
