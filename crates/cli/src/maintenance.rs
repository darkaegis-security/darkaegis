//! Explicit offline reference review; local trust settings are preserved.
use std::{ffi::OsString, path::PathBuf};

pub(crate) fn run(arguments: Vec<OsString>) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = arguments;
        return Err("Package reference review is currently available on Linux.".into());
    }
    #[cfg(target_os = "linux")]
    {
        use darkaegis_common::maintenance_package;
        let mut args = arguments.into_iter();
        let operation = args
            .next()
            .and_then(|a| a.into_string().ok())
            .unwrap_or_else(|| "help".into());
        if operation == "evidence" {
            return crate::package_evidence::run(args.collect());
        }
        if matches!(
            operation.as_str(),
            "run" | "list" | "show" | "acknowledge" | "worker"
        ) {
            return crate::maintenance_transaction::run(&operation, args.collect());
        }
        if matches!(operation.as_str(), "help" | "--help" | "-h") {
            println!(
                "dactl maintenance verify --plan PATH --output REPORT.md [--scratch-directory PRIVATE_DIRECTORY] [--json]\n\nOffline package-reference review. Select an independent keyring and signer fingerprints in an owner-protected JSON plan. Compares the current regular file with an authenticated package member.\n\nNo package scripts, network downloads, trust/config changes, alert dismissal or prevention changes. The report stays local. A match does not establish the earlier transaction or malicious intent.\n\nSee docs/maintenance-package-review.md for plan formats, requirements and bounds."
            );
            println!(
                "\nFinding integration: dactl maintenance evidence --alert ID [--reference LOCAL_REFERENCE_ID] [--request ID] [--socket PATH] [--json]\nUses only administrator-prepared plans in /etc/darkaegis/package-references. Saves bounded local finding receipts; no report upload or automatic alert disposition."
            );
            println!(
                "\nExplicit updates: dactl maintenance run --plan LOCAL_PLAN_ID [--socket PATH] [--json]\nSaved transactions: dactl maintenance list | show --id ID | acknowledge --id ID\nRoot-only local approval with fixed dpkg/pacman, independently authenticated packages and existing selected observation/history. See docs/maintenance-transactions.md."
            );
            return Ok(());
        }
        if operation != "verify" {
            return Err("Use dactl maintenance verify or dactl maintenance help.".into());
        }
        let (mut plan_path, mut output, mut scratch) = (None, None, None);
        let mut json = false;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--json") if !json => json = true,
                Some("--plan") if plan_path.is_none() => {
                    plan_path = Some(PathBuf::from(args.next().ok_or("--plan requires a path")?))
                }
                Some("--output") if output.is_none() => {
                    output = Some(PathBuf::from(
                        args.next().ok_or("--output requires a path")?,
                    ))
                }
                Some("--scratch-directory") if scratch.is_none() => {
                    scratch = Some(PathBuf::from(
                        args.next().ok_or("--scratch-directory requires a path")?,
                    ))
                }
                _ => {
                    return Err(
                        "Unknown or repeated maintenance option. Use dactl maintenance help."
                            .into(),
                    );
                }
            }
        }
        let plan_path = plan_path.ok_or("--plan is required")?;
        let output = output.ok_or("--output is required")?;
        let plan = maintenance_package::load_plan(&plan_path).map_err(|e| e.to_string())?;
        let scratch =
            scratch.unwrap_or_else(|| PathBuf::from("/var/lib/darkaegis/maintenance-package-work"));
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(&scratch) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => {
                return Err("Cannot create the private package-review scratch directory.".into());
            }
        }
        let review = maintenance_package::verify(&plan, &scratch).map_err(|e| e.to_string())?;
        maintenance_package::save_report(&output, &review).map_err(|e| e.to_string())?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&review).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "{} · {} {} ({})",
                if review.current_file_matches {
                    "CURRENT FILE MATCHES AUTHENTICATED REFERENCE"
                } else {
                    "CURRENT FILE DIFFERS FROM AUTHENTICATED REFERENCE"
                },
                review.plan.package,
                review.plan.version,
                review.plan.architecture
            );
            println!(
                "Target: {}\nReport: {}",
                review.plan.target.display(),
                output.display()
            );
            println!(
                "Current-file evidence only; the earlier transaction and its authorization remain unverified. No alert or prevention settings changed."
            );
        }
        if !review.current_file_matches {
            return Err("Current file differs; the authenticated reference review was saved without changing the file.".into());
        }
        Ok(())
    }
}
