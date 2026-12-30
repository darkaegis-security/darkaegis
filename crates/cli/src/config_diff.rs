//! Validate two TOML documents without contacting the service or revealing values.
use darkaegis_common::config::Config;
use serde_json::{Value, json};
use std::path::Path;

fn differences(before: &Value, after: &Value, path: &str, changed: &mut Vec<String>) {
    if before == after {
        return;
    }
    // Only report public schema names. Map keys may contain paths or digests.
    if !matches!(
        path,
        "prevention.workload_profiles"
            | "prevention.execution.path_approvals"
            | "prevention.execution.blocked_sha256_reasons"
    ) {
        if let (Some(a), Some(b)) = (before.as_object(), after.as_object()) {
            if a.keys().eq(b.keys()) {
                for (key, v) in a {
                    let p = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    differences(v, &b[key], &p, changed);
                }
                return;
            }
        }
    }
    changed.push(path.to_owned());
}
pub(crate) fn run(current: &Path, candidate: &Path, as_json: bool) -> Result<(), String> {
    let read = |path: &Path, which: &str| {
        let c=Config::load(Some(path)).map_err(|_|format!("Invalid or unreadable {which} configuration. Use dactl config check --config PATH for details."))?;
        serde_json::to_value(&c.config).map_err(|_| "Cannot compare validated settings".to_owned())
    };
    let mut fields = Vec::new();
    differences(
        &read(current, "current")?,
        &read(candidate, "candidate")?,
        "",
        &mut fields,
    );
    if as_json {
        println!("{}", json!({"valid":true,"changed_fields":fields}));
    } else {
        println!(
            "Both configurations validated. {} setting(s) differ. Files and service unchanged.",
            fields.len()
        );
        for f in fields {
            println!("  {f}");
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_do_not_expose_keys() {
        let a = json!({"prevention":{"execution":{"path_approvals":{"/private":"x"}}}});
        let b = json!({"prevention":{"execution":{"path_approvals":{"/private":"y"}}}});
        let mut fields = vec![];
        differences(&a, &b, "", &mut fields);
        assert_eq!(fields, ["prevention.execution.path_approvals"]);
    }
}
