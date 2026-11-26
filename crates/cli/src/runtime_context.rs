//! Shared concise native runtime diagnostics. Approval needs a fresh local review.
pub(crate) fn lines(status: &darkaegis_protocol::InterpreterEvidenceStatus) -> Vec<String> {
    status
        .runtime_checks
        .iter()
        .map(|check| {
            let kind = match check.kind.as_str() {
                "shell" => "Shell",
                "python" => "Python",
                _ => "Runtime",
            };
            let path = check
                .path
                .as_deref()
                .unwrap_or("selected image")
                .chars()
                .map(|c| if c.is_control() { '�' } else { c })
                .collect::<String>();
            if check.verified {
                return format!("{kind}: {path} — approval matched at attachment");
            }
            let reason = match check.error.as_deref() {
                Some("runtime_digest_mismatch") => "image changed; reapproval required",
                Some("runtime_image_unprotected") => "image permissions or owner are untrusted",
                Some("runtime_image_abi_unsupported") => "image ABI is unsupported",
                Some("runtime_image_changed") => "image changed during verification",
                Some("runtime_image_too_large") => "image exceeds the inspection limit",
                _ => "image verification unavailable",
            };
            let short = |hash: &Option<String>| {
                hash.as_deref()
                    .map(|s| s.chars().take(12).collect::<String>())
                    .unwrap_or_else(|| "unknown".into())
            };
            format!(
                "{kind}: {path} — {reason}; approved {} / observed {}. Use dactl runtime review.",
                short(&check.expected_sha256),
                short(&check.observed_sha256)
            )
        })
        .collect()
}
