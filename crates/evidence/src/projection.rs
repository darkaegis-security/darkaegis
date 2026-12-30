//! Copy only explicitly selected evidence fields. Never serialize a
//! complete source, inspect an arbitrary JSON subtree or include command lines.
use super::{Disclosure, Record};
use serde_json::Value;

fn copy(r: &mut Record, v: &Value, names: &[&str]) {
    for key in names {
        let mut next = v;
        for part in key.split('.') {
            next = &next[part];
        }
        r.scalar(key, next);
    }
}

fn path(r: &mut Record, name: &str, v: &Value) {
    if v["encoding"] == "unix_bytes" {
        let Some(encoded) = v["value"].as_str() else {
            return;
        };
        if encoded.len() > 8192
            || encoded.len() % 2 != 0
            || !encoded.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return;
        }
        let bytes: Vec<u8> = (0..encoded.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).ok())
            .collect();
        if let Ok(text) = std::str::from_utf8(&bytes) {
            r.put(name, text);
        } else {
            r.put(&format!("{name}.unix_hex"), encoded);
        }
    } else if let Some(text) = v.as_str() {
        r.put(name, text);
    }
}

/// Preserve the exact source and process identities, never a PID-only guess.
pub fn event(r: &mut Record, e: &Value, d: Disclosure) {
    copy(
        r,
        e,
        &[
            "schema_version",
            "host.boot_session_id",
            "timestamp.observed_unix_ns",
            "timestamp.source_monotonic_ns",
            "source_event_id",
            "subject_role",
            "snapshot_status",
            "operation",
            "object_type",
            "outcome",
            "direction",
            "protocol",
            "source.port",
            "destination.port",
            "started_monotonic_ns",
            "duration_ns",
            "tcp_bytes_acked",
            "tcp_bytes_received",
            "connection_event_id",
            "user.user_id",
            "user.primary_group_id",
            "event_kind",
            "mechanism",
            "role",
            "evidence",
            "format",
            "protection.readable",
            "protection.writable",
            "protection.executable",
            "backing",
            "length",
            "fingerprint.sha256",
            "fingerprint.size_bytes",
            "fingerprint.exec_event_id",
            "fingerprint.uid",
            "fingerprint.gid",
            "platform.metadata.device_id",
            "platform.metadata.inode",
            "platform.metadata.mode",
            "platform.metadata.cgroup_id",
            "platform.metadata.owner_uid",
            "platform.metadata.link_count",
            "flow.duration_ns",
            "flow.tcp_bytes_acked",
            "flow.tcp_bytes_received",
            "flow.timestamp.observed_unix_ns",
            "exec_event_id",
            "thread_birth_monotonic_ns",
            "evidence.kind",
            "evidence.profile",
            "evidence.interpreter_sha256",
            "evidence.entry_monotonic_ns",
            "evidence.exec_monotonic_ns",
            "evidence.opened_monotonic_ns",
            "execution.state",
            "execution.event_id",
            "mutation.operation",
            "mutation.bytes_written",
            "mutation.entry_size",
            "mutation.resulting_size",
            "mutation.entry_links",
            "mutation.completion_state",
            "mutation.flags",
            "mode",
            "entry_monotonic_ns",
            "cgroup_id",
            "snapshot.observed_unix_ns",
            "snapshot.execution_epoch",
            "snapshot.login_uid_readable",
            "snapshot.session_id_readable",
            "snapshot.user_namespace",
            "source_timestamp.observed_unix_ns",
            "source_timestamp.source_monotonic_ns",
            "snapshot.login_uid",
            "snapshot.session_id",
            "snapshot.uids.real",
            "snapshot.uids.effective",
            "snapshot.gids.real",
            "snapshot.gids.effective",
            "execution_epoch",
            "thread_id",
            "result",
            "exit_code",
            "signal",
        ],
    );
    for prefix in [
        "file",
        "executable_file",
        "directory",
        "interpreter",
        "evidence.input_file",
    ] {
        let object = if prefix == "evidence.input_file" {
            &e["evidence"]["input_file"]
        } else {
            &e[prefix]
        };
        for field in ["device_major", "device_minor", "inode", "mode"] {
            r.scalar(&format!("{prefix}.{field}"), &object[field]);
        }
    }
    for phase in ["entry_credentials", "completion_credentials"] {
        for key in ["uid", "gid", "effective_uid", "effective_gid"] {
            r.scalar(&format!("{phase}.{key}"), &e[phase][key]);
        }
    }
    for role in ["process", "parent", "actor", "target"] {
        let p = &e[role];
        if p["pid"].is_null() {
            continue;
        }
        r.scalar(&format!("{role}.pid"), &p["pid"]);
        r.scalar(
            &format!("{role}.start_time_monotonic_ns"),
            &p["start_time_monotonic_ns"],
        );
        r.put(
            &format!("{role}.generation_domain"),
            p["generation_domain"].as_str().unwrap_or("legacy"),
        );
    }
    for role in ["requesting_identity", "target_identity"] {
        for key in [
            "user_id",
            "primary_group_id",
            "effective_user_id",
            "effective_group_id",
        ] {
            r.scalar(&format!("{role}.{key}"), &e[role][key]);
        }
    }
    if let Some(ids) = e["event_credentials"].as_array() {
        for (i, id) in ids.iter().enumerate() {
            for key in ["role", "uid", "gid", "effective_uid", "effective_gid"] {
                r.scalar(&format!("credential.{i}.{key}"), &id[key]);
            }
        }
    }
    if d.details {
        copy(
            r,
            e,
            &[
                "executable.command",
                "source.address",
                "destination.address",
            ],
        );
        path(r, "executable.path", &e["executable"]["path"]);
        path(r, "evidence.operand", &e["evidence"]["operand"]);
        path(
            r,
            "evidence.requested_path",
            &e["evidence"]["requested_path"],
        );
        path(
            r,
            "mutation.previous.name",
            &e["mutation"]["previous"]["name"],
        );
        for field in ["path", "previous_path", "source_path", "destination_path"] {
            path(r, field, &e[field]);
        }
        if let Some(names) = e["names"].as_array() {
            for (i, observed) in names.iter().enumerate() {
                for key in ["kind", "id", "name", "status"] {
                    r.scalar(&format!("name.{i}.{key}"), &observed[key]);
                }
            }
        }
    }
}

/// Copy rule decisions and original references, without arbitrary rationale or sidecars.
pub fn finding(r: &mut Record, v: &Value, d: Disclosure) {
    copy(
        r,
        v,
        &[
            "schema_version",
            "event_id",
            "rule_id",
            "severity",
            "test",
            "confidence",
            "risk.score",
            "risk.band",
            "risk.model_version",
            "behavior_category",
            "process.pid",
            "process.start_time_monotonic_ns",
            "file_context.operation",
            "file_context.boot_session_id",
            "file_context.device_id",
            "file_context.inode",
            "file_context.ancestry_status",
            "file_context.trigger_event_id",
            "file_context.observed_execution.event_id",
            "file_context.observed_execution.timestamp.observed_unix_ns",
            "file_context.observed_execution.image.event_id",
            "file_context.observed_execution.execution_user.user_id",
            "file_context.observed_execution.execution_user.primary_group_id",
        ],
    );
    if let Some(factors) = v["risk"]["factors"].as_array() {
        for (i, f) in factors.iter().enumerate() {
            for field in ["kind", "points"] {
                r.scalar(&format!("risk.factor.{i}.{field}"), &f[field]);
            }
        }
    }
    if let Some(ancestors) = v["file_context"]["ancestry"].as_array() {
        for (i, a) in ancestors.iter().enumerate() {
            let mut summary = Record::new("", "", "", "", None);
            copy(
                &mut summary,
                a,
                &[
                    "event_id",
                    "timestamp.observed_unix_ns",
                    "process.pid",
                    "process.start_time_monotonic_ns",
                    "process.generation_domain",
                    "execution_user.user_id",
                    "execution_user.primary_group_id",
                    "image.event_id",
                ],
            );
            if d.details {
                summary.scalar("command", &a["command"]);
                path(&mut summary, "image.path", &a["image"]["path"]);
            }
            for (field, value) in summary.fields {
                r.put(&format!("file_context.ancestor.{i}.{field}"), value);
            }
        }
    }
    if v["process"]["pid"].is_number() {
        r.put(
            "process.generation_domain",
            v["process"]["generation_domain"]
                .as_str()
                .unwrap_or("legacy"),
        );
    }
    for key in ["evidence", "evidence_steps"] {
        if let Some(links) = v[key].as_array() {
            for (i, link) in links.iter().enumerate() {
                for k in ["event_id", "role", "relation", "kind"] {
                    r.scalar(&format!("{key}.{i}.{k}"), &link[k]);
                }
            }
        }
    }
    if d.details {
        copy(
            r,
            v,
            &[
                "rule_name",
                "process.executable",
                "file_context.observed_execution.command",
            ],
        );
        path(r, "file_context.path", &v["file_context"]["path"]);
        path(
            r,
            "file_context.observed_execution.image.path",
            &v["file_context"]["observed_execution"]["image"]["path"],
        );
    }
    if v["rule_id"] == "DA-FILE-WRITE-BLOCKED" {
        r.put("decision", "write denied");
    }
}

/// Read-only facts from a specific inspection. Readiness never asserts action success.
pub fn inspection(r: &mut Record, v: &Value, d: Disclosure) {
    copy(
        r,
        v,
        &[
            "target.boot_session_id",
            "target.pid",
            "target.generation_domain",
            "target.start_time_monotonic_ns",
            "target.namespace_id",
            "generation",
            "ready",
            "user_id",
            "execution_epoch",
            "executable_device",
            "executable_inode",
            "observed_unix_ms",
            "expires_unix_ms",
        ],
    );
    if v["target"]["pid"].is_number() && v["target"]["generation_domain"].is_null() {
        r.put("target.generation_domain", "legacy");
    }
    if d.details {
        copy(r, v, &["executable", "refusal"]);
    }
}

/// Record distinct request, observed outcome and confirmation fields.
pub fn response(r: &mut Record, v: &Value, d: Disclosure) {
    copy(
        r,
        v,
        &[
            "request.id",
            "request.action",
            "request.expires_unix_ms",
            "request.lease_seconds",
            "request_id",
            "receipt_id",
            "actor_uid",
            "action",
            "requested_unix_ms",
            "updated_unix_ms",
            "lease_seconds",
            "lease_expires_unix_ms",
            "outcome",
            "attempted",
            "active",
            "outcome_durable",
            "signal_sent",
            "exit_confirmed",
            "boot_session_id",
            "namespace_id",
            "confirmation.observed_unix_ms",
            "confirmation.outcome_durable",
            "confirmation.renewed",
            "packet_counts.sampled_unix_ms",
            "packet_counts.inbound",
            "packet_counts.outbound",
            "packet_counts.forwarded",
            "confirmation.packet_counts.sampled_unix_ms",
            "confirmation.packet_counts.inbound",
            "confirmation.packet_counts.outbound",
            "confirmation.packet_counts.forwarded",
            "sha256",
            "observed_unix_ms",
            "reported_pid",
            "policy_version",
        ],
    );
    if v["request"]["preview"].is_object() {
        let mut facts = Record::new("", "", "", "", None);
        inspection(&mut facts, &v["request"]["preview"], d);
        for (k, val) in facts.fields {
            r.put(&format!("precheck.{k}"), val);
        }
    }
    if v["receipt_id"].is_string() && v["policy_version"].is_number() {
        r.put(
            "decision",
            if v["reason"] == "allowed_by_path_exception" {
                "permission granted"
            } else {
                "execution denied"
            },
        );
        r.put(
            "decision_code",
            v["reason"].as_str().unwrap_or("blocked_digest_match"),
        );
        for role in [
            "user",
            "group",
            "effective_user",
            "effective_group",
            "login_user",
        ] {
            let account = &v["context"]["actor"][role];
            r.scalar(&format!("actor.{role}.id"), &account["id"]);
            if d.details {
                r.scalar(&format!("actor.{role}.name"), &account["name"]);
            }
        }
        if d.details {
            for field in ["working_directory", "executable_path"] {
                path(r, field, &v["context"][field]);
            }
        }
    } else if d.notes {
        copy(r, v, &["reason", "request.reason"]);
    }
    if d.notes && d.details {
        copy(r, v, &["detail"]);
    }
}
