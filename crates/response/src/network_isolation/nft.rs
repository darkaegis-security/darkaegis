//! Structured, bounded nftables operations in the pinned current namespace.
use darkaegis_common::config::{NetworkIsolationConfig, parse_network_management_rule};
use darkaegis_protocol::NetworkIsolationTarget;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 2 * 1024 * 1024;
pub(super) trait Firewall: Send {
    fn target(&self) -> Result<NetworkIsolationTarget, String>;
    fn compatible(&mut self) -> Result<(), String>;
    fn list(&mut self, table: &str) -> Result<Option<Value>, String>;
    fn transact(&mut self, commands: Value, check: bool) -> Result<(), String>;
}

pub(super) struct Nft {
    executable: File,
    namespace: File,
    target: NetworkIsolationTarget,
    pending: Option<Child>,
}

pub(super) fn current_target() -> Result<NetworkIsolationTarget, String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "isolation_boot_unavailable")?
        .trim()
        .to_owned();
    if !darkaegis_events::valid_boot_session_id(&boot) {
        return Err("isolation_boot_unavailable".into());
    }
    let current =
        fs::metadata("/proc/thread-self/ns/net").map_err(|_| "isolation_namespace_unavailable")?;
    let init = fs::metadata("/proc/1/ns/net").map_err(|_| "isolation_namespace_unavailable")?;
    if current.dev() != init.dev() || current.ino() != init.ino() {
        return Err("isolation_foreign_network_namespace".into());
    }
    Ok(NetworkIsolationTarget {
        boot_session_id: boot,
        namespace_id: format!("{}:{}", current.dev(), current.ino()),
    })
}

impl Nft {
    pub(super) fn open(config: &NetworkIsolationConfig) -> Result<Self, String> {
        if rustix::process::geteuid().as_raw() != 0 {
            return Err("isolation_requires_root".into());
        }
        let target = current_target()?;
        let namespace = File::open("/proc/thread-self/ns/net")
            .map_err(|_| "isolation_namespace_unavailable")?;
        let choices = config
            .nft_path
            .as_ref()
            .map(|p| vec![p.as_path()])
            .unwrap_or_else(|| vec![Path::new("/usr/sbin/nft"), Path::new("/usr/bin/nft")]);
        for path in choices {
            let Ok(path) = fs::canonicalize(path) else {
                continue;
            };
            let Ok(mut file) = OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(path)
            else {
                continue;
            };
            let Ok(meta) = file.metadata() else { continue };
            let mut magic = [0; 4];
            if meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && meta.mode() & 0o111 != 0
                && file.read_exact(&mut magic).is_ok()
                && &magic == b"\x7fELF"
            {
                return Ok(Self {
                    executable: file,
                    namespace,
                    target,
                    pending: None,
                });
            }
        }
        Err("isolation_nft_executable_unavailable".into())
    }
    fn run(&mut self, commands: Value, check: bool) -> Result<Value, String> {
        self.target()?;
        if let Some(child) = self.pending.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => self.pending = None,
                _ => return Err("isolation_backend_still_running".into()),
            }
        }
        let metadata = self
            .executable
            .metadata()
            .map_err(|_| "isolation_nft_identity_changed")?;
        if metadata.uid() != 0 || !metadata.is_file() || metadata.mode() & 0o022 != 0 {
            return Err("isolation_nft_identity_changed".into());
        }
        let input = serde_json::to_vec(&commands).map_err(|_| "isolation_command_invalid")?;
        if input.len() > 64 * 1024 {
            return Err("isolation_command_exceeds_limit".into());
        }
        let mut command = Command::new(format!("/proc/self/fd/{}", self.executable.as_raw_fd()));
        command
            .args(["-j", "-n", "-f", "-"])
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if check {
            command.arg("-c");
        }
        let mut child = command
            .spawn()
            .map_err(|_| "isolation_backend_spawn_failed")?;
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take().ok_or("isolation_backend_pipe_failed")?;
        let mut stderr = child.stderr.take().ok_or("isolation_backend_pipe_failed")?;
        fn nonblocking(fd: impl AsFd) -> Result<(), String> {
            let flags =
                rustix::fs::fcntl_getfl(&fd).map_err(|_| "isolation_backend_pipe_failed")?;
            rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK)
                .map_err(|_| "isolation_backend_pipe_failed".into())
        }
        let configured = nonblocking(stdin.as_ref().ok_or("isolation_backend_pipe_failed")?)
            .and_then(|()| nonblocking(&stdout))
            .and_then(|()| nonblocking(&stderr));
        if let Err(error) = configured {
            let _ = child.kill();
            self.pending = Some(child);
            return Err(error);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut written = 0;
        let mut out = Vec::new();
        let mut err = Vec::new();
        fn drain(reader: &mut impl Read, buffer: &mut Vec<u8>, limit: usize) -> Result<(), String> {
            let mut chunk = [0; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        if buffer.len() + n > limit {
                            return Err("isolation_backend_output_exceeds_limit".into());
                        }
                        buffer.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err("isolation_backend_read_failed".into()),
                }
            }
        }
        loop {
            let io = (|| {
                if let Some(pipe) = stdin.as_mut() {
                    match pipe.write(&input[written..]) {
                        Ok(n) => written += n,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => return Err("isolation_backend_write_failed".into()),
                    }
                    if written == input.len() {
                        stdin = None;
                    }
                }
                drain(&mut stdout, &mut out, MAX_OUTPUT)?;
                drain(&mut stderr, &mut err, 4096)?;
                Ok::<(), String>(())
            })();
            if let Err(error) = io {
                let _ = child.kill();
                self.pending = Some(child);
                return Err(error);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    drain(&mut stdout, &mut out, MAX_OUTPUT)?;
                    drain(&mut stderr, &mut err, 4096)?;
                    if !status.success() {
                        let message = String::from_utf8_lossy(&err);
                        if message.contains("Could not process rule")
                            && message.contains("No such file or directory")
                        {
                            return Err("isolation_table_missing".into());
                        }
                        return Err(format!("isolation_backend_rejected: {}", message.trim()));
                    }
                    return if out.is_empty() {
                        Ok(Value::Null)
                    } else {
                        serde_json::from_slice(&out)
                            .map_err(|_| "isolation_backend_json_invalid".into())
                    };
                }
                Err(_) => {
                    let _ = child.kill();
                    self.pending = Some(child);
                    return Err("isolation_backend_wait_failed".into());
                }
                Ok(None) => {}
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                self.pending = Some(child);
                return Err("isolation_backend_timeout_outcome_unknown".into());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Firewall for Nft {
    fn target(&self) -> Result<NetworkIsolationTarget, String> {
        let target = current_target()?;
        let pinned = self
            .namespace
            .metadata()
            .map_err(|_| "isolation_namespace_unavailable")?;
        if target != self.target
            || target.namespace_id != format!("{}:{}", pinned.dev(), pinned.ino())
        {
            return Err("isolation_namespace_changed".into());
        }
        Ok(target)
    }
    fn compatible(&mut self) -> Result<(), String> {
        let result = self.run(json!({"nftables":[{"list":{"ruleset":null}}]}), false)?;
        let objects = result["nftables"]
            .as_array()
            .ok_or("isolation_backend_json_invalid")?;
        if objects.iter().any(|o| o.get("flowtable").is_some()) {
            return Err("isolation_flow_offload_unsupported".into());
        }
        for (index, entry) in fs::read_dir("/sys/class/net")
            .map_err(|_| "isolation_interface_inventory_unavailable")?
            .take(257)
            .enumerate()
        {
            if index >= 256 {
                return Err("isolation_interface_inventory_exceeds_limit".into());
            }
            let entry = entry.map_err(|_| "isolation_interface_inventory_unavailable")?;
            if entry.path().join("bridge").exists() {
                return Err("isolation_bridged_interfaces_unsupported".into());
            }
        }
        Ok(())
    }
    fn list(&mut self, table: &str) -> Result<Option<Value>, String> {
        // Do not infer absence from localized/parser error strings. A successful
        // bounded ruleset read distinguishes missing objects from permissions,
        // netlink failures and malformed output.
        let value = self.run(json!({"nftables":[{"list":{"ruleset":null}}]}), false)?;
        let objects = value["nftables"]
            .as_array()
            .ok_or("isolation_backend_json_invalid")?;
        if !objects
            .iter()
            .any(|o| o["table"]["family"] == "inet" && o["table"]["name"] == table)
        {
            return Ok(None);
        }
        let selected = objects
            .iter()
            .filter(|o| {
                o.as_object().is_some_and(|m| {
                    m.values().any(|v| {
                        v["family"] == "inet"
                            && (v["table"] == table
                                || v["name"] == table && v.get("table").is_none())
                    })
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        Ok(Some(json!({"nftables":selected})))
    }
    fn transact(&mut self, commands: Value, check: bool) -> Result<(), String> {
        self.run(commands, check).map(|_| ())
    }
}

fn comparison(left: Value, right: Value) -> Value {
    json!({"match":{"op":"==","left":left,"right":right}})
}
fn rule(table: &str, chain: &str, expr: Vec<Value>) -> Value {
    json!({"family":"inet","table":table,"chain":chain,"expr":expr})
}
fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}
fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}

/// One atomic private table. No other table/chain is flushed or modified.
pub(super) fn plan(
    table: &str,
    tag: &str,
    allow: &[String],
    lease_id: &str,
    seconds: u32,
) -> Result<Value, String> {
    let mut commands = vec![
        json!({"create":{"table":{"family":"inet","name":table,"comment":tag}}}),
        json!({"add":{"set":{"family":"inet","table":table,"name":"lease","type":"mark","flags":["timeout"],"size":1,
            "elem":[{"elem":{"val":0,"timeout":seconds,"comment":lease_id}}]}}}),
    ];
    for chain in ["input", "output", "forward"] {
        commands.push(json!({"add":{"chain":{"family":"inet","table":table,"name":chain,"type":"filter","hook":chain,"prio":-150,"policy":"accept"}}}));
    }
    let mut rules = vec![
        rule(
            table,
            "input",
            vec![
                comparison(meta("iifname"), json!("lo")),
                json!({"accept":null}),
            ],
        ),
        rule(
            table,
            "output",
            vec![
                comparison(meta("oifname"), json!("lo")),
                json!({"accept":null}),
            ],
        ),
    ];
    for chain in ["input", "output"] {
        for kind in [135, 136] {
            rules.push(rule(
                table,
                chain,
                vec![
                    comparison(meta("nfproto"), json!(10)),
                    comparison(meta("l4proto"), json!(58)),
                    comparison(payload("ip6", "hoplimit"), json!(255)),
                    comparison(payload("icmpv6", "type"), json!(kind)),
                    json!({"accept":null}),
                ],
            ));
        }
    }
    for value in allow {
        let r = parse_network_management_rule(value)?;
        let ip = if r.peer.is_ipv4() { "ip" } else { "ip6" };
        let proto = if r.udp { "udp" } else { "tcp" };
        for inbound in [true, false] {
            let chain = if inbound { "input" } else { "output" };
            let service_destination = inbound == r.inbound;
            rules.push(rule(
                table,
                chain,
                vec![
                    comparison(
                        meta("nfproto"),
                        json!(if r.peer.is_ipv4() { 2 } else { 10 }),
                    ),
                    comparison(meta("l4proto"), json!(if r.udp { 17 } else { 6 })),
                    comparison(
                        payload(ip, if inbound { "saddr" } else { "daddr" }),
                        json!(r.peer.to_string()),
                    ),
                    comparison(
                        payload(
                            proto,
                            if service_destination {
                                "dport"
                            } else {
                                "sport"
                            },
                        ),
                        json!(r.port),
                    ),
                    json!({"accept":null}),
                ],
            ));
        }
    }
    for chain in ["input", "output", "forward"] {
        rules.push(rule(
            table,
            chain,
            vec![
                comparison(
                    json!({"numgen":{"mode":"inc","mod":1,"offset":0}}),
                    json!("@lease"),
                ),
                json!({"counter":{"packets":0,"bytes":0}}),
                json!({"drop":null}),
            ],
        ));
    }
    commands.extend(rules.into_iter().map(|r| json!({"add":{"rule":r}})));
    Ok(json!({"nftables":commands}))
}
pub(super) fn delete(table: &str) -> Value {
    json!({"delete":{"table":{"family":"inet","name":table}}})
}
pub(super) fn renew(table: &str, old_active: bool, id: &str, seconds: u32) -> Value {
    let mut commands = vec![];
    if old_active {
        commands.push(
            json!({"delete":{"element":{"family":"inet","table":table,"name":"lease","elem":[0]}}}),
        );
    }
    commands.push(json!({"add":{"element":{"family":"inet","table":table,"name":"lease","elem":[{"elem":{"val":0,"timeout":seconds,"comment":id}}]}}}));
    json!({"nftables":commands})
}
pub(super) fn delete_plan(table: &str) -> Value {
    json!({"nftables":[delete(table)]})
}

fn normalize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("handle");
            for v in map.values_mut() {
                normalize(v);
            }
        }
        Value::Array(values) => {
            for v in values {
                normalize(v)
            }
        }
        Value::String(s) => {
            if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                *s = ip.to_string();
            }
        }
        _ => {}
    }
}
fn shape(objects: Vec<Value>) -> Result<Value, String> {
    let mut table = None;
    let mut set = None;
    let mut chains = BTreeMap::new();
    let mut rules: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for object in objects {
        if object.get("metainfo").is_some() {
            continue;
        }
        let (kind, mut body) = object
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.iter().next())
            .map(|(k, v)| (k.as_str(), v.clone()))
            .ok_or("isolation_rules_changed")?;
        normalize(&mut body);
        match kind {
            "table" if table.is_none() => table = Some(body),
            "set" if set.is_none() => {
                let map = body.as_object_mut().ok_or("isolation_rules_changed")?;
                map.remove("elem");
                map.remove("count");
                set = Some(body);
            }
            "chain" => {
                let name = body["name"]
                    .as_str()
                    .ok_or("isolation_rules_changed")?
                    .to_owned();
                if chains.insert(name, body).is_some() {
                    return Err("isolation_rules_changed".into());
                }
            }
            "rule" => {
                // nft's JSON delinearizer omits protocol checks already implied
                // by typed payload expressions. Normalize only those exact
                // redundant checks; changed ports/peers/verdicts remain distinct.
                let expr = body["expr"]
                    .as_array_mut()
                    .ok_or("isolation_rules_changed")?;
                // Only the values in a well-formed anonymous counter are dynamic.
                // The rule, statement position and actual verdict remain verified.
                for statement in expr.iter_mut() {
                    if let Some(counter) =
                        statement.get_mut("counter").and_then(Value::as_object_mut)
                    {
                        if counter.len() == 2
                            && ["packets", "bytes"]
                                .iter()
                                .all(|k| counter.get(*k).and_then(Value::as_u64).is_some())
                        {
                            counter.insert("packets".into(), json!(0));
                            counter.insert("bytes".into(), json!(0));
                        }
                    }
                }
                let protocols = expr
                    .iter()
                    .filter_map(|v| {
                        v["match"]["left"]["payload"]["protocol"]
                            .as_str()
                            .map(str::to_owned)
                    })
                    .collect::<Vec<_>>();
                expr.retain(|v| {
                    let m = &v["match"];
                    if m["op"] != "==" {
                        return true;
                    }
                    let key = m["left"]["meta"]["key"].as_str();
                    let value = m["right"].as_u64();
                    !protocols.iter().any(|p| {
                        matches!(
                            (key, value, p.as_str()),
                            (Some("nfproto"), Some(2), "ip")
                                | (Some("nfproto"), Some(10), "ip6")
                                | (Some("l4proto"), Some(6), "tcp")
                                | (Some("l4proto"), Some(17), "udp")
                                | (Some("l4proto"), Some(58), "icmpv6")
                        )
                    })
                });
                let name = body["chain"]
                    .as_str()
                    .ok_or("isolation_rules_changed")?
                    .to_owned();
                rules.entry(name).or_default().push(body);
            }
            _ => return Err("isolation_rules_changed".into()),
        }
    }
    Ok(json!({"table":table,"set":set,"chains":chains,"rules":rules}))
}
pub(super) fn expected_shape(plan: &Value) -> Result<Value, String> {
    shape(
        plan["nftables"]
            .as_array()
            .ok_or("isolation_plan_invalid")?
            .iter()
            .map(|v| {
                v.get("create")
                    .or_else(|| v.get("add"))
                    .cloned()
                    .ok_or("isolation_plan_invalid")
            })
            .collect::<Result<Vec<_>, _>>()?,
    )
}
pub(super) fn owned(value: &Value, table: &str, tag: &str) -> bool {
    value["nftables"].as_array().is_some_and(|a| {
        a.iter()
            .filter_map(|o| o.get("table"))
            .any(|t| t["family"] == "inet" && t["name"] == table && t["comment"] == tag)
    })
}
pub(super) struct Lease {
    pub id: String,
    pub remaining: u32,
    pub duration: u32,
}
/// Only call after inspect has verified the whole table against its saved shape.
pub(super) fn packet_counts(
    listed: &Value,
    at: u64,
) -> Option<darkaegis_protocol::IsolationPacketCounts> {
    let objects = listed["nftables"].as_array()?;
    let packets = |chain: &str| {
        objects
            .iter()
            .map(|o| &o["rule"])
            .filter(|r| r["chain"] == chain)
            .find_map(|r| {
                let expr = r["expr"].as_array()?;
                let [_, counter, verdict] = expr.as_slice() else {
                    return None;
                };
                verdict.get("drop")?;
                Some(counter["counter"]["packets"].as_u64()?.to_string())
            })
    };
    Some(darkaegis_protocol::IsolationPacketCounts {
        sampled_unix_ms: at,
        inbound: packets("input")?,
        outbound: packets("output")?,
        forwarded: packets("forward")?,
    })
}
pub(super) fn inspect(
    value: &Value,
    expected: &Value,
    table: &str,
    tag: &str,
    max: u32,
) -> Result<Option<Lease>, String> {
    if !owned(value, table, tag) {
        return Err("isolation_table_not_owned".into());
    }
    let objects = value["nftables"]
        .as_array()
        .ok_or("isolation_rules_changed")?;
    if shape(objects.clone())? != *expected {
        return Err("isolation_rules_changed".into());
    }
    let set = objects
        .iter()
        .find_map(|o| o.get("set"))
        .ok_or("isolation_rules_changed")?;
    let Some(elements) = set.get("elem") else {
        return Ok(None);
    };
    let elements = elements
        .as_array()
        .filter(|v| v.len() <= 1)
        .ok_or("isolation_lease_changed")?;
    let Some(element) = elements.first() else {
        return Ok(None);
    };
    let e = &element["elem"];
    if e["val"] != 0
        || !e["timeout"]
            .as_u64()
            .is_some_and(|v| v >= 5 && v <= u64::from(max))
    {
        return Err("isolation_lease_changed".into());
    }
    let remaining = e["expires"]
        .as_u64()
        .filter(|v| *v <= e["timeout"].as_u64().unwrap_or(0))
        .ok_or("isolation_lease_changed")?;
    let id = e["comment"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or("isolation_lease_changed")?
        .to_owned();
    Ok(Some(Lease {
        id,
        remaining: remaining as u32,
        duration: e["timeout"].as_u64().ok_or("isolation_lease_changed")? as u32,
    }))
}
