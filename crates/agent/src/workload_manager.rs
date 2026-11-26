//! Minimal systemd metadata over one authenticated local connection. No subprocesses.
use std::{
    collections::HashMap,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UnixStream, runtime::Handle};
use zbus::{
    AuthMechanism, Connection,
    connection::Builder,
    zvariant::{OwnedObjectPath, OwnedValue},
};

use darkaegis_protocol::{
    ServiceVerificationFailure, ServiceVerificationFailureKind as FailureKind,
    ServiceVerificationStage as Stage, ServiceVerificationStatus,
};

const UNIT: &str = "org.freedesktop.systemd1.Unit";
const SERVICE: &str = "org.freedesktop.systemd1.Service";
const DEADLINE: Duration = Duration::from_millis(500);
const RETRY_DELAY: Duration = Duration::from_millis(25);
const COMPLETE_DEADLINE: Duration = Duration::from_millis(1550);

pub(super) struct UnitState {
    pub(super) values: HashMap<String, String>,
    pub(super) dropins: Vec<PathBuf>,
}

pub(super) struct Manager {
    connection: Option<Connection>,
    owner: Option<String>,
    runtime: Handle,
    health: ServiceVerificationStatus,
    phase: Stage,
    failure_kind: FailureKind,
}
impl Manager {
    pub(super) fn new(runtime: Handle) -> Self {
        Self {
            connection: None,
            owner: None,
            runtime,
            health: ServiceVerificationStatus::default(),
            phase: Stage::Connection,
            failure_kind: FailureKind::Unavailable,
        }
    }
    pub(super) fn diagnostics(&self) -> ServiceVerificationStatus {
        self.health.clone()
    }
    fn failed_attempt(&mut self, kind: FailureKind) {
        self.failure_kind = kind;
        self.health.last_failure = Some(ServiceVerificationFailure {
            stage: self.phase,
            kind,
            observed_unix_ms: wall_ms(),
        });
        self.connection = None;
        self.owner = None;
    }
    pub(super) fn read(&mut self, unit: &str) -> Result<UnitState, String> {
        let runtime = self.runtime.clone();
        let expires = Instant::now() + COMPLETE_DEADLINE;
        self.health.checks = self.health.checks.saturating_add(1);
        let mut final_reason = "system_manager_timeout".to_owned();
        for attempt in 0..3 {
            let remaining = expires.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.failed_attempt(FailureKind::Timeout);
                break;
            }
            if attempt > 0 {
                self.health.retries = self.health.retries.saturating_add(1);
            }
            self.phase = Stage::Connection;
            self.failure_kind = FailureKind::Unavailable;
            let result = runtime.block_on(async {
                tokio::time::timeout(remaining.min(DEADLINE), self.read_async(unit)).await
            });
            match result {
                Ok(Ok(state)) if Instant::now() <= expires => {
                    if attempt > 0 {
                        self.health.recovered_checks =
                            self.health.recovered_checks.saturating_add(1);
                    }
                    self.health.consecutive_failures = 0;
                    self.health.last_success_unix_ms = wall_ms();
                    return Ok(state);
                }
                Ok(Err(reason)) => final_reason = reason,
                _ => {
                    self.failure_kind = FailureKind::Timeout;
                    final_reason = "system_manager_timeout".into();
                }
            }
            let kind = self.failure_kind;
            self.failed_attempt(kind);
            if attempt == 2
                || !retryable(kind)
                || expires.saturating_duration_since(Instant::now()) <= RETRY_DELAY
            {
                break;
            }
            std::thread::sleep(RETRY_DELAY);
        }
        self.health.failed_checks = self.health.failed_checks.saturating_add(1);
        self.health.consecutive_failures = self.health.consecutive_failures.saturating_add(1);
        Err(final_reason)
    }
    async fn read_async(&mut self, unit: &str) -> Result<UnitState, String> {
        if self.connection.is_none() {
            // Fixed root-controlled system socket; ignore bus environment overrides.
            super::root_controlled(std::path::Path::new("/run/dbus")).map_err(|reason| {
                self.failure_kind = if reason == "policy_file_not_root_controlled" {
                    FailureKind::PeerMismatch
                } else {
                    FailureKind::Unavailable
                };
                reason
            })?;
            let endpoint =
                std::fs::symlink_metadata("/run/dbus/system_bus_socket").map_err(|e| {
                    self.failure_kind = io_failure_kind(&e);
                    "system_manager_unavailable"
                })?;
            if !endpoint.file_type().is_socket() || endpoint.uid() != 0 {
                self.failure_kind = FailureKind::PeerMismatch;
                return Err("system_manager_peer_mismatch".into());
            }
            let stream = UnixStream::connect("/run/dbus/system_bus_socket")
                .await
                .map_err(|e| {
                    self.failure_kind = io_failure_kind(&e);
                    "system_manager_unavailable"
                })?;
            let peer = stream
                .peer_cred()
                .map_err(|_| "system_manager_peer_unavailable")?;
            if !trusted_broker(peer.uid(), peer.pid()) {
                self.failure_kind = FailureKind::PeerMismatch;
                return Err("system_manager_peer_mismatch".into());
            }
            self.connection = Some(
                Builder::unix_stream(stream)
                    .auth_mechanism(AuthMechanism::External)
                    .max_queued(16)
                    .method_timeout(DEADLINE)
                    .build()
                    .await
                    .map_err(|e| {
                        self.failure_kind = bus_failure_kind(&e);
                        "system_manager_unavailable"
                    })?,
            );
        }
        let conn = self
            .connection
            .as_ref()
            .ok_or("system_manager_unavailable")?;
        self.phase = Stage::ManagerOwner;
        if self.owner.is_none() {
            let reply = conn
                .call_method(
                    Some("org.freedesktop.DBus"),
                    "/org/freedesktop/DBus",
                    Some("org.freedesktop.DBus"),
                    "GetNameOwner",
                    &("org.freedesktop.systemd1",),
                )
                .await
                .map_err(|e| {
                    self.failure_kind = bus_failure_kind(&e);
                    "system_manager_unavailable"
                })?;
            let owner: String = reply.body().deserialize().map_err(|_| {
                self.failure_kind = FailureKind::InvalidReply;
                "service_identity_encoding"
            })?;
            if owner.len() > 255 || !owner.starts_with(':') {
                self.failure_kind = FailureKind::PeerMismatch;
                return Err("system_manager_peer_mismatch".into());
            }
            let pid: u32 = bus_credential(conn, "GetConnectionUnixProcessID", &owner)
                .await
                .map_err(|e| {
                    self.failure_kind = e.kind;
                    e.reason
                })?;
            let uid: u32 = bus_credential(conn, "GetConnectionUnixUser", &owner)
                .await
                .map_err(|e| {
                    self.failure_kind = e.kind;
                    e.reason
                })?;
            if !trusted_peer(uid, i32::try_from(pid).ok()) {
                self.failure_kind = FailureKind::PeerMismatch;
                return Err("system_manager_peer_mismatch".into());
            }
            self.owner = Some(owner);
        }
        let owner = self.owner.as_deref().ok_or("system_manager_unavailable")?;
        self.phase = Stage::UnitLookup;
        let reply = conn
            .call_method(
                Some(owner),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "GetUnit",
                &(unit,),
            )
            .await
            .map_err(|e| {
                self.failure_kind = bus_failure_kind(&e);
                "service_identity_unavailable"
            })?;
        let path: OwnedObjectPath = reply.body().deserialize().map_err(|_| {
            self.failure_kind = FailureKind::InvalidReply;
            "service_identity_encoding"
        })?;
        self.phase = Stage::UnitProperties;
        let before: Vec<u8> = value(conn, owner, &path, UNIT, "InvocationID")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        let mut values = HashMap::new();
        for key in ["Id", "LoadState", "ActiveState", "FragmentPath"] {
            let s: String = value(conn, owner, &path, UNIT, key).await.map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
            if s.len() > 1024 || s.chars().any(char::is_control) {
                self.failure_kind = FailureKind::InvalidMetadata;
                return Err("service_identity_oversize".into());
            }
            values.insert(key.into(), s);
        }
        let dropins: Vec<String> = value(conn, owner, &path, UNIT, "DropInPaths")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        if dropins.len() > 32
            || dropins.iter().map(String::len).sum::<usize>() > 16_384
            || dropins
                .iter()
                .any(|p| p.len() > 1024 || p.chars().any(char::is_control))
        {
            self.failure_kind = FailureKind::InvalidMetadata;
            return Err("service_identity_oversize".into());
        }
        self.phase = Stage::ServiceProperties;
        let group: String = value(conn, owner, &path, SERVICE, "ControlGroup")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        if group.len() > 1024 || group.chars().any(char::is_control) {
            self.failure_kind = FailureKind::InvalidMetadata;
            return Err("service_identity_oversize".into());
        }
        values.insert("ControlGroup".into(), group);
        let pid: u32 = value(conn, owner, &path, SERVICE, "MainPID")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        values.insert("MainPID".into(), pid.to_string());
        let delegate: bool = value(conn, owner, &path, SERVICE, "Delegate")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        values.insert(
            "Delegate".into(),
            if delegate { "yes" } else { "no" }.into(),
        );
        self.phase = Stage::ActivationCheck;
        let after: Vec<u8> = value(conn, owner, &path, UNIT, "InvocationID")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        let after_pid: u32 = value(conn, owner, &path, SERVICE, "MainPID")
            .await
            .map_err(|e| {
                self.failure_kind = e.kind;
                e.reason
            })?;
        if before != after || pid != after_pid {
            self.failure_kind = FailureKind::ActivationChanged;
            return Err("service_instance_changed_during_read".into());
        }
        if before.len() != 16 {
            self.failure_kind = FailureKind::InvalidMetadata;
            return Err("service_activation_unavailable".into());
        }
        values.insert(
            "InvocationID".into(),
            before.iter().map(|b| format!("{b:02x}")).collect(),
        );
        Ok(UnitState {
            values,
            dropins: dropins.into_iter().map(PathBuf::from).collect(),
        })
    }
}
fn trusted_peer(uid: u32, pid: Option<i32>) -> bool {
    uid == 0 && pid == Some(1)
}

struct PropertyFailure {
    reason: String,
    kind: FailureKind,
}
async fn bus_credential(
    conn: &Connection,
    method: &str,
    owner: &str,
) -> Result<u32, PropertyFailure> {
    conn.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        method,
        &(owner,),
    )
    .await
    .map_err(|e| PropertyFailure {
        reason: "system_manager_peer_unavailable".into(),
        kind: bus_failure_kind(&e),
    })?
    .body()
    .deserialize()
    .map_err(|_| PropertyFailure {
        reason: "service_identity_encoding".into(),
        kind: FailureKind::InvalidReply,
    })
}
fn trusted_broker(uid: u32, pid: Option<i32>) -> bool {
    if trusted_peer(uid, pid) {
        return true;
    }
    let Some(pid) = pid.filter(|p| *p > 1) else {
        return false;
    };
    let Ok(actual) = super::FileIdentity::read(std::path::Path::new(&format!("/proc/{pid}/exe")))
    else {
        return false;
    };
    ["/usr/bin/dbus-daemon", "/usr/bin/dbus-broker"]
        .iter()
        .any(|path| super::trusted(std::path::Path::new(path)).is_ok_and(|(_, id)| id == actual))
}

async fn value<T: TryFrom<OwnedValue>>(
    conn: &Connection,
    owner: &str,
    path: &OwnedObjectPath,
    interface: &str,
    name: &str,
) -> Result<T, PropertyFailure> {
    // Request only selected metadata; GetAll would disclose environment/arguments.
    let reply = conn
        .call_method(
            Some(owner),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, name),
        )
        .await
        .map_err(|e| PropertyFailure {
            reason: format!("service_property_unavailable_{name}"),
            kind: bus_failure_kind(&e),
        })?;
    if reply.data().len() > 32_768 {
        return Err(PropertyFailure {
            reason: "service_identity_oversize".into(),
            kind: FailureKind::InvalidMetadata,
        });
    }
    let result: OwnedValue = reply.body().deserialize().map_err(|_| PropertyFailure {
        reason: "service_identity_encoding".into(),
        kind: FailureKind::InvalidReply,
    })?;
    T::try_from(result).map_err(|_| PropertyFailure {
        reason: "service_identity_encoding".into(),
        kind: FailureKind::InvalidReply,
    })
}
fn wall_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .filter(|t| *t > 0)
}
fn retryable(kind: FailureKind) -> bool {
    matches!(kind, FailureKind::Timeout | FailureKind::Disconnected)
}
fn io_failure_kind(e: &std::io::Error) -> FailureKind {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut => FailureKind::Timeout,
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | NotConnected => {
            FailureKind::Disconnected
        }
        PermissionDenied => FailureKind::AccessDenied,
        _ => FailureKind::Unavailable,
    }
}
fn method_failure_kind(name: &str) -> FailureKind {
    match name {
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Timeout"
        | "org.freedesktop.DBus.Error.TimedOut" => FailureKind::Timeout,
        "org.freedesktop.DBus.Error.Disconnected" => FailureKind::Disconnected,
        "org.freedesktop.systemd1.NoSuchUnit"
        | "org.freedesktop.DBus.Error.NameHasNoOwner"
        | "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.UnknownObject" => FailureKind::MissingService,
        "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed" => {
            FailureKind::AccessDenied
        }
        _ => FailureKind::OtherMethodError,
    }
}
fn bus_failure_kind(e: &zbus::Error) -> FailureKind {
    match e {
        zbus::Error::MethodError(name, _, _) => method_failure_kind(name.as_str()),
        zbus::Error::FDO(e) => method_failure_kind(zbus::DBusError::name(e.as_ref()).as_str()),
        zbus::Error::InputOutput(e) => io_failure_kind(e),
        zbus::Error::Connection(e, _) => io_failure_kind(e),
        zbus::Error::InvalidReply
        | zbus::Error::Variant(_)
        | zbus::Error::InvalidField
        | zbus::Error::MissingField => FailureKind::InvalidReply,
        _ => FailureKind::Unavailable,
    }
}
