//! Opt-in SQLite storage primitive for validated local alerts.
//!
//! The production schema stores one bounded canonical alert per row and
//! excludes source-event bodies. A separately gated schema-3 experiment can
//! also store a minimized, cited process-fault projection.

use std::error::Error;
use std::fmt::{self, Display};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "sqlite-fault-evidence")]
use crate::fault_evidence::{
    FaultEvidenceCandidate, FaultEvidencePolicy, MAX_FAULT_EVIDENCE_CANDIDATE_BYTES,
};
#[cfg(feature = "sqlite-fault-evidence")]
use darkaegis_events::ProcessFaultEvent;
use darkaegis_events::{AlertSeverity, MAX_ALERT_ID_CHARS, MAX_EVENT_ID_CHARS, SecurityAlert};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior,
    limits::Limit,
    params, params_from_iter,
    types::{Value, ValueRef},
};

// The ordinary opener stays on schema 2 even when the experimental evidence
// feature is compiled into the same binary. Only its explicit opener uses 3.
const SCHEMA_VERSION: i64 = 2;
#[cfg(feature = "sqlite-fault-evidence")]
const FAULT_EVIDENCE_SCHEMA_VERSION: i64 = 3;
const ALERT_TABLE_SQL: &str = "CREATE TABLE alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp_unix_ms INTEGER NOT NULL,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    process_pid INTEGER NOT NULL,
    process_start_ns INTEGER,
    source_event_id TEXT NOT NULL,
    alert_json TEXT NOT NULL
)";
const TIME_INDEX_SQL: &str =
    "CREATE INDEX alerts_by_time ON alerts (timestamp_unix_ms DESC, alert_id DESC)";
const GENERATION_INDEX_SQL: &str = "CREATE INDEX alerts_by_generation ON alerts (process_pid, process_start_ns, timestamp_unix_ms DESC, alert_id DESC)";
const LEGACY_SOURCE_INDEX_SQL: &str = "CREATE INDEX alerts_by_source ON alerts (source_event_id)";
const SOURCE_INDEX_SQL: &str = "CREATE INDEX alerts_by_source ON alerts (source_event_id, timestamp_unix_ms DESC, alert_id DESC)";
const SEVERITY_INDEX_SQL: &str =
    "CREATE INDEX alerts_by_severity ON alerts (severity, timestamp_unix_ms DESC, alert_id DESC)";
const RULE_INDEX_SQL: &str =
    "CREATE INDEX alerts_by_rule ON alerts (rule_id, timestamp_unix_ms DESC, alert_id DESC)";
#[cfg(feature = "sqlite-fault-evidence")]
const FAULT_EVIDENCE_TABLE_SQL: &str = "CREATE TABLE alert_fault_evidence (
    alert_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    retain_until_unix_ms INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    PRIMARY KEY (alert_id, event_id),
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
)";
#[cfg(feature = "sqlite-fault-evidence")]
const FAULT_EXPIRY_INDEX_SQL: &str =
    "CREATE INDEX alert_fault_evidence_by_expiry ON alert_fault_evidence (retain_until_unix_ms)";
const PAGE_SIZE: u64 = 4096;
const MAX_ALERT_JSON_BYTES: usize = 32 * 1024;
// SQLite bounds each value and serialized row before materializing oversized
// columns. Leave room for the 32 KiB JSON plus its indexed metadata/header.
const SQLITE_CONNECTION_LIMITS: [(Limit, i32); 8] = [
    (Limit::SQLITE_LIMIT_LENGTH, 40 * 1024),
    (Limit::SQLITE_LIMIT_SQL_LENGTH, 8 * 1024),
    (Limit::SQLITE_LIMIT_COLUMN, 16),
    (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
    (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 8),
    (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 32),
    (Limit::SQLITE_LIMIT_ATTACHED, 0),
    (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
];
const MILLIS_PER_DAY: u64 = 86_400_000;
const MAX_FUTURE_MS: u64 = 300_000;
const PRIORITY_SEVERITIES: [AlertSeverity; 5] = [
    AlertSeverity::Critical,
    AlertSeverity::High,
    AlertSeverity::Medium,
    AlertSeverity::Low,
    AlertSeverity::Informational,
];

fn priority_index(value: &str) -> Option<usize> {
    match value {
        "critical" => Some(0),
        "high" => Some(1),
        "medium" => Some(2),
        "low" => Some(3),
        "informational" => Some(4),
        _ => None,
    }
}
const SQLITE_JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
const EXPECTED_SQLITE_VERSION: &str = "3.53.4";
#[cfg(feature = "sqlite-fault-evidence")]
const SQLITE_HEADER_BYTES: usize = 100;
#[cfg(feature = "sqlite-fault-evidence")]
const SQLITE_USER_VERSION_OFFSET: usize = 60;

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExistingSchemaPolicy {
    MigrateKnown,
    RequireTarget,
}
type AlertRow = (String, i64, String, String, i64, Option<i64>, String);

/// One live keyset query. A cursor is an exact retained alert ID, not a
/// snapshot token; expiry or capacity eviction invalidates it.
#[derive(Clone, Debug)]
pub struct StoredAlertQuery {
    /// Exact retained cursor ID, or newest page if absent.
    pub before: Option<String>,
    /// Requested page size, one through four.
    pub limit: u16,
    /// Exact severity filter.
    pub severity: Option<AlertSeverity>,
    /// Exact rule ID filter.
    pub rule_id: Option<String>,
    /// Exact source domain, boot, PID and nonzero process start nanoseconds.
    pub process: Option<(darkaegis_events::ProcessGenerationDomain, String, u32, u64)>,
    /// Exact primary source-event ID, not a supporting evidence ID.
    pub source_event_id: Option<String>,
}

/// One newest-first page of validated canonical alerts.
pub struct StoredAlertPage {
    /// Canonical records on this page.
    pub alerts: Vec<SecurityAlert>,
    /// Exact last ID to use for the next page, if one exists.
    pub next_before: Option<String>,
}

/// Exact visible-retention severity totals, excluding labeled diagnostics.
pub struct StoredAlertPriority {
    /// Ordered severity, non-diagnostic count, and newest validated alert.
    pub bands: Vec<(AlertSeverity, u64, Option<SecurityAlert>)>,
    /// Retained administrator-requested diagnostic alerts.
    pub diagnostic_count: u64,
}

/// Fixed safety limits for an explicitly enabled local alert database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlertStoreLimits {
    /// Maximum number of full alert records retained.
    pub max_records: usize,
    /// Maximum age of a record in whole days.
    pub retention_days: u16,
    /// SQLite main-database page cap; journal and filesystem overhead are extra.
    pub max_database_bytes: u64,
}

impl AlertStoreLimits {
    fn validate(self) -> Result<(), AlertStoreError> {
        if !(1..=100_000).contains(&self.max_records)
            || !(1..=30).contains(&self.retention_days)
            || !(1_048_576..=268_435_456).contains(&self.max_database_bytes)
            || !self.max_database_bytes.is_multiple_of(PAGE_SIZE)
        {
            return Err(AlertStoreError::new("invalid local alert-store limits"));
        }
        Ok(())
    }
}

/// Failure to validate, open, read, or commit the local alert database.
#[derive(Debug)]
pub struct AlertStoreError(String);

impl AlertStoreError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl Display for AlertStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for AlertStoreError {}

/// Owner-protected, versioned store of validated alert records.
///
/// The database is single-writer and intended for a separate bounded daemon
/// worker. Callers must not run synchronous SQLite writes on telemetry drains.
pub struct SqliteAlertStore {
    connection: Connection,
    limits: AlertStoreLimits,
    #[cfg(feature = "sqlite-fault-evidence")]
    schema_version: i64,
}

struct PreparedAlert {
    cutoff: u64,
    timestamp: i64,
    start: Option<i64>,
    encoded: String,
}

fn prepare_alert(
    alert: &SecurityAlert,
    limits: AlertStoreLimits,
    now: u64,
) -> Result<PreparedAlert, AlertStoreError> {
    alert
        .validate()
        .map_err(|error| AlertStoreError::new(format!("invalid alert refused: {error}")))?;
    let cutoff = cutoff(now, limits.retention_days);
    if alert.timestamp_unix_ms < cutoff
        || alert.timestamp_unix_ms > now.saturating_add(MAX_FUTURE_MS)
    {
        return Err(AlertStoreError::new(
            "alert timestamp is outside the retention window",
        ));
    }
    let encoded = serde_json::to_string(alert)
        .map_err(|error| AlertStoreError::new(format!("cannot encode alert: {error}")))?;
    if encoded.len() > MAX_ALERT_JSON_BYTES {
        return Err(AlertStoreError::new(
            "encoded alert exceeds the record byte limit",
        ));
    }
    let timestamp = i64::try_from(alert.timestamp_unix_ms)
        .map_err(|_| AlertStoreError::new("alert timestamp exceeds SQLite integer range"))?;
    let start = alert
        .process
        .start_time_monotonic_ns
        .map(i64::try_from)
        .transpose()
        .map_err(|_| AlertStoreError::new("process generation exceeds SQLite integer range"))?;
    Ok(PreparedAlert {
        cutoff,
        timestamp,
        start,
        encoded,
    })
}

fn insert_prepared_alert(
    tx: &Transaction<'_>,
    alert: &SecurityAlert,
    prepared: &PreparedAlert,
    max_records: usize,
) -> Result<(), AlertStoreError> {
    tx.execute(
        "DELETE FROM alerts WHERE timestamp_unix_ms < ?1",
        params![i64::try_from(prepared.cutoff).unwrap_or(i64::MAX)],
    )
    .map_err(sqlite_error)?;
    trim_to(tx, max_records.saturating_sub(1))?;
    tx.execute(
        "INSERT INTO alerts VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            alert.alert_id,
            prepared.timestamp,
            alert.severity.to_string(),
            alert.rule_id,
            alert.process.pid,
            prepared.start,
            alert.event_id,
            prepared.encoded
        ],
    )
    .map_err(sqlite_error)?;
    Ok(())
}

impl SqliteAlertStore {
    /// Opens one explicitly selected database path in a mode-0700 directory.
    /// Existing files with weak permissions, symlinks, unsupported schemas, or
    /// failed integrity checks are refused before any alert is written.
    /// Recognized schema-1 databases migrate transactionally within the cap.
    pub fn open(
        path: &Path,
        owner_uid: u32,
        limits: AlertStoreLimits,
    ) -> Result<Self, AlertStoreError> {
        Self::open_at_schema(
            path,
            owner_uid,
            limits,
            SCHEMA_VERSION,
            ExistingSchemaPolicy::MigrateKnown,
        )
    }

    /// Explicitly opens or migrates one database for fault-evidence storage.
    /// Compilation alone never selects this mode; the caller must provide an
    /// enabled, valid family policy before the database path is inspected.
    #[cfg(feature = "sqlite-fault-evidence")]
    pub fn open_for_fault_evidence(
        path: &Path,
        owner_uid: u32,
        limits: AlertStoreLimits,
        policy: FaultEvidencePolicy,
    ) -> Result<Self, AlertStoreError> {
        if !policy.retain_process_faults || !(1..=30).contains(&policy.retention_days) {
            return Err(AlertStoreError::new(
                "fault evidence retention is not explicitly enabled with valid limits",
            ));
        }
        Self::open_at_schema(
            path,
            owner_uid,
            limits,
            FAULT_EVIDENCE_SCHEMA_VERSION,
            ExistingSchemaPolicy::MigrateKnown,
        )
    }

    /// Opens a fresh schema-3 store or reopens an existing schema-3 store.
    /// A schema-1/2 database is refused before SQLite opens it; migration of
    /// an installed alert database requires a separate, explicit procedure.
    #[cfg(feature = "sqlite-fault-evidence")]
    pub fn open_new_or_fault_evidence(
        path: &Path,
        owner_uid: u32,
        limits: AlertStoreLimits,
        policy: FaultEvidencePolicy,
    ) -> Result<Self, AlertStoreError> {
        if !policy.retain_process_faults
            || !(1..=30).contains(&policy.retention_days)
            || policy.retention_days > limits.retention_days
        {
            return Err(AlertStoreError::new(
                "fault evidence retention is not explicitly enabled with valid limits",
            ));
        }
        Self::open_at_schema(
            path,
            owner_uid,
            limits,
            FAULT_EVIDENCE_SCHEMA_VERSION,
            ExistingSchemaPolicy::RequireTarget,
        )
    }

    fn open_at_schema(
        path: &Path,
        owner_uid: u32,
        limits: AlertStoreLimits,
        target_schema: i64,
        existing_schema_policy: ExistingSchemaPolicy,
    ) -> Result<Self, AlertStoreError> {
        limits.validate()?;
        // Refuse a mismatched library before SQLite can inspect a database or
        // journal. This feature currently relies on a patched bundled release.
        if rusqlite::version() != EXPECTED_SQLITE_VERSION {
            return Err(AlertStoreError::new(
                "local alert store requires the pinned SQLite release",
            ));
        }
        validate_path(path, owner_uid)?;
        validate_sidecars(path, owner_uid)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                validate_file(path, &metadata, owner_uid)?;
                #[cfg(feature = "sqlite-fault-evidence")]
                if existing_schema_policy == ExistingSchemaPolicy::RequireTarget {
                    preflight_existing_schema(path, &metadata, owner_uid, target_schema)?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|error| {
                        AlertStoreError::new(format!(
                            "cannot create protected alert database: {error}"
                        ))
                    })?;
            }
            Err(error) => {
                return Err(AlertStoreError::new(format!(
                    "cannot inspect alert database: {error}"
                )));
            }
        }
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            AlertStoreError::new(format!("cannot inspect alert database: {error}"))
        })?;
        validate_file(path, &metadata, owner_uid)?;
        if metadata.len() > limits.max_database_bytes {
            return Err(AlertStoreError::new(
                "alert database exceeds its configured main-file cap",
            ));
        }
        let mut connection = open_protected_connection(path)?;
        connection
            .busy_timeout(Duration::from_secs(1))
            .map_err(sqlite_error)?;
        // Check again on SQLite's opened connection. The raw-header preflight
        // above prevents touching a stable schema-1/2 file; this check catches
        // a changed path or a recovered journal before any DDL or pruning.
        if existing_schema_policy == ExistingSchemaPolicy::RequireTarget {
            let version: i64 = connection
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(sqlite_error)?;
            if version != 0 && version != target_schema {
                return Err(AlertStoreError::new(
                    "existing alert database schema is not the requested schema",
                ));
            }
        }
        connection
            .execute_batch(
                "PRAGMA trusted_schema=OFF;
                 PRAGMA temp_store=MEMORY;
                 PRAGMA synchronous=FULL;",
            )
            .map_err(sqlite_error)?;
        #[cfg(feature = "sqlite-fault-evidence")]
        {
            connection
                .execute_batch("PRAGMA foreign_keys=ON")
                .map_err(sqlite_error)?;
            let enabled: i64 = connection
                .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                .map_err(sqlite_error)?;
            if enabled != 1 {
                return Err(AlertStoreError::new(
                    "fault evidence parent cascade could not be enforced",
                ));
            }
        }
        let journal_mode: String = connection
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
            .map_err(sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("delete") {
            return Err(AlertStoreError::new(
                "alert database refused DELETE journal mode",
            ));
        }
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(sqlite_error)?;
        if !(0..=target_schema).contains(&version) {
            return Err(AlertStoreError::new(
                "unsupported local alert database schema",
            ));
        }
        if version == 0 {
            let objects: i64 = connection
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'",
                    [],
                    |row| row.get(0),
                )
                .map_err(sqlite_error)?;
            if objects != 0 {
                return Err(AlertStoreError::new(
                    "unversioned alert database contains unexpected objects",
                ));
            }
            connection
                .execute_batch("PRAGMA page_size=4096; PRAGMA auto_vacuum=FULL")
                .map_err(sqlite_error)?;
        } else {
            validate_schema(&connection, version)?;
        }
        let page_size: i64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(sqlite_error)?;
        if page_size != 4096 {
            return Err(AlertStoreError::new("unsupported alert database page size"));
        }
        let max_pages = i64::try_from(limits.max_database_bytes / PAGE_SIZE)
            .map_err(|_| AlertStoreError::new("alert database page cap exceeds SQLite range"))?;
        connection
            .pragma_update(None, "max_page_count", max_pages)
            .map_err(sqlite_error)?;
        let effective_pages: i64 = connection
            .query_row("PRAGMA max_page_count", [], |row| row.get(0))
            .map_err(sqlite_error)?;
        if effective_pages != max_pages {
            return Err(AlertStoreError::new(
                "alert database page cap could not be enforced",
            ));
        }
        // Enforce the configured cap before any schema creation or migration.
        // DDL and user_version advance together in one rollback transaction.
        if version == 0 {
            let tx = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_error)?;
            tx.execute_batch(ALERT_TABLE_SQL).map_err(sqlite_error)?;
            #[cfg(feature = "sqlite-fault-evidence")]
            if target_schema == FAULT_EVIDENCE_SCHEMA_VERSION {
                tx.execute_batch(FAULT_EVIDENCE_TABLE_SQL)
                    .map_err(sqlite_error)?;
            }
            for (_, sql) in expected_indexes(target_schema) {
                tx.execute_batch(sql).map_err(sqlite_error)?;
            }
            tx.pragma_update(None, "user_version", target_schema)
                .map_err(sqlite_error)?;
            tx.commit().map_err(sqlite_error)?;
        }
        let check: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(sqlite_error)?;
        if check != "ok" {
            return Err(AlertStoreError::new(
                "alert database failed integrity check",
            ));
        }
        if version == 1 {
            migrate_schema_one(&mut connection)?;
        }
        #[cfg(feature = "sqlite-fault-evidence")]
        if target_schema == FAULT_EVIDENCE_SCHEMA_VERSION && (version == 1 || version == 2) {
            migrate_schema_two(&mut connection)?;
        }
        validate_schema(&connection, target_schema)?;
        connection
            .query_row(
                "SELECT alert_id, timestamp_unix_ms, severity, rule_id, process_pid, process_start_ns, source_event_id, alert_json FROM alerts LIMIT 0",
                [],
                |_| Ok(()),
            )
            .optional()
            .map_err(sqlite_error)?;
        let mut store = Self {
            connection,
            limits,
            #[cfg(feature = "sqlite-fault-evidence")]
            schema_version: target_schema,
        };
        store.prune(unix_millis()?)?;
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            AlertStoreError::new(format!("cannot inspect open alert database: {error}"))
        })?;
        validate_file(path, &metadata, owner_uid)?;
        Ok(store)
    }

    /// Commits a previously validated canonical alert after enforcing age and
    /// record caps. No canonical source-event body is stored.
    pub fn insert(&mut self, alert: &SecurityAlert) -> Result<(), AlertStoreError> {
        let now = unix_millis()?;
        let prepared = prepare_alert(alert, self.limits, now)?;
        let tx = self.connection.transaction().map_err(sqlite_error)?;
        insert_prepared_alert(&tx, alert, &prepared, self.limits.max_records)?;
        tx.commit().map_err(sqlite_error)
    }

    /// Atomically commits one alert and its cited, minimized fault projection.
    /// This remains an isolated schema-3 library experiment with no daemon
    /// caller, TOML opt-in, IPC query or change to the installed schema-2 store.
    #[cfg(feature = "sqlite-fault-evidence")]
    pub fn insert_with_fault_evidence(
        &mut self,
        alert: &SecurityAlert,
        fault: &ProcessFaultEvent,
        policy: FaultEvidencePolicy,
        expected_boot_session_id: &str,
    ) -> Result<(), AlertStoreError> {
        self.require_fault_schema()?;
        let now = unix_millis()?;
        let prepared = prepare_alert(alert, self.limits, now)?;
        let candidate = policy
            .admit(
                alert,
                fault,
                expected_boot_session_id,
                self.limits.retention_days,
                now,
            )
            .map_err(|_| AlertStoreError::new("fault evidence admission was refused"))?;
        let evidence_json = String::from_utf8(
            candidate
                .encode_json()
                .map_err(|_| AlertStoreError::new("fault evidence candidate is invalid"))?,
        )
        .map_err(|_| AlertStoreError::new("fault evidence candidate is not UTF-8"))?;
        let deadline = i64::try_from(candidate.retain_until_unix_ms())
            .map_err(|_| AlertStoreError::new("fault evidence deadline exceeds SQLite range"))?;
        let tx = self.connection.transaction().map_err(sqlite_error)?;
        insert_prepared_alert(&tx, alert, &prepared, self.limits.max_records)?;
        tx.execute(
            "INSERT INTO alert_fault_evidence
                (alert_id, event_id, retain_until_unix_ms, evidence_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                alert.alert_id,
                candidate.event_id(),
                deadline,
                evidence_json
            ],
        )
        .map_err(sqlite_error)?;
        if unix_millis()? >= candidate.retain_until_unix_ms() {
            return Err(AlertStoreError::new("fault evidence expired before commit"));
        }
        tx.commit().map_err(sqlite_error)
    }

    /// Commits one admitted fault projection only if its exact parent is still
    /// present. This experimental extension is not called by the daemon.
    /// Parent and evidence are not yet committed as one initial transaction;
    /// a missing evidence row must therefore remain explicitly unavailable.
    #[cfg(feature = "sqlite-fault-evidence")]
    pub fn insert_fault_evidence(
        &mut self,
        alert: &SecurityAlert,
        candidate: &FaultEvidenceCandidate,
        policy: FaultEvidencePolicy,
        expected_boot_session_id: &str,
    ) -> Result<(), AlertStoreError> {
        self.require_fault_schema()?;
        let now = unix_millis()?;
        let encoded = candidate
            .encode_json()
            .map_err(|_| AlertStoreError::new("fault evidence candidate is invalid"))?;
        let admitted = policy
            .decode_for_alert(
                &encoded,
                alert,
                expected_boot_session_id,
                self.limits.retention_days,
                now,
            )
            .map_err(|_| AlertStoreError::new("fault evidence admission was refused"))?;
        if &admitted != candidate {
            return Err(AlertStoreError::new("fault evidence candidate changed"));
        }
        if self.get(&alert.alert_id)?.as_ref() != Some(alert) {
            return Err(AlertStoreError::new(
                "fault evidence parent alert is not retained",
            ));
        }
        let parent_json = serde_json::to_string(alert)
            .map_err(|_| AlertStoreError::new("fault evidence parent cannot be encoded"))?;
        let evidence_json = String::from_utf8(encoded)
            .map_err(|_| AlertStoreError::new("fault evidence candidate is not UTF-8"))?;
        let deadline = i64::try_from(candidate.retain_until_unix_ms())
            .map_err(|_| AlertStoreError::new("fault evidence deadline exceeds SQLite range"))?;
        if unix_millis()? >= candidate.retain_until_unix_ms() {
            return Err(AlertStoreError::new("fault evidence expired before commit"));
        }
        let tx = self.connection.transaction().map_err(sqlite_error)?;
        let inserted = tx
            .execute(
                "INSERT INTO alert_fault_evidence
                    (alert_id, event_id, retain_until_unix_ms, evidence_json)
                 SELECT alert_id, ?2, ?3, ?4 FROM alerts
                 WHERE alert_id=?1 AND alert_json=?5",
                params![
                    alert.alert_id,
                    candidate.event_id(),
                    deadline,
                    evidence_json,
                    parent_json
                ],
            )
            .map_err(sqlite_error)?;
        if inserted != 1 {
            return Err(AlertStoreError::new(
                "fault evidence parent changed before commit",
            ));
        }
        tx.commit().map_err(sqlite_error)
    }

    /// Reads only an exact, still-authorized projection and revalidates the
    /// retained parent, family opt-in, boot, generation, role and expiry.
    #[cfg(feature = "sqlite-fault-evidence")]
    pub fn get_fault_evidence(
        &self,
        alert_id: &str,
        event_id: &str,
        policy: FaultEvidencePolicy,
        expected_boot_session_id: &str,
    ) -> Result<Option<FaultEvidenceCandidate>, AlertStoreError> {
        self.require_fault_schema()?;
        if !policy.retain_process_faults {
            return Err(AlertStoreError::new(
                "fault evidence retention is not opted in",
            ));
        }
        let Some(alert) = self.get(alert_id)? else {
            return Ok(None);
        };
        let now = unix_millis()?;
        let row: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT evidence_json, retain_until_unix_ms FROM alert_fault_evidence
                 WHERE alert_id=?1 AND event_id=?2 AND retain_until_unix_ms>?3",
                params![alert_id, event_id, i64::try_from(now).unwrap_or(i64::MAX)],
                |row| {
                    Ok((
                        bounded_text(row, 0, MAX_FAULT_EVIDENCE_CANDIDATE_BYTES)?,
                        row.get(1)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_error)?;
        let Some((encoded, deadline)) = row else {
            return Ok(None);
        };
        let candidate = policy
            .decode_for_alert(
                encoded.as_bytes(),
                &alert,
                expected_boot_session_id,
                self.limits.retention_days,
                now,
            )
            .map_err(|_| AlertStoreError::new("stored fault evidence is invalid"))?;
        if candidate.event_id() != event_id
            || i64::try_from(candidate.retain_until_unix_ms()).ok() != Some(deadline)
        {
            return Err(AlertStoreError::new(
                "stored fault evidence disagrees with its indexed metadata",
            ));
        }
        Ok(Some(candidate))
    }

    /// Reads one exact alert ID without returning logically expired records.
    pub fn get(&self, alert_id: &str) -> Result<Option<SecurityAlert>, AlertStoreError> {
        let now = unix_millis()?;
        let cutoff = cutoff(now, self.limits.retention_days);
        let row: Option<AlertRow> = self
            .connection
            .query_row(
                "SELECT alert_json, timestamp_unix_ms, severity, rule_id, process_pid, process_start_ns, source_event_id
                 FROM alerts WHERE alert_id=?1 AND timestamp_unix_ms>=?2 AND timestamp_unix_ms<=?3",
                params![alert_id, i64::try_from(cutoff).unwrap_or(i64::MAX), i64::try_from(now.saturating_add(MAX_FUTURE_MS)).unwrap_or(i64::MAX)],
                |row| {
                    Ok((
                        bounded_text(row, 0, MAX_ALERT_JSON_BYTES)?, row.get(1)?,
                        bounded_text(row, 2, 16)?, bounded_text(row, 3, MAX_ALERT_ID_CHARS)?,
                        row.get(4)?, row.get(5)?, bounded_text(row, 6, MAX_EVENT_ID_CHARS)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_error)?;
        row.map(
            |(encoded, timestamp, severity, rule_id, pid, start, source_event_id)| {
                if encoded.len() > MAX_ALERT_JSON_BYTES {
                    return Err(AlertStoreError::new(
                        "stored alert exceeds the record byte limit",
                    ));
                }
                let alert: SecurityAlert = serde_json::from_str(&encoded).map_err(|_| {
                    // Serde errors can echo an untrusted variant or field name.
                    // Keep malformed database text out of IPC/error messages.
                    AlertStoreError::new(
                        "stored alert is malformed or does not match its canonical schema",
                    )
                })?;
                alert.validate().map_err(|error| {
                    AlertStoreError::new(format!("stored alert is invalid: {error}"))
                })?;
                if alert.alert_id != alert_id
                    || i64::try_from(alert.timestamp_unix_ms).ok() != Some(timestamp)
                    || alert.severity.to_string() != severity
                    || alert.rule_id != rule_id
                    || i64::from(alert.process.pid) != pid
                    || alert
                        .process
                        .start_time_monotonic_ns
                        .and_then(|value| i64::try_from(value).ok())
                        != start
                    || alert.event_id != source_event_id
                {
                    return Err(AlertStoreError::new(
                        "stored alert disagrees with its indexed metadata",
                    ));
                }
                Ok(alert)
            },
        )
        .transpose()
    }

    fn page_statement(
        &self,
        query: &StoredAlertQuery,
    ) -> Result<(String, Vec<Value>), AlertStoreError> {
        if !(1..=4).contains(&query.limit) {
            return Err(AlertStoreError::new("invalid stored alert page limit"));
        }
        let now = unix_millis()?;
        let index = if query.source_event_id.is_some() {
            "alerts_by_source"
        } else if query.process.is_some() {
            "alerts_by_generation"
        } else if query.rule_id.is_some() {
            "alerts_by_rule"
        } else if query.severity.is_some() {
            "alerts_by_severity"
        } else {
            "alerts_by_time"
        };
        let mut statement = format!(
            "SELECT alert_id FROM alerts INDEXED BY {index} WHERE timestamp_unix_ms>=? AND timestamp_unix_ms<=?"
        );
        let mut values = vec![
            Value::Integer(
                i64::try_from(cutoff(now, self.limits.retention_days)).unwrap_or(i64::MAX),
            ),
            Value::Integer(i64::try_from(now.saturating_add(MAX_FUTURE_MS)).unwrap_or(i64::MAX)),
        ];
        if let Some((domain, boot, pid, start)) = &query.process {
            if !darkaegis_events::valid_boot_session_id(boot) {
                return Err(AlertStoreError::new("process boot identity is invalid"));
            }
            let start = i64::try_from(*start).map_err(|_| {
                AlertStoreError::new("process generation exceeds SQLite integer range")
            })?;
            // The existing index narrows PID/birth first. Read the source
            // contract from the retained canonical body, preserving old JSON
            // and avoiding a table rewrite or another write-heavy index.
            statement.push_str(" AND process_pid=? AND process_start_ns=? AND COALESCE(json_extract(alert_json,'$.process.generation_domain'),'legacy')=?");
            values.extend([
                Value::Integer(i64::from(*pid)),
                Value::Integer(start),
                Value::Text(domain.as_str().to_owned()),
            ]);
            // Filter inside the existing PID/generation index range. Retained
            // source bodies and the SQLite schema remain unchanged.
            let families = darkaegis_events::BOOT_SCOPED_SOURCE_FAMILIES;
            let parameters = vec!["?"; families.len()].join(",");
            statement.push_str(&format!(" AND substr(source_event_id,1,instr(source_event_id,':')-1) IN ({parameters}) AND substr(source_event_id,instr(source_event_id,':')+1,length(?)+1)=?||':'"));
            values.extend(families.iter().map(|family| Value::Text((*family).into())));
            values.extend([Value::Text(boot.clone()), Value::Text(boot.clone())]);
        }
        if let Some(severity) = query.severity {
            statement.push_str(" AND severity=?");
            values.push(Value::Text(severity.to_string()));
        }
        if let Some(rule_id) = &query.rule_id {
            statement.push_str(" AND rule_id=?");
            values.push(Value::Text(rule_id.clone()));
        }
        if let Some(source_event_id) = &query.source_event_id {
            statement.push_str(" AND source_event_id=?");
            values.push(Value::Text(source_event_id.clone()));
        }
        if let Some(before) = &query.before {
            let anchor = self
                .get(before)?
                .ok_or_else(|| AlertStoreError::new("stored alert cursor is no longer retained"))?;
            if query.severity.is_some_and(|value| value != anchor.severity)
                || query
                    .rule_id
                    .as_ref()
                    .is_some_and(|value| value != &anchor.rule_id)
                || query
                    .process
                    .as_ref()
                    .is_some_and(|(domain, boot, pid, start)| {
                        anchor.process.generation_domain != *domain
                            || anchor.process.pid != *pid
                            || anchor.process.start_time_monotonic_ns != Some(*start)
                            || darkaegis_events::source_event_boot_session_id(&anchor.event_id)
                                != Some(boot.as_str())
                    })
                || query
                    .source_event_id
                    .as_ref()
                    .is_some_and(|value| value != &anchor.event_id)
            {
                return Err(AlertStoreError::new(
                    "stored alert cursor does not match the filters",
                ));
            }
            let time = i64::try_from(anchor.timestamp_unix_ms)
                .map_err(|_| AlertStoreError::new("stored alert cursor timestamp is invalid"))?;
            statement.push_str(" AND (timestamp_unix_ms, alert_id)<(?, ?)");
            values.extend([Value::Integer(time), Value::Text(before.clone())]);
        }
        statement.push_str(" ORDER BY timestamp_unix_ms DESC, alert_id DESC LIMIT ?");
        values.push(Value::Integer(i64::from(query.limit) + 1));
        Ok((statement, values))
    }

    /// Reads at most four visible alerts using an indexed live `(time, ID)` keyset.
    /// Each returned row passes the canonical/index consistency check, and
    /// the worker serializes the query with writes and retention maintenance.
    pub fn page(&self, query: &StoredAlertQuery) -> Result<StoredAlertPage, AlertStoreError> {
        let (statement, values) = self.page_statement(query)?;
        let mut prepared = self.connection.prepare(&statement).map_err(sqlite_error)?;
        let ids = prepared
            .query_map(params_from_iter(values.iter()), |row| {
                bounded_text(row, 0, MAX_ALERT_ID_CHARS)
            })
            .map_err(sqlite_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_error)?;
        let has_more = ids.len() > usize::from(query.limit);
        let mut alerts = Vec::with_capacity(usize::from(query.limit));
        for id in ids.into_iter().take(usize::from(query.limit)) {
            let alert = self
                .get(&id)?
                .ok_or_else(|| AlertStoreError::new("stored alert disappeared during page read"))?;
            if query.process.as_ref().is_some_and(|(_, boot, _, _)| {
                darkaegis_events::source_event_boot_session_id(&alert.event_id)
                    != Some(boot.as_str())
            }) {
                return Err(AlertStoreError::new(
                    "stored alert has no matching canonical boot scope",
                ));
            }
            alerts.push(alert);
        }
        let next_before = if has_more {
            alerts.last().map(|alert| alert.alert_id.clone())
        } else {
            None
        };
        Ok(StoredAlertPage {
            alerts,
            next_before,
        })
    }

    /// Read-only aggregate over the same time window as stored pages. JSON is
    /// parsed for the test flag because legacy schema-2 rows have no test index.
    /// This operation must run on the store worker, never a telemetry drain.
    pub fn priority(&self) -> Result<StoredAlertPriority, AlertStoreError> {
        let now = unix_millis()?;
        let oldest = i64::try_from(cutoff(now, self.limits.retention_days)).unwrap_or(i64::MAX);
        let newest = i64::try_from(now.saturating_add(MAX_FUTURE_MS)).unwrap_or(i64::MAX);
        let mut counts = [0_u64; 5];
        let mut diagnostic_count = 0_u64;
        let mut latest_keys: [Option<(i64, String)>; 5] = std::array::from_fn(|_| None);
        {
            // Stream the at-most-cap rows once. Grouping parsed JSON requires
            // a temporary B-tree, while five indexed "latest non-diagnostic"
            // reads can rescan a diagnostic-heavy history. The worker owns
            // this connection, and five counters/keys keep memory constant.
            let mut statement = self
                .connection
                .prepare(
                    "SELECT alert_id, timestamp_unix_ms, severity, \
                 json_extract(alert_json, '$.severity'), json_extract(alert_json, '$.test') FROM alerts \
                 WHERE timestamp_unix_ms>=?1 AND timestamp_unix_ms<=?2",
                )
                .map_err(sqlite_error)?;
            let rows = statement
                .query_map(params![oldest, newest], |row| {
                    Ok((
                        bounded_text(row, 0, MAX_ALERT_ID_CHARS)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ))
                })
                .map_err(sqlite_error)?;
            for row in rows {
                let (alert_id, timestamp, severity, encoded_severity, test) =
                    row.map_err(sqlite_error)?;
                let index = priority_index(&severity)
                    .ok_or_else(|| AlertStoreError::new("stored alert has unknown severity"))?;
                if encoded_severity.as_deref() != Some(severity.as_str()) {
                    return Err(AlertStoreError::new(
                        "stored alert priority metadata is inconsistent",
                    ));
                }
                match test {
                    Some(0) => {
                        counts[index] = counts[index].saturating_add(1);
                        let replace = latest_keys[index].as_ref().is_none_or(|(time, id)| {
                            (timestamp, alert_id.as_str()) > (*time, id.as_str())
                        });
                        if replace {
                            latest_keys[index] = Some((timestamp, alert_id));
                        }
                    }
                    Some(1) => diagnostic_count = diagnostic_count.saturating_add(1),
                    _ => {
                        return Err(AlertStoreError::new(
                            "stored alert diagnostic marker is invalid",
                        ));
                    }
                }
            }
        }
        let mut bands = Vec::with_capacity(5);
        for (index, severity) in PRIORITY_SEVERITIES.into_iter().enumerate() {
            let latest_id = latest_keys[index].take().map(|(_, id)| id);
            let latest = latest_id.map(|id| self.get(&id)).transpose()?.flatten();
            if latest
                .as_ref()
                .is_some_and(|alert| alert.test || alert.severity != severity)
                || (counts[index] > 0) != latest.is_some()
            {
                return Err(AlertStoreError::new(
                    "stored alert priority latest record is inconsistent",
                ));
            }
            bands.push((severity, counts[index], latest));
        }
        Ok(StoredAlertPriority {
            bands,
            diagnostic_count,
        })
    }

    /// Number of current rows; includes records pending age-pruning until the
    /// next retention check, write, or restart; this is not a visible count.
    pub fn retained_rows(&self) -> Result<u64, AlertStoreError> {
        let count: i64 = self
            .connection
            .query_row("SELECT count(*) FROM alerts", [], |row| row.get(0))
            .map_err(sqlite_error)?;
        u64::try_from(count).map_err(|_| AlertStoreError::new("negative alert row count"))
    }

    /// Applies age and record retention without inserting a new alert.
    /// Returns the number of rows deleted by the committed transaction.
    pub fn maintain_retention(&mut self) -> Result<u64, AlertStoreError> {
        self.prune(unix_millis()?)
    }

    fn prune(&mut self, now: u64) -> Result<u64, AlertStoreError> {
        let tx = self.connection.transaction().map_err(sqlite_error)?;
        #[cfg(feature = "sqlite-fault-evidence")]
        if self.schema_version == FAULT_EVIDENCE_SCHEMA_VERSION {
            tx.execute(
                "DELETE FROM alert_fault_evidence WHERE retain_until_unix_ms<=?1",
                params![i64::try_from(now).unwrap_or(i64::MAX)],
            )
            .map_err(sqlite_error)?;
        }
        let expired = tx
            .execute(
                "DELETE FROM alerts WHERE timestamp_unix_ms < ?1",
                params![i64::try_from(cutoff(now, self.limits.retention_days)).unwrap_or(i64::MAX)],
            )
            .map_err(sqlite_error)?;
        let over_capacity = trim_to(&tx, self.limits.max_records)?;
        tx.commit().map_err(sqlite_error)?;
        u64::try_from(expired.saturating_add(over_capacity))
            .map_err(|_| AlertStoreError::new("retention deletion count exceeds its range"))
    }

    #[cfg(feature = "sqlite-fault-evidence")]
    fn require_fault_schema(&self) -> Result<(), AlertStoreError> {
        if self.schema_version == FAULT_EVIDENCE_SCHEMA_VERSION {
            Ok(())
        } else {
            Err(AlertStoreError::new(
                "fault evidence requires an explicitly opened schema-3 store",
            ))
        }
    }
}

fn expected_indexes(version: i64) -> Vec<(&'static str, &'static str)> {
    let mut indexes = vec![
        ("alerts_by_time", TIME_INDEX_SQL),
        ("alerts_by_generation", GENERATION_INDEX_SQL),
        (
            "alerts_by_source",
            if version == 1 {
                LEGACY_SOURCE_INDEX_SQL
            } else {
                SOURCE_INDEX_SQL
            },
        ),
    ];
    if version >= 2 {
        indexes.extend([
            ("alerts_by_severity", SEVERITY_INDEX_SQL),
            ("alerts_by_rule", RULE_INDEX_SQL),
        ]);
    }
    #[cfg(feature = "sqlite-fault-evidence")]
    if version >= 3 {
        indexes.push(("alert_fault_evidence_by_expiry", FAULT_EXPIRY_INDEX_SQL));
    }
    indexes
}

fn normalized_schema_sql(sql: &str) -> String {
    // The recognized schema has no SQL string literals. Ignore formatting and
    // keyword case, but require the complete known table/index declarations.
    sql.trim()
        .trim_end_matches(';')
        .chars()
        .filter(|character| !character.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn validate_schema(connection: &Connection, version: i64) -> Result<(), AlertStoreError> {
    let actual_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(sqlite_error)?;
    if actual_version != version {
        return Err(AlertStoreError::new(
            "alert database schema changed during inspection",
        ));
    }
    let mut expected = expected_indexes(version);
    expected.push(("alerts", ALERT_TABLE_SQL));
    #[cfg(feature = "sqlite-fault-evidence")]
    if version >= 3 {
        expected.push(("alert_fault_evidence", FAULT_EVIDENCE_TABLE_SQL));
    }
    let mut statement = connection
        .prepare("SELECT name, type, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")
        .map_err(sqlite_error)?;
    let objects = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    if objects.len() != expected.len()
        || expected.iter().any(|(name, sql)| {
            !objects.iter().any(|(actual_name, kind, actual_sql)| {
                actual_name.as_str() == *name
                    && kind.as_str()
                        == if *name == "alerts" || *name == "alert_fault_evidence" {
                            "table"
                        } else {
                            "index"
                        }
                    && actual_sql.as_ref().is_some_and(|actual| {
                        normalized_schema_sql(actual) == normalized_schema_sql(sql)
                    })
            })
        })
    {
        return Err(AlertStoreError::new(
            "alert database does not match its recognized schema",
        ));
    }
    Ok(())
}

fn migrate_schema_one(connection: &mut Connection) -> Result<(), AlertStoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_error)?;
    validate_schema(&tx, 1)?;
    tx.execute_batch("DROP INDEX alerts_by_source")
        .map_err(sqlite_error)?;
    for sql in [SOURCE_INDEX_SQL, SEVERITY_INDEX_SQL, RULE_INDEX_SQL] {
        tx.execute_batch(sql).map_err(sqlite_error)?;
    }

    tx.pragma_update(None, "user_version", 2)
        .map_err(sqlite_error)?;
    validate_schema(&tx, 2)?;

    tx.commit().map_err(sqlite_error)
}

#[cfg(feature = "sqlite-fault-evidence")]
fn migrate_schema_two(connection: &mut Connection) -> Result<(), AlertStoreError> {
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_error)?;
    validate_schema(&tx, 2)?;
    tx.execute_batch(FAULT_EVIDENCE_TABLE_SQL)
        .map_err(sqlite_error)?;
    tx.execute_batch(FAULT_EXPIRY_INDEX_SQL)
        .map_err(sqlite_error)?;

    tx.pragma_update(None, "user_version", 3)
        .map_err(sqlite_error)?;
    validate_schema(&tx, 3)?;

    tx.commit().map_err(sqlite_error)
}

fn trim_to(tx: &rusqlite::Transaction<'_>, retain: usize) -> Result<usize, AlertStoreError> {
    let retain = i64::try_from(retain)
        .map_err(|_| AlertStoreError::new("record cap exceeds SQLite integer range"))?;
    tx.execute(
        "DELETE FROM alerts WHERE alert_id IN (
            SELECT alert_id FROM alerts ORDER BY timestamp_unix_ms DESC, alert_id DESC
            LIMIT -1 OFFSET ?1
        )",
        params![retain],
    )
    .map_err(sqlite_error)
}

pub(crate) fn validate_path(path: &Path, owner_uid: u32) -> Result<(), AlertStoreError> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(AlertStoreError::new(
            "alert database path must be absolute and normalized",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AlertStoreError::new("alert database has no parent"))?;
    // Inspect every directory component before creating the database. A
    // writable or symlinked ancestor could redirect creation even though the
    // immediate database directory itself appears protected. The one exception
    // is a filesystem-root-owned sticky directory such as /tmp: other UIDs
    // cannot replace an existing child owned by the daemon there. The root
    // directory's UID also works when a user namespace maps host root to a
    // different numeric UID.
    let root_owner_uid = fs::symlink_metadata("/")
        .map_err(|error| AlertStoreError::new(format!("cannot inspect filesystem root: {error}")))?
        .uid();
    let mut ancestor = PathBuf::from("/");
    for component in parent.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => ancestor.push(name),
            _ => {
                return Err(AlertStoreError::new(
                    "alert database path must be absolute and normalized",
                ));
            }
        }
        let metadata = fs::symlink_metadata(&ancestor).map_err(|error| {
            AlertStoreError::new(format!("cannot inspect alert database ancestor: {error}"))
        })?;
        let mode = metadata.permissions().mode();
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || (metadata.uid() != root_owner_uid && metadata.uid() != owner_uid)
            || (mode & 0o022 != 0 && !(metadata.uid() == root_owner_uid && mode & 0o1000 != 0))
        {
            return Err(AlertStoreError::new(
                "alert database ancestor is symlinked or writable by an untrusted user",
            ));
        }
    }
    let metadata = fs::symlink_metadata(parent).map_err(|error| {
        AlertStoreError::new(format!("cannot inspect alert database directory: {error}"))
    })?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(AlertStoreError::new(
            "alert database directory must be owner-only mode 0700",
        ));
    }
    Ok(())
}

pub(crate) fn validate_file(
    path: &Path,
    metadata: &fs::Metadata,
    owner_uid: u32,
) -> Result<(), AlertStoreError> {
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(AlertStoreError::new(format!(
            "alert database {} must be an owner-only mode-0600 regular file with one link",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(feature = "sqlite-fault-evidence")]
fn preflight_existing_schema(
    path: &Path,
    inspected: &fs::Metadata,
    owner_uid: u32,
    expected_schema: i64,
) -> Result<(), AlertStoreError> {
    // An ordinary schema-2 path must be refused before SQLite has a chance to
    // perform hot-journal recovery or change journal mode. This is a guard for
    // a protected, non-hostile owner; final-component races are rechecked by
    // SQLite's no-follow open and the PRAGMA gate above.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| AlertStoreError::new(format!("cannot inspect alert database: {error}")))?;
    let opened = file
        .metadata()
        .map_err(|error| AlertStoreError::new(format!("cannot inspect alert database: {error}")))?;
    validate_file(path, &opened, owner_uid)?;
    if opened.dev() != inspected.dev() || opened.ino() != inspected.ino() {
        return Err(AlertStoreError::new(
            "alert database changed during schema preflight",
        ));
    }
    if opened.len() == 0 {
        return Ok(());
    }
    if opened.len() < SQLITE_HEADER_BYTES as u64 {
        return Err(AlertStoreError::new(
            "existing alert database has an incomplete SQLite header",
        ));
    }
    let mut header = [0u8; SQLITE_HEADER_BYTES];
    file.read_exact(&mut header).map_err(|error| {
        AlertStoreError::new(format!("cannot read alert database header: {error}"))
    })?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(AlertStoreError::new(
            "existing alert database has an invalid SQLite header",
        ));
    }
    let actual_schema = u32::from_be_bytes([
        header[SQLITE_USER_VERSION_OFFSET],
        header[SQLITE_USER_VERSION_OFFSET + 1],
        header[SQLITE_USER_VERSION_OFFSET + 2],
        header[SQLITE_USER_VERSION_OFFSET + 3],
    ]);
    if i64::from(actual_schema) != expected_schema {
        return Err(AlertStoreError::new(
            "existing alert database schema is not the requested schema",
        ));
    }
    Ok(())
}

fn open_protected_connection(path: &Path) -> Result<Connection, AlertStoreError> {
    // The earlier metadata check cannot prevent a final-component symlink
    // substitution between inspection and SQLite's open. Keep creation
    // separate and refuse symlinks at the actual SQLite open as well.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let connection = Connection::open_with_flags(path, flags)
        .map_err(|error| AlertStoreError::new(format!("cannot open alert database: {error}")))?;
    // Apply limits before the first SQL statement can load/parse a schema or
    // read a stored row, not after a Rust String has already been allocated.
    for (limit, value) in SQLITE_CONNECTION_LIMITS {
        connection.set_limit(limit, value).map_err(sqlite_error)?;
        if connection.limit(limit).map_err(sqlite_error)? != value {
            return Err(AlertStoreError::new(
                "alert database decode limit could not be enforced",
            ));
        }
    }
    Ok(connection)
}

fn bounded_text(row: &Row<'_>, column: usize, maximum: usize) -> rusqlite::Result<String> {
    match row.get_ref(column)? {
        ValueRef::Text(bytes) if bytes.len() <= maximum => row.get(column),
        ValueRef::Text(_) => Err(rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored alert text exceeds its decode byte limit",
            )),
        )),
        value => Err(rusqlite::Error::InvalidColumnType(
            column,
            row.as_ref().column_name(column)?.to_owned(),
            value.data_type(),
        )),
    }
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn validate_sidecars(path: &Path, owner_uid: u32) -> Result<(), AlertStoreError> {
    // This store never enables WAL. Refuse leftover WAL-mode files instead of
    // silently switching journal modes or reading a second source of state.
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(path, suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                return Err(AlertStoreError::new(format!(
                    "unsupported alert database sidecar {} is present",
                    sidecar.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(AlertStoreError::new(format!(
                    "cannot inspect alert database sidecar: {error}"
                )));
            }
        }
    }

    let journal = sidecar_path(path, "-journal");
    let inspected = match fs::symlink_metadata(&journal) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(AlertStoreError::new(format!(
                "cannot inspect alert database rollback journal: {error}"
            )));
        }
    };
    // Refuse non-regular objects before opening them: opening a FIFO for
    // reading can wait indefinitely for a writer. O_NONBLOCK also prevents
    // that wait if a same-owner substitution happens after this inspection.
    // This is not a complete defense against a hostile database owner.
    validate_journal_metadata(&inspected, owner_uid)?;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&journal)
    {
        Ok(file) => file,
        Err(error) => {
            return Err(AlertStoreError::new(format!(
                "cannot open alert database rollback journal: {error}"
            )));
        }
    };
    let opened = file.metadata().map_err(|error| {
        AlertStoreError::new(format!("cannot inspect rollback journal: {error}"))
    })?;
    validate_journal_metadata(&opened, owner_uid)?;
    if opened.dev() != inspected.dev() || opened.ino() != inspected.ino() {
        return Err(AlertStoreError::new(
            "rollback journal changed during preflight",
        ));
    }
    let length = opened.len();
    if length >= SQLITE_JOURNAL_MAGIC.len() as u64 {
        file.seek(SeekFrom::End(-(SQLITE_JOURNAL_MAGIC.len() as i64)))
            .map_err(|error| {
                AlertStoreError::new(format!("cannot seek rollback journal: {error}"))
            })?;
        let mut tail = [0u8; SQLITE_JOURNAL_MAGIC.len()];
        file.read_exact(&mut tail).map_err(|error| {
            AlertStoreError::new(format!("cannot read rollback journal footer: {error}"))
        })?;
        if tail == SQLITE_JOURNAL_MAGIC {
            return Err(AlertStoreError::new(
                "rollback journal contains an unsupported super-journal footer",
            ));
        }
    }
    Ok(())
}

fn validate_journal_metadata(
    metadata: &fs::Metadata,
    owner_uid: u32,
) -> Result<(), AlertStoreError> {
    if !metadata.file_type().is_file()
        || metadata.uid() != owner_uid
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(AlertStoreError::new(
            "rollback journal must be an owner-only mode-0600 regular file with one link",
        ));
    }
    Ok(())
}

fn unix_millis() -> Result<u64, AlertStoreError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AlertStoreError::new("system clock is before the Unix epoch"))?;
    u64::try_from(elapsed.as_millis())
        .map_err(|_| AlertStoreError::new("system clock exceeds the supported timestamp range"))
}

fn cutoff(now: u64, retention_days: u16) -> u64 {
    now.saturating_sub(u64::from(retention_days).saturating_mul(MILLIS_PER_DAY))
}

fn sqlite_error(error: rusqlite::Error) -> AlertStoreError {
    AlertStoreError::new(format!("alert database operation failed: {error}"))
}
