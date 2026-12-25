//! Opt-in canonical metadata journal. One writer, indexed scope queries and
//! bounded FULL-durable batches; no arguments, file contents or packet payloads.
use darkaegis_events::Event;
mod digest;
pub use digest::DigestSearch;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

/// Largest canonical body admitted to local history.
pub const MAX_EVENT_BYTES: usize = 48 * 1024;
/// Combined returned event body budget, leaving room for IPC metadata.
pub const MAX_PAGE_BYTES: usize = 48 * 1024;
const RESERVE: u64 = 16 * 1024 * 1024;
/// Record bound shared with the worker; the byte budget remains independent.
pub const MAX_BATCH_EVENTS: usize = 256;
/// Largest encoded transaction body budget.
pub const MAX_BATCH_BYTES: usize = 512 * 1024;
const PRUNE_ROWS: usize = 256;
const PRUNE_BYTES: u64 = 1024 * 1024;
// Remains inside the existing 16 MiB database/WAL reserve. Fewer truncations
// coalesce repeated page writes; the configured combined ceiling is unchanged.
const CHECKPOINT_WAL_BYTES: u64 = 8 * 1024 * 1024 - 64 * 1024;
const DROP_KEYS: [&str; 5] = [
    "drop_queue_full",
    "drop_record_too_large",
    "drop_invalid_record",
    "drop_writer_failure",
    "drop_writer_unavailable",
];

/// Validated, privacy-minimized journal input; callers cannot forge indexes.
pub struct PreparedEvent {
    boot: String,
    domain: String,
    source: String,
    body: String,
    digest: Option<digest::Projection>,
    subjects: Vec<darkaegis_events::ProcessIdentity>,
}
impl PreparedEvent {
    /// Encoded bytes, excluding bounded index/accounting overhead.
    pub fn bytes(&self) -> usize {
        self.body.len()
    }
    /// Owned buffer capacity and inline metadata held while awaiting commit.
    /// This is an admission budget, not an allocator/RSS measurement.
    pub fn queued_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.digest.as_ref().map_or(0, |d| d.sha256.capacity())
            + self.body.capacity()
            + self.boot.capacity()
            + self.domain.capacity()
            + self.source.capacity()
            + self.subjects.capacity() * std::mem::size_of::<darkaegis_events::ProcessIdentity>()
    }
    fn cost(&self) -> u64 {
        self.body.len() as u64
            + 512
            + if self.digest.is_some() {
                digest::INDEX_COST
            } else {
                0
            }
    }
}

/// Remove argument data before sizing or serializing local history. This does
/// not change the canonical observation passed to detection or live clients.
pub fn prepare(mut event: Event) -> Result<PreparedEvent> {
    if let Event::ProcessExec(e) = &mut event {
        e.executable.arguments = None;
    }
    event.validate().map_err(err)?;
    let body = serde_json::to_string(&event).map_err(err)?;
    if body.len() > MAX_EVENT_BYTES {
        return Err("canonical event exceeds history record budget".into());
    }
    let mut subjects = vec![event.process_identity()];
    match &event {
        Event::ProcessAccess(e) => subjects.push(e.target),
        Event::ProcessExec(e) => subjects.extend(e.parent),
        Event::ProcessFork(e) => subjects.push(e.parent),
        _ => {}
    }
    Ok(PreparedEvent {
        boot: event.host().boot_session_id.clone(),
        domain: event.process_identity().generation_domain.as_str().into(),
        source: event_id(&event).into(),
        digest: digest::Projection::from_event(&event),
        body,
        subjects,
    })
}

fn read_state(db: &Connection, key: &str) -> Result<u64> {
    db.query_row("SELECT value FROM state WHERE key=?1", [key], |r| {
        unsigned(r, 0)
    })
    .map_err(err)
}

/// Reuse old pages within the append transaction. Both row and byte work are
/// bounded, including when many old records become expired at once.
fn prune(tx: &rusqlite::Transaction<'_>, target: u64, cutoff: i64) -> Result<bool> {
    let mut remaining = read_state(tx, "bytes")?;
    let mut removed = 0usize;
    let mut removed_bytes = 0u64;
    for pressure in [true, false] {
        if (pressure && remaining <= target)
            || removed == PRUNE_ROWS
            || removed_bytes >= PRUNE_BYTES
        {
            continue;
        }
        let sql = if pressure {
            "SELECT sequence,bytes FROM events ORDER BY sequence LIMIT ?1"
        } else {
            "SELECT sequence,bytes FROM events WHERE recorded<?2 ORDER BY recorded,sequence LIMIT ?1"
        };
        let rows = {
            let mut statement = tx.prepare_cached(sql).map_err(err)?;
            let count = (PRUNE_ROWS - removed) as i64;
            let read = |row: &rusqlite::Row<'_>| Ok((row.get::<_, i64>(0)?, unsigned(row, 1)?));
            if pressure {
                statement
                    .query_map([count], read)
                    .map_err(err)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(err)?
            } else {
                statement
                    .query_map(params![count, cutoff], read)
                    .map_err(err)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(err)?
            }
        };
        let mut delete = tx
            .prepare_cached("DELETE FROM events WHERE sequence=?1")
            .map_err(err)?;
        for (sequence, bytes) in rows {
            if (pressure && remaining <= target)
                || removed_bytes.saturating_add(bytes) > PRUNE_BYTES
            {
                break;
            }
            delete.execute([sequence]).map_err(err)?;
            remaining = remaining
                .checked_sub(bytes)
                .ok_or("invalid history byte accounting")?;
            removed += 1;
            removed_bytes += bytes;
        }
    }
    if removed != 0 {
        tx.execute(
            "UPDATE state SET value=value-?1 WHERE key='bytes'",
            [removed_bytes as i64],
        )
        .map_err(err)?;
        tx.execute(
            "UPDATE state SET value=value-?1 WHERE key='retained'",
            [removed as i64],
        )
        .map_err(err)?;
        tx.execute(
            "UPDATE state SET value=value+?1 WHERE key='evicted'",
            [removed as i64],
        )
        .map_err(err)?;
    }
    Ok(remaining <= target)
}

/// Persistent coverage counters, without canonical bodies.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Total actual database and sidecar bytes.
    pub disk_bytes: u64,
    /// Physical retained rows, including rows awaiting expiry maintenance.
    pub retained: u64,
    /// Earliest nonexpired commit time.
    pub oldest: Option<u64>,
    /// Latest retained commit time.
    pub newest: Option<u64>,
    /// Records removed by age or byte policy.
    pub evicted: u64,
    /// Previous agent sessions not closed cleanly.
    pub unclean: u64,
    /// Journal admission omissions retained across clean restarts.
    pub dropped: u64,
    /// Classified omissions: queue, size, invalid record, failed writer, stopped
    /// writer. Earlier aggregate-only omissions remain unclassified.
    pub drop_causes: [u64; 5],
}
/// Exact local-host identity; births use decimal text without tick conversion.
pub struct Scope<'a> {
    /// Original boot UUID.
    pub boot: &'a str,
    /// Original generation source contract.
    pub domain: &'a str,
    /// Process leader ID.
    pub pid: u32,
    /// Full unrounded birth value.
    pub birth: u64,
}
/// Bounded, newest-first events and exclusive older cursor.
pub struct Page {
    /// Persistent sequence and original canonical body.
    pub events: Vec<(u64, Event)>,
    /// Older records may remain before this sequence.
    pub next: Option<u64>,
}
/// Session collection boundaries. They are not proof of uninterrupted capture.
pub type Session = (u64, Option<u64>, bool);
/// SQLite journal owned by exactly one background worker.
pub struct Journal {
    db: Connection,
    path: PathBuf,
    max_bytes: u64,
    retention_ms: u64,
    session: i64,
    last_append_committed: bool,
}
/// Restricted recovery handle: counters only, never event admission or a new
/// session. It cannot mark a failed recording session clean.
pub struct LossWriter {
    journal: Journal,
}
impl LossWriter {
    /// Best-effort FULL-durable failure accounting while recording stays stopped.
    pub fn record(&mut self, total: u64, causes: &[u64; 5]) -> Result<()> {
        self.journal.record_losses(total, causes)
    }
}
type Result<T> = std::result::Result<T, String>;
fn err(error: impl std::fmt::Display) -> String {
    format!("local event history: {error}")
}
fn unsigned(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let n: i64 = row.get(index)?;
    u64::try_from(n).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(e),
        )
    })
}
fn optional_unsigned(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    match row.get::<_, Option<i64>>(index)? {
        Some(_) => unsigned(row, index).map(Some),
        None => Ok(None),
    }
}

fn protected_parent(path: &Path, uid: u32) -> Result<()> {
    let parent = path.parent().ok_or("history path has no parent")?;
    let mut current = PathBuf::from("/");
    let root_uid = fs::metadata("/").map_err(err)?.uid();
    for component in parent.components() {
        use std::path::Component;
        match component {
            Component::RootDir => {}
            Component::Normal(part) => current.push(part),
            _ => return Err("history path is not normalized".into()),
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                let sticky_root = meta.uid() == root_uid && meta.mode() & 0o1000 != 0;
                if !meta.is_dir()
                    || meta.file_type().is_symlink()
                    || (meta.uid() != root_uid && meta.uid() != uid)
                    || (meta.mode() & 0o022 != 0 && !sticky_root)
                {
                    return Err("untrusted history directory ancestor".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::DirBuilder::new()
                .mode(0o700)
                .create(&current)
                .map_err(err)?,
            Err(e) => return Err(err(e)),
        }
    }
    crate::sqlite_alerts::validate_path(path, uid).map_err(err)
}
impl Journal {
    /// Read committed history after a writer failure without creating a session.
    pub fn read_only(path: &Path, uid: u32, max_bytes: u64, retention_hours: u64) -> Result<Self> {
        Self::existing(path, uid, max_bytes, retention_hours, false)
    }
    /// Reopen only an existing protected schema-1 journal for failure counters.
    /// Failure is explicit; this never creates a replacement database.
    pub fn loss_writer(
        path: &Path,
        uid: u32,
        max_bytes: u64,
        retention_hours: u64,
    ) -> Result<LossWriter> {
        if max_bytes < 32 * 1024 * 1024 || retention_hours == 0 {
            return Err("invalid history limits".into());
        }
        Ok(LossWriter {
            journal: Self::existing(path, uid, max_bytes, retention_hours, true)?,
        })
    }
    fn existing(
        path: &Path,
        uid: u32,
        max_bytes: u64,
        retention_hours: u64,
        writable: bool,
    ) -> Result<Self> {
        crate::sqlite_alerts::validate_path(path, uid).map_err(err)?;
        crate::sqlite_alerts::validate_file(path, &fs::symlink_metadata(path).map_err(err)?, uid)
            .map_err(err)?;
        let access = if writable {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let db = Connection::open_with_flags(
            path,
            access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(err)?;
        db.busy_timeout(Duration::from_millis(100)).map_err(err)?;
        db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 64 * 1024)
            .map_err(err)?;
        let app: i64 = db
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(err)?;
        if app != 0x44414548 {
            return Err("invalid history database identity".into());
        }
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(err)?;
        if version != 1 {
            return Err("unsupported event history schema".into());
        }
        if writable {
            db.execute_batch(&format!("PRAGMA synchronous=FULL;PRAGMA wal_autocheckpoint=0;PRAGMA temp_store=MEMORY;PRAGMA max_page_count={};",(max_bytes-RESERVE)/4096)).map_err(err)?;
        }
        Ok(Self {
            db,
            path: path.into(),
            max_bytes,
            retention_ms: retention_hours * 3_600_000,
            session: 0,
            last_append_committed: false,
        })
    }
    /// Open one dedicated journal; foreign schemas and weak permissions refuse.
    pub fn open(
        path: &Path,
        uid: u32,
        max_bytes: u64,
        retention_hours: u64,
        now: u64,
    ) -> Result<Self> {
        if max_bytes < 32 * 1024 * 1024 || retention_hours == 0 {
            return Err("invalid history limits".into());
        }
        protected_parent(path, uid)?;
        if !path.exists() {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(err)?;
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let file = PathBuf::from(format!("{}{suffix}", path.display()));
            match fs::symlink_metadata(&file) {
                Ok(meta) => crate::sqlite_alerts::validate_file(&file, &meta, uid).map_err(err)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(err(e)),
            }
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(err)?;
        db.busy_timeout(Duration::from_millis(100)).map_err(err)?;
        db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 64 * 1024)
            .map_err(err)?;
        let app: i64 = db
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(err)?;
        let tables: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .map_err(err)?;
        if app != 0x44414548 && (app != 0 || tables != 0) {
            return Err("history path belongs to another database".into());
        }
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(err)?;
        if app == 0x44414548 && version != 1 {
            return Err("unsupported event history schema".into());
        }
        db.execute_batch(&format!("PRAGMA page_size=4096; PRAGMA max_page_count={}; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit=0; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;",(max_bytes-RESERVE)/4096)).map_err(err)?;
        db.execute_batch("BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,boot TEXT NOT NULL,domain TEXT NOT NULL,source TEXT NOT NULL,recorded INTEGER NOT NULL,bytes INTEGER NOT NULL,body TEXT NOT NULL,UNIQUE(boot,domain,source));
            CREATE INDEX IF NOT EXISTS event_history_age ON events(recorded,sequence);
            CREATE TABLE IF NOT EXISTS subjects(sequence INTEGER NOT NULL REFERENCES events(sequence) ON DELETE CASCADE,boot TEXT NOT NULL,domain TEXT NOT NULL,pid INTEGER NOT NULL,birth TEXT NOT NULL,PRIMARY KEY(sequence,pid,birth,domain));
            CREATE INDEX IF NOT EXISTS event_history_scope ON subjects(boot,domain,pid,birth,sequence DESC);
            CREATE TABLE IF NOT EXISTS image_digests(
              sequence INTEGER PRIMARY KEY REFERENCES events(sequence) ON DELETE CASCADE,
              sha256 TEXT NOT NULL, observed INTEGER NOT NULL, source TEXT NOT NULL, uid INTEGER, image INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS digest_lookup ON image_digests(sha256,observed DESC,source DESC);
            CREATE INDEX IF NOT EXISTS digest_window ON image_digests(observed DESC,image,uid);
            CREATE TABLE IF NOT EXISTS digest_upgrade(
              singleton INTEGER PRIMARY KEY CHECK(singleton=1), high INTEGER NOT NULL,
              boot TEXT NOT NULL, domain TEXT NOT NULL, source TEXT NOT NULL, skipped INTEGER NOT NULL);
            INSERT OR IGNORE INTO digest_upgrade SELECT 1,coalesce(max(sequence),0),'','','',0 FROM events;
            CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value INTEGER NOT NULL);
            INSERT OR IGNORE INTO state VALUES('bytes',0),('retained',0),('evicted',0),('unclean',0),('dropped',0);
            -- Retry older entries once if the first indexer ran out of event
            -- space. Already indexed sequences never incur a second charge.
            UPDATE digest_upgrade SET high=(SELECT coalesce(max(sequence),0) FROM events),
              boot='',domain='',source='',skipped=0
              WHERE skipped>0 AND NOT EXISTS (SELECT 1 FROM state WHERE key='digest_upgrade_allocated');
            INSERT OR IGNORE INTO state VALUES('digest_upgrade_allocated',0);
            INSERT OR IGNORE INTO state VALUES('drop_queue_full',0),('drop_record_too_large',0),('drop_invalid_record',0),('drop_writer_failure',0),('drop_writer_unavailable',0);
            CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY AUTOINCREMENT,started INTEGER NOT NULL,ended INTEGER,clean INTEGER NOT NULL);
            PRAGMA application_id=1145128264; PRAGMA user_version=1; COMMIT;").map_err(err)?;
        let previous: Option<bool> = db
            .query_row(
                "SELECT clean FROM sessions ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)?;
        if previous == Some(false) {
            db.execute("UPDATE state SET value=value+1 WHERE key='unclean'", [])
                .map_err(err)?;
        }
        db.execute(
            "INSERT INTO sessions(started,clean) VALUES(?1,0)",
            [now as i64],
        )
        .map_err(err)?;
        let session = db.last_insert_rowid();
        db.execute("DELETE FROM sessions WHERE id NOT IN(SELECT id FROM sessions ORDER BY id DESC LIMIT 32)",[]).map_err(err)?;
        let mut journal = Self {
            db,
            path: path.into(),
            max_bytes,
            retention_ms: retention_hours * 3_600_000,
            session,
            last_append_committed: false,
        };
        journal.maintain(now)?;
        journal.checkpoint()?;
        Ok(journal)
    }
    fn state(&self, key: &str) -> Result<u64> {
        self.db
            .query_row("SELECT value FROM state WHERE key=?1", [key], |r| {
                unsigned(r, 0)
            })
            .map_err(err)
    }
    fn disk_bytes(&self) -> u64 {
        ["", "-wal", "-shm", "-journal"]
            .iter()
            .filter_map(|s| fs::metadata(format!("{}{s}", self.path.display())).ok())
            .map(|m| m.len())
            .sum()
    }
    fn checkpoint(&self) -> Result<()> {
        let (busy, _, _): (i64, i64, i64) = self
            .db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(err)?;

        if busy != 0 {
            return Err("history checkpoint blocked".into());
        }
        Ok(())
    }
    /// Bounded expiry and size eviction. Freed database pages are reused.
    pub fn maintain(&mut self, now: u64) -> Result<()> {
        let cutoff = now.saturating_sub(self.retention_ms) as i64;
        let payload_limit = (self.max_bytes - RESERVE) / 2;
        for _ in 0..8 {
            let tx = self.db.transaction().map_err(err)?;
            let changes = tx.total_changes();

            let fits = prune(&tx, payload_limit, cutoff)?;

            let changed = tx.total_changes() != changes;

            tx.commit().map_err(err)?;

            self.check_budget()?;
            if !changed
                || (fits
                    && self
                        .db
                        .query_row(
                            "SELECT NOT EXISTS(SELECT 1 FROM events WHERE recorded<?1 LIMIT 1)",
                            [cutoff],
                            |row| row.get::<_, bool>(0),
                        )
                        .map_err(err)?)
            {
                break;
            }
        }
        self.check_budget()
    }
    fn check_budget(&self) -> Result<()> {
        if fs::metadata(format!("{}-wal", self.path.display()))
            .map(|m| m.len())
            .unwrap_or(0)
            > CHECKPOINT_WAL_BYTES
        {
            self.checkpoint()?;
        }
        if self.disk_bytes() > self.max_bytes {
            return Err("history disk budget exceeded".into());
        }
        Ok(())
    }
    /// Append validated observations in one transaction. Caller bounds batch bytes.
    pub fn append(&mut self, events: &[Event], now: u64) -> Result<()> {
        self.last_append_committed = false;
        if events.len() > MAX_BATCH_EVENTS {
            return Err("history batch budget exceeded".into());
        }
        let prepared = events
            .iter()
            .cloned()
            .map(prepare)
            .collect::<Result<Vec<_>>>()?;
        self.append_prepared(&prepared, now)
    }
    /// Commit already validated/minimized inputs without encoding them again.
    pub fn append_prepared(&mut self, prepared: &[PreparedEvent], now: u64) -> Result<()> {
        self.last_append_committed = false;
        if prepared.is_empty() {
            return Ok(());
        }
        if prepared.len() > MAX_BATCH_EVENTS
            || prepared.iter().map(PreparedEvent::bytes).sum::<usize>() > MAX_BATCH_BYTES
        {
            return Err("history batch budget exceeded".into());
        }
        let space = rustix::fs::statvfs(&self.path).map_err(err)?;
        if space.f_bavail.saturating_mul(space.f_frsize) < 64 * 1024 * 1024 {
            return Err("insufficient disk headroom for event history".into());
        }
        let payload_limit = (self.max_bytes - RESERVE) / 2;
        let cutoff = now.saturating_sub(self.retention_ms) as i64;
        for _ in 0..8 {
            let tx = self.db.transaction().map_err(err)?;
            let mut seen = std::collections::HashSet::new();
            let mut additional = Vec::new();
            {
                let mut exists = tx
                    .prepare_cached(
                        "SELECT 1 FROM events WHERE boot=?1 AND domain=?2 AND source=?3",
                    )
                    .map_err(err)?;
                for event in prepared {
                    if seen.insert((&event.boot, &event.domain, &event.source))
                        && exists
                            .query_row(params![event.boot, event.domain, event.source], |_| Ok(()))
                            .optional()
                            .map_err(err)?
                            .is_none()
                    {
                        additional.push(event);
                    }
                }
            }
            let cost: u64 = additional.iter().map(|event| event.cost()).sum();

            let fits = prune(&tx, payload_limit.saturating_sub(cost), cutoff)?;

            if !fits {
                tx.commit().map_err(err)?;

                self.check_budget()?;
                continue;
            }
            {
                let mut insert = tx.prepare_cached("INSERT INTO events(boot,domain,source,recorded,bytes,body) VALUES(?1,?2,?3,?4,?5,?6)").map_err(err)?;
                let mut subject_insert = tx
                    .prepare_cached("INSERT OR IGNORE INTO subjects VALUES(?1,?2,?3,?4,?5)")
                    .map_err(err)?;
                for event in &additional {
                    insert
                        .execute(params![
                            event.boot,
                            event.domain,
                            event.source,
                            now as i64,
                            event.cost() as i64,
                            event.body
                        ])
                        .map_err(err)?;
                    let sequence = tx.last_insert_rowid();
                    if let Some(d) = &event.digest {
                        tx.prepare_cached("INSERT INTO image_digests(sequence,sha256,observed,source,uid,image) VALUES(?1,?2,?3,?4,?5,?6)").map_err(err)?
                            .execute(params![sequence,d.sha256,d.observed as i64,event.source,d.uid,d.image]).map_err(err)?;
                    }
                    for subject in &event.subjects {
                        if let Some(birth) = subject.start_time_monotonic_ns {
                            subject_insert
                                .execute(params![
                                    sequence,
                                    event.boot,
                                    subject.generation_domain.as_str(),
                                    subject.pid,
                                    birth.to_string()
                                ])
                                .map_err(err)?;
                        }
                    }
                }
            }
            if !additional.is_empty() {
                tx.execute(
                    "UPDATE state SET value=value+?1 WHERE key='bytes'",
                    [cost as i64],
                )
                .map_err(err)?;
                tx.execute(
                    "UPDATE state SET value=value+?1 WHERE key='retained'",
                    [additional.len() as i64],
                )
                .map_err(err)?;
            }

            tx.commit().map_err(err)?;

            self.last_append_committed = true;
            return self.check_budget();
        }
        Err("history retention work budget exceeded".into())
    }
    /// Whether the most recent append committed before any later maintenance
    /// failure. Committed rows must not be counted as lost pending observations.
    pub fn last_append_committed(&self) -> bool {
        self.last_append_committed
    }
    /// Indexed exact-scope read. Querying does not authorize a live response.
    pub fn page(
        &self,
        scope: Scope<'_>,
        before: Option<u64>,
        limit: usize,
        now: u64,
    ) -> Result<Page> {
        if limit == 0 || limit > 32 {
            return Err("history limit must be 1–32".into());
        }
        let mut statement=self.db.prepare("SELECT e.sequence,e.body FROM subjects i JOIN events e ON e.sequence=i.sequence WHERE i.boot=?1 AND i.domain=?2 AND i.pid=?3 AND i.birth=?4 AND i.sequence<?5 AND e.recorded>=?6 ORDER BY i.sequence DESC LIMIT ?7").map_err(err)?;
        let rows = statement
            .query_map(
                params![
                    scope.boot,
                    scope.domain,
                    scope.pid,
                    scope.birth.to_string(),
                    before.unwrap_or(i64::MAX as u64) as i64,
                    now.saturating_sub(self.retention_ms) as i64,
                    (limit + 1) as i64
                ],
                |r| Ok((unsigned(r, 0)?, r.get::<_, String>(1)?)),
            )
            .map_err(err)?;
        let mut events = Vec::new();
        let mut bytes = 0;
        let mut more = false;
        for row in rows {
            let (sequence, body) = row.map_err(err)?;
            if events.len() == limit || bytes + body.len() > MAX_PAGE_BYTES {
                more = true;
                break;
            }
            let event: Event = serde_json::from_str(&body).map_err(err)?;
            event.validate().map_err(err)?;
            let mut references = vec![event.process_identity()];
            match &event {
                Event::ProcessAccess(e) => references.push(e.target),
                Event::ProcessFork(e) => references.push(e.parent),
                Event::ProcessExec(e) => references.extend(e.parent),
                _ => {}
            }
            if event.host().boot_session_id != scope.boot
                || !references.iter().any(|p| {
                    p.pid == scope.pid
                        && p.generation_domain.as_str() == scope.domain
                        && p.start_time_monotonic_ns == Some(scope.birth)
                })
            {
                return Err("history row/index identity mismatch".into());
            }
            bytes += body.len();
            events.push((sequence, event));
        }
        let next = if more {
            events.last().map(|(s, _)| *s)
        } else {
            None
        };
        Ok(Page { events, next })
    }
    /// Current bounded storage and retention observations.
    pub fn stats(&self, now: u64) -> Result<Stats> {
        let oldest = self
            .db
            .query_row(
                "SELECT recorded FROM events WHERE recorded>=?1 ORDER BY recorded LIMIT 1",
                [now.saturating_sub(self.retention_ms) as i64],
                |r| unsigned(r, 0),
            )
            .optional()
            .map_err(err)?;
        let newest = self
            .db
            .query_row(
                "SELECT recorded FROM events WHERE recorded>=?1 ORDER BY recorded DESC LIMIT 1",
                [now.saturating_sub(self.retention_ms) as i64],
                |r| unsigned(r, 0),
            )
            .optional()
            .map_err(err)?;
        let dropped = self.state("dropped")?;
        let mut causes = [0; 5];
        for (index, key) in DROP_KEYS.iter().enumerate() {
            causes[index] = self
                .db
                .query_row("SELECT value FROM state WHERE key=?1", [key], |row| {
                    unsigned(row, 0)
                })
                .optional()
                .map_err(err)?
                .unwrap_or(0);
        }
        let sum = causes
            .iter()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))
            .ok_or("invalid history loss accounting")?;
        if sum > dropped {
            return Err("invalid history loss accounting".into());
        }
        let stats = Stats {
            disk_bytes: self.disk_bytes(),
            retained: self.state("retained")?,
            oldest,
            newest,
            evicted: self.state("evicted")?,
            unclean: self.state("unclean")?,
            dropped,
            drop_causes: causes,
        };

        Ok(stats)
    }

    /// Persist a cumulative omission count only when it changes.
    pub fn record_dropped(&mut self, total: u64) -> Result<()> {
        self.record_losses(total, &[0; 5])
    }
    /// Persist one coherent cumulative loss snapshot. Additional state keys are
    /// backward-compatible with schema-1 readers and aggregate-only writers.
    pub fn record_losses(&mut self, total: u64, causes: &[u64; 5]) -> Result<()> {
        let sum = causes
            .iter()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))
            .ok_or("invalid history loss accounting")?;
        if sum > total {
            return Err("classified history losses exceed total".into());
        }
        let tx = self.db.transaction().map_err(err)?;
        {
            let mut update = tx
                .prepare_cached("UPDATE state SET value=?1 WHERE key=?2 AND value<?1")
                .map_err(err)?;
            update
                .execute(params![i64::try_from(total).map_err(err)?, "dropped"])
                .map_err(err)?;
            for (key, value) in DROP_KEYS.iter().zip(causes) {
                update
                    .execute(params![i64::try_from(*value).map_err(err)?, key])
                    .map_err(err)?;
            }
        }
        tx.commit().map_err(err)?;
        self.check_budget()
    }
    /// Last agent sessions, newest first; empty periods never imply benign activity.
    pub fn sessions(&self) -> Result<Vec<Session>> {
        let mut statement = self
            .db
            .prepare("SELECT started,ended,clean FROM sessions ORDER BY id DESC LIMIT 8")
            .map_err(err)?;
        statement
            .query_map([], |r| {
                Ok((unsigned(r, 0)?, optional_unsigned(r, 1)?, r.get(2)?))
            })
            .map_err(err)?
            .collect::<std::result::Result<_, _>>()
            .map_err(err)
    }
    /// Drain has completed before the owner marks this session clean.
    pub fn close(&mut self, now: u64) -> Result<()> {
        self.db
            .execute(
                "UPDATE sessions SET ended=?1,clean=1 WHERE id=?2",
                params![now as i64, self.session],
            )
            .map_err(err)?;
        self.checkpoint()
    }
}
/// Stable canonical identifier, without interpreting it as executable history.
pub fn event_id(event: &Event) -> &str {
    match event {
        Event::ProcessFork(e) => &e.event_id,
        Event::ProcessExec(e) => &e.event_id,
        Event::ProcessExit(e) => &e.event_id,
        Event::NetworkConnect(e) => &e.event_id,
        Event::NetworkFlow(e) => &e.event_id,
        Event::FileActivity(e) => &e.event_id,
        Event::ProcessFault(e) => &e.event_id,
        Event::MemoryActivity(e) => &e.event_id,
        Event::ProcessAccess(e) => &e.event_id,
        Event::PrivilegeChange(e) => &e.event_id,
        Event::ExecutableImage(e) => &e.event_id,
        Event::IdentityContext(e) => &e.event_id,
        Event::FileMutation(e) => &e.event_id,
        Event::InterpreterActivity(e) => &e.event_id,
    }
}
