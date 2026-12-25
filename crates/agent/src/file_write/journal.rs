//! Local delivery queue for confirmed denials. The independent guard commits
//! records here before returning their ring space to the kernel.
use super::{FileWriteDecision, Result, parents_trusted};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

const LIMIT: i64 = 512;
pub(super) const BATCH: usize = 32;

const SCHEMA:&str="CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, receipt TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS progress (attachment TEXT PRIMARY KEY, lost INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS totals (id INTEGER PRIMARY KEY CHECK(id=1), lost INTEGER NOT NULL);
                INSERT OR IGNORE INTO totals VALUES(1,0);";

pub(super) struct Journal {
    db: Connection,
    marker: File,
}

fn sibling(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(super) fn exists(base: &Path) -> io::Result<bool> {
    sibling(base, ".pending").try_exists()
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err("unsafe file-write journal file".into());
    }
    Ok(file)
}

impl Journal {
    pub(super) fn open(base: &Path, create: bool) -> Result<Self> {
        parents_trusted(base)?;
        let path = sibling(base, ".pending");
        let marker = private_file(&sibling(base, ".evidence-gap"), create)?;
        // Serialize initialization with other holders. Reserve a real byte now
        // so ENOSPC can be reported without creating another directory entry.
        rustix::fs::flock(&marker, rustix::fs::FlockOperation::LockExclusive)?;
        if marker.metadata()?.len() == 0 && create {
            marker.write_all_at(&[0], 0)?;
            marker.sync_all()?;
        }
        let _file = private_file(&path, create)?;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_millis(500))?;
        db.execute_batch("PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF;")?;
        if create {
            db.execute_batch(SCHEMA)?;
            File::open(base.parent().ok_or("journal has no parent")?)?.sync_all()?;
        }
        rustix::fs::flock(&marker, rustix::fs::FlockOperation::Unlock)?;
        Ok(Self { db, marker })
    }

    pub(super) fn gap(&self) -> Result<bool> {
        let mut byte = [0];
        self.marker.read_exact_at(&mut byte, 0)?;
        Ok(byte[0] != 0)
    }

    pub(super) fn mark_gap(&self) -> Result<()> {
        if !self.gap()? {
            self.marker.write_all_at(&[1], 0)?;
            self.marker.sync_data()?;
        }
        Ok(())
    }

    pub(super) fn capture(
        &mut self,
        batch: &[FileWriteDecision],
        attachment: &str,
        lost: u64,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count: i64 = tx.query_row("SELECT count(*) FROM pending", [], |r| r.get(0))?;
        for d in batch {
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pending WHERE id=?1)",
                [&d.id],
                |r| r.get(0),
            )?;
            if !known {
                if count >= LIMIT {
                    return Err("file-write evidence journal is full".into());
                }
                tx.execute(
                    "INSERT INTO pending VALUES(?1,?2)",
                    params![d.id, serde_json::to_string(d)?],
                )?;
                count += 1;
            }
        }
        if lost > 0 {
            let lost = i64::try_from(lost)?;
            let previous: i64 = tx.query_row(
                "SELECT COALESCE((SELECT lost FROM progress WHERE attachment=?1),0)",
                [attachment],
                |r| r.get(0),
            )?;
            if lost > previous {
                tx.execute(
                    "UPDATE totals SET lost=lost+?1 WHERE id=1",
                    [lost - previous],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO progress VALUES(?1,?2)",
                    params![attachment, lost],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    pub(super) fn retire(&self, attachment: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM progress WHERE attachment=?1", [attachment])?;
        Ok(())
    }
    pub(super) fn lost(&self) -> Result<u64> {
        Ok(u64::try_from(self.db.query_row(
            "SELECT lost FROM totals WHERE id=1",
            [],
            |r| r.get::<_, i64>(0),
        )?)?)
    }
    pub(super) fn pending(&self) -> Result<Vec<FileWriteDecision>> {
        let mut query = self
            .db
            .prepare_cached("SELECT receipt FROM pending ORDER BY rowid LIMIT ?1")?;
        let mut result = Vec::new();
        for row in query.query_map([BATCH as i64], |row| row.get::<_, String>(0))? {
            result.push(serde_json::from_str(&row?)?);
        }
        Ok(result)
    }
    pub(super) fn acknowledge(&mut self, batch: &[FileWriteDecision]) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for d in batch {
            tx.execute("DELETE FROM pending WHERE id=?1", [&d.id])?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_write::{FileWritePolicy, decode};
    #[test]
    fn capacity_preserves_the_prior_batch_and_kernel_loss_is_idempotent() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let marker = File::from(rustix::fs::memfd_create(
            "gap",
            rustix::fs::MemfdFlags::CLOEXEC,
        )?);
        marker.write_all_at(&[0], 0)?;
        let mut journal = Journal { db, marker };
        let mut raw = [0; 192];
        raw[36..40].copy_from_slice(&123u32.to_ne_bytes());
        raw[52..56].copy_from_slice(&2u32.to_ne_bytes());
        raw[60..64].copy_from_slice(&1u32.to_ne_bytes());
        let policy = FileWritePolicy {
            path: Some("/protected".into()),
            ..Default::default()
        };
        let mut d = decode(&raw, "boot", &policy).unwrap();
        for i in 0..LIMIT - 1 {
            d.id = i.to_string();
            journal.capture(std::slice::from_ref(&d), "first", 2)?;
        }
        let original = journal.pending()?;
        d.id = "last".into();
        let mut extra = d.clone();
        extra.id = "overflow".into();
        assert!(journal.capture(&[d.clone(), extra], "first", 3).is_err());
        assert_eq!(original, journal.pending()?);
        assert_eq!(journal.lost()?, 2);
        journal.acknowledge(&original)?;
        journal.capture(&[d.clone(), d], "first", 3)?;
        journal.capture(&[], "second", 4)?;
        journal.retire("first")?;
        assert_eq!(journal.lost()?, 7);
        assert!(!journal.gap()?);
        journal.mark_gap()?;
        assert!(journal.gap()?);
        Ok(())
    }
}
