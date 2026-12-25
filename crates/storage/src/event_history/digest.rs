//! Indexed projections share the source record's lifetime and transaction.
use super::{Event, Journal, Result, err, params};
use rusqlite::OptionalExtension;

pub(super) const INDEX_COST: u64 = 1024;

pub(super) struct Projection {
    pub sha256: String,
    pub observed: u64,
    pub uid: Option<u32>,
    pub image: bool,
}

impl Projection {
    pub(super) fn from_event(e: &Event) -> Option<Self> {
        let d = e.digest_evidence()?;
        Some(Self {
            sha256: d.sha256.to_owned(),
            observed: d.observed_unix_ns / 1_000_000,
            uid: d.actor.map(|a| a.0),
            image: matches!(e, Event::ExecutableImage(_)),
        })
    }
}

/// Exact retained image and runtime evidence query.
pub struct DigestSearch<'a> {
    /// Lowercase SHA-256.
    pub sha256: &'a str,
    /// Inclusive observed time range in Unix milliseconds.
    pub range: (u64, u64),
    /// Optional real UID at successful exec.
    pub uid: Option<u32>,
    /// True for main images, false for interpreter runtime reads.
    pub image: Option<bool>,
    /// Exclusive descending observation cursor.
    pub before: Option<(u64, &'a str)>,
    /// At most one page and a continuation probe.
    pub limit: u16,
}

impl Journal {
    /// Returns whether comparable evidence exists and up to 33 matching rows.
    /// Old rows awaiting physical eviction are excluded by recording time.
    pub fn digest_search(&self, q: DigestSearch<'_>, now: u64) -> Result<(bool, Vec<Event>)> {
        if !(1..=33).contains(&q.limit)
            || darkaegis_events::normalized_sha256(q.sha256).as_deref() != Some(q.sha256)
        {
            return Err(err("invalid digest search"));
        }
        let cutoff = i64::try_from(now.saturating_sub(self.retention_ms)).map_err(err)?;
        let low = i64::try_from(q.range.0).map_err(err)?;
        let high = i64::try_from(q.range.1).map_err(err)?;
        let (clock, source) = q.before.unwrap_or((i64::MAX as u64, ""));
        let comparable: bool = self
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM image_digests AS d INDEXED BY digest_window
             CROSS JOIN events e ON e.sequence=d.sequence
             WHERE d.observed BETWEEN ?1 AND ?2 AND (?3 IS NULL OR d.uid=?3)
             AND (?4 IS NULL OR d.image=?4) AND e.recorded>=?5)",
                params![low, high, q.uid, q.image, cutoff],
                |r| r.get(0),
            )
            .map_err(err)?;
        let mut stmt = self.db.prepare_cached(
            "SELECT e.body, d.observed, d.source, d.uid, d.image FROM image_digests AS d INDEXED BY digest_lookup
             CROSS JOIN events e ON e.sequence=d.sequence
             WHERE d.sha256=?1 AND d.observed BETWEEN ?2 AND ?3 AND (d.observed,d.source)<(?4,?5)
             AND (?6 IS NULL OR d.uid=?6) AND (?7 IS NULL OR d.image=?7)
             AND e.recorded>=?8 ORDER BY d.observed DESC,d.source DESC LIMIT ?9").map_err(err)?;
        let mut rows = stmt
            .query(params![
                q.sha256,
                low,
                high,
                i64::try_from(clock).map_err(err)?,
                source,
                q.uid,
                q.image,
                cutoff,
                q.limit
            ])
            .map_err(err)?;
        let mut events = Vec::new();
        while let Some(row) = rows.next().map_err(err)? {
            let event: Event =
                serde_json::from_str(&row.get::<_, String>(0).map_err(err)?).map_err(err)?;
            event.validate().map_err(err)?;
            let d = event
                .digest_evidence()
                .ok_or_else(|| err("digest source missing"))?;
            if d.sha256 != q.sha256
                || d.observed_unix_ns / 1_000_000 != super::unsigned(row, 1).map_err(err)?
                || d.event_id != row.get::<_, String>(2).map_err(err)?
                || d.actor.map(|a| a.0) != row.get::<_, Option<u32>>(3).map_err(err)?
                || matches!(event, Event::ExecutableImage(_))
                    != row.get::<_, bool>(4).map_err(err)?
            {
                return Err(err("digest index is inconsistent with source evidence"));
            }
            events.push(event);
        }
        Ok((comparable, events))
    }
}

impl Journal {
    /// Returns (in progress, skipped) for pre-upgrade interpreter records.
    pub fn digest_progress(&self) -> Result<(bool, u64)> {
        self.db
            .query_row(
                "SELECT high>0,skipped FROM digest_upgrade WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, super::unsigned(r, 1)?)),
            )
            .map_err(err)
    }

    /// Index one small page of already authorized interpreter evidence. Seek
    /// directly to its source prefix within each (boot,domain) in the existing
    /// unique index. No file reads outside the journal or new event collection.
    /// Cursor, index entries and storage accounting commit together.
    pub fn index_legacy_digests(&mut self, now: u64) -> Result<bool> {
        const PAGE: usize = 32;
        let space = rustix::fs::statvfs(&self.path).map_err(err)?;
        if space.f_bavail.saturating_mul(space.f_frsize) < 64 * 1024 * 1024 {
            return Err(err("insufficient disk headroom for digest upgrade"));
        }
        let cutoff = now.saturating_sub(self.retention_ms);
        // The event ledger is limited to half of the usable database budget.
        // A full ledger can coexist with ample room for indexes. Permit one
        // migration to charge at most 1/64 of usable space against metadata,
        // inside the configured ceiling and outside the WAL reserve. Count
        // cumulative charges, with no new allowance on eviction or restart.
        let usable = self.max_bytes.saturating_sub(super::RESERVE);
        let mut metadata_room = (usable / 64)
            .min(16 * 1024 * 1024)
            .saturating_sub(self.state("digest_upgrade_allocated")?)
            .min(usable.saturating_sub(self.disk_bytes()));
        let mut metadata_cost = 0;
        let tx = self.db.transaction().map_err(err)?;
        let (mut high, mut boot, mut domain, mut cursor) = tx
            .query_row(
                "SELECT high,boot,domain,source FROM digest_upgrade WHERE singleton=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .map_err(err)?;
        if high == 0 {
            return Ok(false);
        }
        if cursor.is_empty() {
            let next = tx
                .query_row(
                    "SELECT boot,domain FROM events WHERE (boot,domain)>(?1,?2)
                 ORDER BY boot,domain LIMIT 1",
                    params![boot, domain],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()
                .map_err(err)?;
            match next {
                Some((b, d)) => {
                    boot = b;
                    domain = d;
                    cursor = "interpreter:".into();
                }
                None => {
                    tx.execute("UPDATE digest_upgrade SET high=0,boot='',domain='',source='' WHERE singleton=1",[]).map_err(err)?;
                    tx.commit().map_err(err)?;
                    return Ok(false);
                }
            }
        }
        let mut headroom = (usable / 2).saturating_sub(super::read_state(&tx, "bytes")?);
        let mut cost = 0;
        let mut skipped = 0i64;
        let mut n = 0;
        {
            // The next byte after ':' is ';' under SQLite's binary ordering.
            let mut page = tx
                .prepare(
                    "SELECT sequence,source,recorded,body FROM events WHERE boot=?1 AND domain=?2
                 AND source>?3 AND source<'interpreter;' AND sequence<=?4 ORDER BY source LIMIT ?5",
                )
                .map_err(err)?;
            let mut rows = page
                .query(params![boot, domain, cursor, high, PAGE as i64])
                .map_err(err)?;
            while let Some(row) = rows.next().map_err(err)? {
                let sequence = row.get::<_, i64>(0).map_err(err)?;
                cursor = row.get(1).map_err(err)?;
                n += 1;
                if super::unsigned(row, 2).map_err(err)? < cutoff {
                    continue;
                }
                let raw: String = row.get(3).map_err(err)?;
                let event = match serde_json::from_str::<Event>(&raw) {
                    Ok(Event::InterpreterActivity(e)) => Event::InterpreterActivity(e),
                    _ => {
                        skipped += 1;
                        continue;
                    }
                };
                if event.validate().is_err()
                    || event.host().boot_session_id != boot
                    || event.process_identity().generation_domain.as_str() != domain
                    || super::event_id(&event) != cursor
                {
                    skipped += 1;
                    continue;
                }
                let Some(d) = Projection::from_event(&event) else {
                    continue;
                };
                // This also supports an interrupted rollout with a partial index.
                if tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM image_digests WHERE sequence=?1)",
                        [sequence],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(err)?
                {
                    continue;
                }
                // Give live recording priority. A migration must never cause
                // eviction of an existing event just to index an older row.
                if headroom < INDEX_COST && metadata_room < INDEX_COST {
                    skipped += 1;
                    continue;
                }
                tx.execute("INSERT INTO image_digests(sequence,sha256,observed,source,uid,image) VALUES(?1,?2,?3,?4,?5,0)",
                    params![sequence,d.sha256,d.observed as i64,cursor,d.uid]).map_err(err)?;
                if headroom >= INDEX_COST {
                    tx.execute(
                        "UPDATE events SET bytes=bytes+?1 WHERE sequence=?2",
                        params![INDEX_COST as i64, sequence],
                    )
                    .map_err(err)?;
                    cost += INDEX_COST;
                    headroom -= INDEX_COST;
                } else {
                    metadata_cost += INDEX_COST;
                    metadata_room -= INDEX_COST;
                }
            }
        }
        if n < PAGE {
            cursor.clear();
            let more:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE (boot,domain)>(?1,?2) AND sequence<=?3)",params![boot,domain,high],|r|r.get(0)).map_err(err)?;
            if !more {
                high = 0;
                boot.clear();
                domain.clear();
            }
        }
        if metadata_cost > 0 {
            tx.execute(
                "UPDATE state SET value=value+?1 WHERE key='digest_upgrade_allocated'",
                [metadata_cost as i64],
            )
            .map_err(err)?;
        }
        if cost > 0 {
            tx.execute(
                "UPDATE state SET value=value+?1 WHERE key='bytes'",
                [cost as i64],
            )
            .map_err(err)?;
        }
        tx.execute("UPDATE digest_upgrade SET high=?1,boot=?2,domain=?3,source=?4,skipped=skipped+?5 WHERE singleton=1",params![high,boot,domain,cursor,skipped]).map_err(err)?;
        tx.commit().map_err(err)?;
        self.check_budget()?;
        Ok(high > 0)
    }
}
