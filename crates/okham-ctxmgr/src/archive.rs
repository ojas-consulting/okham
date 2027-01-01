//! The memory stays within its part of the disk (ST-CTX.4).
//!
//! When it is nearly full, the oldest notes that no longer hold go to `objstored`, many in one
//! handle. What stays of each is a tombstone: a line with its trust, why it is stale, and the
//! handle. It is found by its first words and by what it was about. If there is no other way,
//! the oldest tombstones go, too, and only the archive stays. What holds never goes.

use crate::item::Item;
use crate::search;
use crate::store::{broken, sql, Store};
use okham_core::ids::MemoryId;
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::{params, Connection};
use std::path::Path;

/// It starts to tidy up when this part of the quota is used, in percent,
const HIGH: u64 = 90;
/// and stops at this one.
const LOW: u64 = 70;
/// The most notes in one handle.
const BATCH: usize = 2000;
/// So many bytes of the text stay.
const EPITAPH: usize = 60;
/// The quota if nothing else is said is this part of the disk,
const DISK_PARTS: u64 = 20;
/// but not more than this.
const LARGEST_DEFAULT: u64 = 4 << 30;

type Result<T> = std::result::Result<T, ErrorEnvelope>;

/// What was done to get room.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tidied {
    /// So many notes went to `objstored`.
    pub archived: u64,
    /// So many tombstones went. Their notes are only in the archive now.
    pub forgotten: u64,
    /// Bytes on the disk before,
    pub before: u64,
    /// and after.
    pub after: u64,
    /// Why not more went, if more had to.
    pub trouble: Option<String>,
}

/// How much the memory may take if nothing else is said: 5 % of the disk, at most 4 GiB.
///
/// # Errors
///
/// Fails when `state_dir` does not exist.
pub fn default_quota(state_dir: &Path) -> std::io::Result<u64> {
    let disk = rustix::fs::statvfs(state_dir)?;
    let size = disk.f_blocks.saturating_mul(disk.f_frsize);
    Ok((size / DISK_PARTS).min(LARGEST_DEFAULT))
}

/// The bytes of all files of the memory.
pub(crate) fn on_disk(dir: &Path) -> u64 {
    let names = [crate::store::FILE, search::FILE];
    let size = |name: String| std::fs::metadata(dir.join(name)).map_or(0, |file| file.len());
    let sizes = names.map(|name| size(name.to_string()) + size(format!("{name}-wal")));
    sizes.iter().sum()
}

/// The bytes that have something in them.
fn in_use(db: &Connection) -> rusqlite::Result<u64> {
    let mut bytes = 0;
    for name in ["main", "idx"] {
        let number = |what: &str| {
            let query = format!("PRAGMA {name}.{what}");
            db.query_row(&query, [], |row| row.get::<_, u64>(0))
        };
        bytes += (number("page_count")? - number("freelist_count")?) * number("page_size")?;
    }
    Ok(bytes)
}

/// Give what is free back to the disk.
fn shrink(db: &Connection) -> rusqlite::Result<()> {
    for name in ["main", "idx"] {
        for pragma in ["incremental_vacuum", "wal_checkpoint(TRUNCATE)"] {
            let mut query = db.prepare(&format!("PRAGMA {name}.{pragma}"))?;
            let mut rows = query.query([])?;
            while rows.next()?.is_some() {}
        }
    }
    Ok(())
}

/// The first words of an item, for whoever finds its tombstone.
fn epitaph(item: &Item) -> String {
    let text = item.summary.as_ref().unwrap_or(&item.content);
    if text.len() <= EPITAPH {
        return text.clone();
    }
    let ends = text.char_indices().map(|(at, _)| at);
    let end = ends.take_while(|at| *at <= EPITAPH).last().unwrap_or(0);
    format!("{}…", &text[..end])
}

fn full(quota: u64, trouble: Option<&str>) -> ErrorEnvelope {
    let why = trouble.map_or_else(
        || "Everything in it still holds".to_string(),
        |trouble| format!("Old notes could not be moved away: {trouble}"),
    );
    let message = format!("The memory has reached its {quota} bytes. {why}.");
    let hint = "`ctx note invalidate` what no longer holds. The administrator can start \
                objstored, or ctxmgrd with a larger --quota.";
    ErrorEnvelope::new("CTX_FULL", Category::Budget, &message, hint)
}

impl Store {
    /// Before something is written: tidy up if it is time to, and refuse if that is not enough.
    pub(crate) fn make_room(&mut self) -> Result<()> {
        if on_disk(&self.dir) <= self.quota / 100 * HIGH {
            return Ok(());
        }
        let tidied = self.tidy()?;
        match tidied.after <= self.quota / 100 * HIGH {
            true => Ok(()),
            false => Err(full(self.quota, tidied.trouble.as_deref())),
        }
    }

    /// Get to a comfortable size, if what no longer holds is enough for that.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work. That `objstored` does not is no error here.
    pub fn tidy(&mut self) -> Result<Tidied> {
        self.pin_archives();
        let mut report = Tidied {
            before: on_disk(&self.dir),
            ..Tidied::default()
        };
        shrink(&self.connection).map_err(sql)?;
        report.after = on_disk(&self.dir);
        if report.after <= self.quota / 100 * HIGH {
            return Ok(report);
        }
        loop {
            let used = in_use(&self.connection).map_err(sql)?;
            let too_much = used.saturating_sub(self.quota / 100 * LOW);
            if too_much == 0 {
                break;
            }
            match self.archive(too_much)? {
                Ok(0) => match self.forget_oldest().map_err(sql)? {
                    0 => break,
                    count => report.forgotten += count,
                },
                Ok(count) => report.archived += count,
                Err(trouble) => {
                    report.trouble = Some(trouble);
                    break;
                }
            }
            // The words of what went do not go one by one.
            search::make(&self.connection, &self.dir).map_err(sql)?;
        }
        shrink(&self.connection).map_err(sql)?;
        report.after = on_disk(&self.dir);
        Ok(report)
    }

    /// Move the oldest notes that no longer hold away, until about `bytes` are free.
    fn archive(&mut self, bytes: u64) -> Result<std::result::Result<u64, String>> {
        let Some(shelf) = &self.shelf else {
            return Ok(Err("there is no objstored".to_string()));
        };
        let (mut rows, mut items, mut freed) = (Vec::new(), Vec::new(), 0);
        for (seq, owner, item) in self.oldest_stale(BATCH).map_err(sql)? {
            if freed >= bytes {
                break;
            }
            let texts = item.content.len() + item.summary.as_ref().map_or(0, String::len);
            freed += (texts as u64).saturating_sub(EPITAPH as u64);
            rows.push(json_object([
                ("owner", owner.into()),
                ("item", item.to_json()),
            ]));
            items.push((seq, item));
        }
        if items.is_empty() {
            return Ok(Ok(0));
        }
        let source = format!("ctxmgr: {} notes that no longer hold", rows.len());
        let worst = items.iter().map(|(_, item)| item.taint.level()).max();
        let worst = worst.unwrap_or(TaintLevel::External);
        let handle = match shelf.keep(&source, None, worst, rows) {
            Ok(handle) => handle,
            Err(trouble) => return Ok(Err(trouble)),
        };
        let t = self.connection.transaction().map_err(sql)?;
        // It is pinned only later, so that a handle that nothing leads to goes by itself.
        let new = "INSERT INTO archives (handle, pinned) VALUES (?, 0)";
        t.execute(new, [&handle]).map_err(sql)?;
        let archive = t.last_insert_rowid();
        t.execute_batch("CREATE TEMP TABLE moved (seq INTEGER PRIMARY KEY)")
            .map_err(sql)?;
        for (place, (seq, item)) in items.iter().enumerate() {
            t.execute("INSERT INTO moved VALUES (?)", [seq])
                .map_err(sql)?;
            let epitaph = epitaph(item);
            let refs = item.source_refs.iter().chain([&handle]);
            let refs = Json::Array(refs.map(|source| source.as_str().into()).collect());
            let refs = to_json_string(&refs);
            t.prepare_cached(
                "UPDATE items SET tier = 'raw', content = ?, summary = NULL, source_refs = ?, \
                 token_count = ?, stale_why = ?, valid_until = NULL, archive = ?, place = ? \
                 WHERE seq = ?",
            )
            .and_then(|mut query| {
                let tokens = crate::tokens::estimate(&epitaph);
                query.execute(params![
                    epitaph,
                    refs,
                    tokens,
                    item.stale_why,
                    archive,
                    place,
                    seq
                ])
            })
            .map_err(sql)?;
        }
        // Shorter rows leave holes in the pages. Taken out and put back they lie side by side.
        t.execute_batch(
            "CREATE TEMP TABLE short AS SELECT items.* FROM items, moved \
             WHERE items.seq = moved.seq; \
             DELETE FROM items WHERE seq IN (SELECT seq FROM short); \
             INSERT INTO items SELECT * FROM short ORDER BY seq; \
             DROP TABLE short; DROP TABLE moved;",
        )
        .map_err(sql)?;
        t.commit().map_err(sql)?;
        self.pin_archives();
        Ok(Ok(items.len() as u64))
    }

    /// Take the tombstones of the oldest archive out.
    fn forget_oldest(&self) -> rusqlite::Result<u64> {
        let query = "DELETE FROM items WHERE archive = \
             (SELECT min(archive) FROM items WHERE archive IS NOT NULL)";
        Ok(self.connection.execute(query, [])? as u64)
    }

    /// Those that a crash or a missing `objstored` left without it.
    fn pin_archives(&self) {
        let Some(shelf) = &self.shelf else { return };
        for handle in self.not_pinned().unwrap_or_default() {
            if shelf.pin(&handle).is_ok() {
                let query = "UPDATE archives SET pinned = 1 WHERE handle = ?";
                // Otherwise it is pinned again the next time.
                let _ = self.connection.execute(query, [handle]);
            }
        }
    }

    fn not_pinned(&self) -> rusqlite::Result<Vec<String>> {
        let query = "SELECT handle FROM archives WHERE NOT pinned";
        let mut query = self.connection.prepare(query)?;
        let handles = query.query_map([], |row| row.get(0))?;
        handles.collect()
    }

    /// The note as it was, also when it is in an archive.
    ///
    /// # Errors
    ///
    /// Fails when `owner` has no such note, or when the archive cannot be read.
    pub fn original(&self, owner: &str, id: &MemoryId) -> Result<Item> {
        let item = self.get(owner, id)?;
        let place = "SELECT place FROM items WHERE mem_id = ?";
        let place = self
            .connection
            .query_row(place, [id.as_str()], |row| row.get::<_, Option<u64>>(0));
        let (Some(place), Some(handle)) = (place.map_err(sql)?, item.source_refs.last()) else {
            return Ok(item);
        };
        let row = match &self.shelf {
            Some(shelf) => shelf.row(handle, place),
            None => Err("there is no objstored".to_string()),
        };
        let row = row.map_err(|error| broken(&format!("{id} is archived. {error}")))?;
        let original = row.get("item").and_then(|item| Item::from_json(item).ok());
        let original = original.filter(|original| original.mem_id == *id);
        original.ok_or_else(|| broken(&format!("{id} is not in its archive {handle}")))
    }
}
