//! Several notes become one that is shorter (ST-CTX.6).
//!
//! The daemon has no model. It puts the short forms of the notes together, or takes the
//! summary that whoever asks has written. Then what the notes said is gone from bundles, but
//! never from the memory: every original is there as before, with the note that replaced it.

use crate::assemble::{row, weight};
use crate::item::{Item, Kind};
use crate::store::{find, from_outside, insert, not_found, sql, Hit, NewNote, Store};
use okham_core::ids::{MemoryId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::params;

/// So many of the last notes of a task stay as they are, unless somebody names them.
pub const RECENT: usize = 5;
/// Why a note is stale that became a part of a summary.
pub const PART: &str = "it is a part of a summary";

type Result<T> = std::result::Result<T, ErrorEnvelope>;

/// Which notes, and how short.
#[derive(Debug, Clone, Default)]
pub struct Compact {
    /// These notes. Without any: the older ones of the task, but no rules and nothing from
    /// outside.
    pub ids: Vec<MemoryId>,
    /// The task.
    pub task_id: Option<TaskId>,
    /// The new note has at most so many tokens.
    pub target_tokens: u64,
    /// What the new note says. Without it: what the notes say in short.
    pub summary: Option<String>,
    /// The most tainted text that whoever wrote it has read.
    pub author: Option<TaintLevel>,
}

/// What became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compacted {
    /// The new note.
    pub mem_id: MemoryId,
    /// The originals, for whoever asked. Without `objstored` only the memory has them.
    pub raw_handle: Option<String>,
    /// That of all the parts together.
    pub taint: Taint,
    /// So much less is in a bundle that had all the parts.
    pub saved_tokens: u64,
    /// The notes that the new one replaces.
    pub compacted: Vec<MemoryId>,
    /// So many had no room in it and stay as they are.
    pub left: usize,
}

fn refused(code: &str, message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(code, Category::Validation, message, hint).exit(2)
}

/// Rules stay rules, of one task. Nothing from outside is one, `insert` sees to that.
fn check_rules(items: &[Item]) -> Result<()> {
    let rules = items.iter().filter(|item| item.kind == Kind::Constraint);
    let alike = items
        .iter()
        .all(|item| item.kind == Kind::Constraint && item.task_id == items[0].task_id);
    if rules.count() == 0 || alike {
        return Ok(());
    }
    let message = "A rule can only be put together with rules of the same task.";
    let hint = "Leave the constraints out, or name only constraints.";
    Err(refused("CTX_COMPACT_RULE", message, hint))
}

/// The value that all of them have.
fn common<T: PartialEq + Clone>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

impl Store {
    /// Put notes together. The new one replaces them, and has the taint of all of them.
    ///
    /// # Errors
    ///
    /// Fails when nothing would be saved, for notes that do not hold any more or that `owner`
    /// does not have, and for rules between other notes. Then nothing has changed.
    pub fn compact(&mut self, owner: &str, what: &Compact) -> Result<Compacted> {
        self.make_room()?;
        self.sync()?;
        let items = self.parts(owner, what)?;
        let (text, parts) = match &what.summary {
            Some(summary) => (summary.clone(), items.iter().collect()),
            None => self.in_short(&items, what.target_tokens),
        };
        if parts.is_empty() {
            let message = "There is nothing to put together.";
            let hint = "Name notes, or a task that has more than a few, or allow more tokens.";
            return Err(refused("CTX_COMPACT_EMPTY", message, hint));
        }
        let size = self.counter.count(&text);
        if size > what.target_tokens {
            let message = format!("The summary has {size} tokens.");
            let hint = format!("Write one with at most {}.", what.target_tokens);
            return Err(refused("CTX_COMPACT_LONG", &message, &hint));
        }
        let taint = parts.iter().map(|item| item.taint.clone());
        let taint = taint.reduce(|all, one| all.join(&one));
        let mut taint = taint.unwrap_or_else(|| Taint::from_level(TaintLevel::External));
        if what.summary.is_some() {
            // The parts may be the word of the system, but this is that of an agent, and of
            // what it has read.
            let author = what.author.unwrap_or(TaintLevel::AgentInternal);
            let author = author.max(TaintLevel::AgentInternal);
            taint = taint.join(&Taint::from_level(author));
        }
        let kind = common(parts.iter().map(|item| item.kind));
        let new = NewNote {
            kind: kind.unwrap_or(Kind::Fact),
            text,
            summary: None,
            task_id: common(parts.iter().map(|item| item.task_id.clone())).flatten(),
            source_refs: references(&parts),
            // The newest state that any part is about: if that is undone, this is wrong.
            snapshot_epoch: parts
                .iter()
                .filter_map(|item| item.snapshot_epoch.clone())
                .max(),
            ttl_s: None,
            taint,
            supersedes: None,
        };
        let until = parts.iter().filter_map(|item| item.valid_until.clone());

        let t = self.connection.transaction().map_err(sql)?;
        let put = insert(&t, owner, &new, until.min())?;
        let counter = &*self.counter;
        let read = |id: &MemoryId| -> Result<u64> {
            let place = "SELECT seq FROM items WHERE mem_id = ?";
            let place = t.query_row(place, [id.as_str()], |row| row.get(0));
            let hit = Hit {
                id: place.map_err(sql)?,
                score: 0.0,
                item: find(&t, owner, id)?,
            };
            Ok(weight(counter, &row(&hit, &hit.item.content)))
        };
        let before = parts.iter().map(|item| read(&item.mem_id));
        let before = before.sum::<Result<u64>>()?;
        let after = read(&put.mem_id)?;
        if after >= before {
            let message = format!("It would have {after} tokens instead of {before}.");
            let hint = "Give a shorter `summary`, or leave the notes as they are.";
            return Err(refused("CTX_COMPACT_USELESS", &message, hint));
        }
        let raw_handle = self.shelf.as_ref().and_then(|shelf| {
            let rows = parts
                .iter()
                .map(|item| json_object([("item", item.to_json())]));
            let source = format!("ctx compact: the {} notes in {}", parts.len(), put.mem_id);
            let rows: Vec<Json> = rows.collect();
            shelf
                .keep(&source, Some(owner), new.taint.level(), rows)
                .ok()
        });
        for old in parts.iter().filter(|old| old.mem_id != put.mem_id) {
            let query = "UPDATE items SET superseded_by = ?, stale_why = ? \
                         WHERE mem_id = ? AND owner = ?";
            let values = params![put.mem_id.as_str(), PART, old.mem_id.as_str(), owner];
            if t.execute(query, values).map_err(sql)? == 0 {
                return Err(not_found(&old.mem_id));
            }
        }
        t.commit().map_err(sql)?;
        Ok(Compacted {
            mem_id: put.mem_id,
            raw_handle,
            taint: put.taint,
            saved_tokens: before - after,
            compacted: parts.iter().map(|item| item.mem_id.clone()).collect(),
            left: items.len() - parts.len(),
        })
    }

    /// The notes that are meant, each once.
    fn parts(&self, owner: &str, what: &Compact) -> Result<Vec<Item>> {
        if what.ids.is_empty() {
            let Some(task) = &what.task_id else {
                return Ok(Vec::new());
            };
            let mut items = self.list(owner, Some(task), false)?;
            items.retain(|item| item.kind != Kind::Constraint && !from_outside(&item.taint));
            // The newest are first.
            let mut old: Vec<_> = items.into_iter().skip(RECENT).collect();
            old.reverse();
            return Ok(old);
        }
        let mut items: Vec<Item> = Vec::new();
        for id in &what.ids {
            if items.iter().any(|item| item.mem_id == *id) {
                continue;
            }
            let item = self.get(owner, id)?;
            if !item.fresh {
                let message = format!("{id} does not hold any more.");
                let hint = "Leave it out. `ctx note get` shows why.";
                return Err(refused("CTX_COMPACT_STALE", &message, hint));
            }
            items.push(item);
        }
        check_rules(&items)?;
        Ok(items)
    }

    /// What the notes say in short, as far as there is room, and which of them are in it.
    fn in_short<'a>(&self, items: &'a [Item], target: u64) -> (String, Vec<&'a Item>) {
        let (mut text, mut parts) = (String::new(), Vec::new());
        for item in items {
            let short = item.summary.as_ref().unwrap_or(&item.content);
            let gap = if text.is_empty() { "" } else { "\n" };
            let longer = format!("{text}{gap}{short}");
            parts.push(item);
            let fits = self.counter.count(&longer) <= target
                && longer.len() <= crate::store::MAX_TEXT
                && references(&parts).len() <= crate::store::MAX_REFS;
            if fits {
                text = longer;
            } else {
                parts.pop();
            }
        }
        (text, parts)
    }
}

/// Everything that they are about, each once.
fn references(parts: &[&Item]) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    for source in parts.iter().flat_map(|item| &item.source_refs) {
        if !all.contains(source) {
            all.push(source.clone());
        }
    }
    all
}
