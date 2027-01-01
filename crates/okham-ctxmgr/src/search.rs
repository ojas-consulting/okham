//! Finding notes again: words in SQLite FTS5, and vectors if there are any (ST-CTX.3).
//!
//! The index is a file of its own, `index.db`. It has nothing that is not in the notes, so
//! whatever is wrong with it, it is thrown away and made again. It learns about new notes
//! when somebody searches, which costs less than one more write for every note.

use okham_core::ids::{MemoryId, TaskId};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::fmt::Debug;
use std::path::Path;

use crate::item::Tier;

/// The name of the index.
pub const FILE: &str = "index.db";
/// As many items as an answer has if nobody says how many.
pub const LIMIT: usize = 10;
/// The most words of a question that are looked for.
const MAX_WORDS: usize = 64;
/// A word of so many letters also finds the words that begin with it.
const SHORTEST: usize = 3;

/// Words that nearly every sentence has. A note that shares only these is no match.
const COMMON: [&str; 47] = [
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "did", "do", "does", "for", "from",
    "has", "have", "how", "i", "if", "in", "is", "it", "its", "my", "not", "of", "on", "or",
    "that", "the", "there", "this", "to", "was", "we", "were", "what", "when", "where", "which",
    "who", "why", "will", "with", "you", "your", "should",
];

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS idx.state (notes TEXT NOT NULL, done INTEGER NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS idx.words USING fts5(
    body, short, refs,
    content='', contentless_delete=1, tokenize='porter unicode61 remove_diacritics 2'
);
";

/// What somebody looks for.
#[derive(Debug, Clone)]
pub struct Ask<'a> {
    /// Words. The more of them an item has, and the rarer they are, the better it matches.
    pub query: &'a str,
    /// Only on these levels. Empty: on all of them.
    pub tiers: Vec<Tier>,
    /// Nothing that is more tainted.
    pub max_taint: Option<TaintLevel>,
    /// Also what no longer holds.
    pub stale: bool,
    /// Only of this task.
    pub task: Option<&'a TaskId>,
    /// At most so many.
    pub limit: usize,
}

impl<'a> Ask<'a> {
    /// Everything that holds, whatever its taint.
    pub fn new(query: &'a str) -> Self {
        Self {
            query,
            tiers: Vec::new(),
            max_taint: None,
            stale: false,
            task: None,
            limit: LIMIT,
        }
    }
}

/// Something that finds what means the same in other words. It is never needed: if it fails,
/// the words alone have to do.
pub trait Vectors: Debug + Send {
    /// Remember a text. The same id can come again after a restart.
    ///
    /// # Errors
    ///
    /// It comes again with the next search.
    fn add(&mut self, id: &MemoryId, text: &str) -> Result<(), String>;

    /// The nearest ones, the best first.
    ///
    /// # Errors
    ///
    /// Then only the words count.
    fn nearest(&self, query: &str, limit: usize) -> Result<Vec<MemoryId>, String>;
}

/// The question as FTS5 wants it: any of the words, each in quotes, so that nothing in it is
/// taken for an operator. What has signs in it, like a path, has to come as a whole.
pub(crate) fn expression(query: &str) -> Result<String, ErrorEnvelope> {
    let words = words(query)?.into_iter();
    // The beginning of a number is another number: port 80 is not 8080 and web1 not web12.
    let begins = |word: &str| {
        word.chars().count() >= SHORTEST && word.chars().last().is_some_and(char::is_alphabetic)
    };
    let quoted: Vec<_> = words
        .map(|word| match begins(&word) {
            // What has the word itself counts twice, so it comes first.
            true => format!("\"{word}\" OR \"{word}\"*"),
            false => format!("\"{word}\""),
        })
        .collect();
    Ok(quoted.join(" OR "))
}

/// The words of a question that say something.
pub(crate) fn words(query: &str) -> Result<Vec<String>, ErrorEnvelope> {
    let inside = |c: char| c.is_alphanumeric() || "/._-:@+~=%".contains(c);
    let words = query.split(|c: char| !inside(c));
    let sign = |c: char| !c.is_alphanumeric();
    let words = words.map(|word| word.trim_matches(sign).to_lowercase());
    let mut seen = HashSet::new();
    let words: Vec<_> = words
        .filter(|w| !w.is_empty() && seen.insert(w.clone()))
        .collect();
    if words.is_empty() {
        let hint = "Ask for words that the note could have, or for a path or package.";
        let message = "There is no word in the question.";
        let error = ErrorEnvelope::new("CTX_QUERY_EMPTY", Category::Validation, message, hint);
        return Err(error.exit(2));
    }
    let rare = |word: &&String| !COMMON.contains(&word.as_str());
    let mut rare: Vec<_> = words.iter().filter(rare).cloned().collect();
    if rare.is_empty() {
        rare = words;
    }
    rare.truncate(MAX_WORDS);
    Ok(rare)
}

/// Open the index next to the notes, or make it if there is none that belongs to them.
/// Gives back what was wrong with the old one.
pub(crate) fn attach(db: &Connection, dir: &Path) -> rusqlite::Result<Option<String>> {
    let file = dir.join(FILE);
    let there = file.exists();
    let wrong = match open(db, &file).and_then(|()| look(db)) {
        Ok(None) => return Ok(None),
        Ok(Some(why)) => why,
        Err(error) => error.to_string(),
    };
    make(db, dir)?;
    let any = "SELECT EXISTS (SELECT 1 FROM items)";
    let any: bool = db.query_row(any, [], |row| row.get(0))?;
    let wrong = if there {
        wrong
    } else {
        "it was not there".to_string()
    };
    Ok(any.then_some(wrong))
}

fn open(db: &Connection, file: &Path) -> rusqlite::Result<()> {
    crate::store::private(file)?;
    db.execute("ATTACH ? AS idx", [file.to_string_lossy()])?;
    db.execute_batch("PRAGMA idx.auto_vacuum = INCREMENTAL")?;
    db.query_row("PRAGMA idx.journal_mode = WAL", [], |_| Ok(()))?;
    // The last searches before a power cut may be missing in it. They are looked up again.
    db.execute_batch("PRAGMA idx.synchronous = NORMAL")?;
    db.execute_batch(SCHEMA)
}

/// What is wrong with the index.
fn look(db: &Connection) -> rusqlite::Result<Option<String>> {
    // This also looks into the list of words (SQLite 3.44).
    let whole = "PRAGMA idx.integrity_check(1)";
    let whole: String = db.query_row(whole, [], |row| row.get(0))?;
    if whole != "ok" {
        return Ok(Some(whole));
    }
    let same = "SELECT notes = (SELECT id FROM about) \
                AND done <= (SELECT coalesce(max(seq), 0) FROM items) FROM idx.state";
    let same = db
        .query_row(same, [], |row| row.get::<_, bool>(0))
        .optional()?;
    Ok((same != Some(true)).then(|| "it is of other notes".to_string()))
}

/// Throw the index away and make it again. Nothing is lost by that.
pub(crate) fn make(db: &Connection, dir: &Path) -> rusqlite::Result<()> {
    // It is not attached if it could not be opened at all.
    let _ = db.execute_batch("DETACH idx");
    for name in [
        FILE.to_string(),
        format!("{FILE}-wal"),
        format!("{FILE}-shm"),
    ] {
        // If it cannot be removed, opening it fails.
        let _ = std::fs::remove_file(dir.join(name));
    }
    open(db, &dir.join(FILE))?;
    db.execute("INSERT INTO idx.state SELECT id, 0 FROM about", [])?;
    catch_up(db)
}

/// Add what was written since the last time.
pub(crate) fn catch_up(db: &Connection) -> rusqlite::Result<()> {
    let newest = "SELECT coalesce(max(seq), 0) FROM items";
    let newest: i64 = db.query_row(newest, [], |row| row.get(0))?;
    let done: i64 = db.query_row("SELECT done FROM idx.state", [], |row| row.get(0))?;
    if newest == done {
        return Ok(());
    }
    let t = db.unchecked_transaction()?;
    t.execute(
        "INSERT INTO idx.words (rowid, body, short, refs) \
         SELECT seq, content, coalesce(summary, ''), source_refs FROM items \
         WHERE seq > ? AND seq <= ? ORDER BY seq",
        params![done, newest],
    )?;
    t.execute("UPDATE idx.state SET done = ?", [newest])?;
    t.commit()
}

#[cfg(test)]
mod tests {
    use super::{expression, MAX_WORDS};

    #[test]
    fn a_question_becomes_a_list_of_its_rare_words() {
        let of = |query: &str| expression(query).unwrap_or_default();
        assert_eq!(of("Where is nginx? NGINX!"), "\"nginx\" OR \"nginx\"*");
        assert_eq!(
            of("(/etc/hosts) \"web-1\"* x"),
            "\"etc/hosts\" OR \"etc/hosts\"* OR \"web-1\" OR \"x\""
        );
        assert_eq!(of("is it"), "\"is\" OR \"it\"");
        let many: Vec<_> = (0..1000).map(|number| number.to_string()).collect();
        assert_eq!(of(&many.join(" ")).split(" OR ").count(), MAX_WORDS);
    }
}
