//! ST-CTX.3 — finding notes again.
//!
//! - Lexical search returns BM25-ranked matches honoring `max_taint` and excluding stale
//!   entries by default.
//! - Deleting the FTS5 index file and running startup rebuild restores 100% search parity.
//! - Corrupt index triggers `integrity_check` failure recovery automatically.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::{fact, Dir};
use okham_core::ids::{MemoryId, TaskId};
use okham_core::taint::{Taint, TaintLabel, TaintLevel};
use okham_ctxmgr::item::Tier;
use okham_ctxmgr::search::{Ask, Vectors};
use okham_ctxmgr::store::Store;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

const ME: &str = "uid:1000";

const TEXTS: [&str; 8] = [
    "nginx listens on port 80",
    "nginx nginx nginx is configured in /etc/nginx/nginx.conf",
    "postgresql listens on port 5432 and keeps its data in /srv/pg",
    "the backup runs every night at 3 and writes to /srv/backup",
    "the build of the kernel needs 20 GB of space",
    "users are kept in LDAP, not in /etc/passwd",
    "the certificate of the web server ends in march",
    "le café est à côté du serveur",
];

fn filled(dir: &Path) -> Store {
    let mut store = Store::open(dir).unwrap();
    for text in TEXTS {
        store.put(ME, &fact(text)).unwrap();
    }
    store
}

fn texts(store: &mut Store, query: &str) -> Vec<String> {
    let hits = store.search(ME, &Ask::new(query)).unwrap();
    hits.into_iter().map(|item| item.content).collect()
}

#[test]
fn the_best_match_comes_first_and_what_has_nothing_to_do_with_it_does_not_come() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let found = texts(&mut store, "On which port does postgresql listen?");
    assert_eq!(found[0], TEXTS[2]);
    // The other one with a port is less of a match. Those that only share "the" are none.
    assert_eq!(found, [TEXTS[2], TEXTS[0]]);
    assert_eq!(
        texts(&mut store, "what is the port 80 for"),
        [TEXTS[0], TEXTS[2]]
    );
    assert_eq!(texts(&mut store, "/etc/nginx/nginx.conf"), [TEXTS[1]]);
    assert_eq!(texts(&mut store, "backups")[0], TEXTS[3]);
    assert_eq!(texts(&mut store, "CAFE"), [TEXTS[7]]);
    assert!(texts(&mut store, "kubernetes").is_empty());
}

#[test]
fn a_note_is_found_by_what_it_is_about_and_by_its_summary() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let mut note = fact("it was changed by hand");
    note.source_refs = vec!["file:/etc/ssh/sshd_config".into()];
    note.summary = Some("manual intervention".into());
    store.put(ME, &note).unwrap();
    assert_eq!(texts(&mut store, "sshd_config"), [&*note.text]);
    assert_eq!(texts(&mut store, "intervention"), [&*note.text]);
}

#[test]
fn a_word_finds_what_begins_with_it_after_what_has_the_word_itself() {
    let dir = Dir::new("ctx3");
    let mut store = Store::open(&dir.path).unwrap();
    let texts_of = [
        "sshd listens on port 22",
        "ssh keys are on the server",
        "the configuration is read at the start",
        "port 80 is for the web server",
    ];
    for text in texts_of {
        store.put(ME, &fact(text)).unwrap();
    }
    for number in 0..20 {
        let text = format!("disk{number} has room for what comes next year");
        store.put(ME, &fact(&text)).unwrap();
    }
    assert_eq!(texts(&mut store, "ssh"), [texts_of[1], texts_of[0]]);
    // With another word in common it is the better one.
    assert_eq!(texts(&mut store, "ssh port")[0], texts_of[0]);
    assert_eq!(texts(&mut store, "config"), [texts_of[2]]);
    // One or two letters are the beginning of too much, and an end is no beginning.
    assert!(texts(&mut store, "ss").is_empty());
    assert!(texts(&mut store, "guration").is_empty());
    // The beginning of a number is another number.
    assert_eq!(texts(&mut store, "disk1").len(), 1);
}

/// The words of a question are words, and not the language of the index.
#[test]
fn any_text_can_be_a_question() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    for query in [
        "nginx AND",
        "\"nginx",
        "NEAR(nginx",
        "content : nginx",
        "nginx* ^ - + (",
        "nginx'; DROP TABLE items; --",
    ] {
        assert!(
            texts(&mut store, query).contains(&TEXTS[0].to_string()),
            "{query}"
        );
    }
    // Only words without meaning are still a question.
    assert!(!texts(&mut store, "the").is_empty());
    for query in ["", "  ", "?!", "\0"] {
        let error = store.search(ME, &Ask::new(query)).unwrap_err();
        assert_eq!(error.code, "CTX_QUERY_EMPTY", "{query:?}");
    }
    assert!(texts(&mut store, &"word ".repeat(20_000)).is_empty());
}

#[test]
fn stale_tainted_and_foreign_notes_are_left_out() {
    let dir = Dir::new("ctx3");
    let mut store = Store::open(&dir.path).unwrap();
    let old = store.put(ME, &fact("the port was 81")).unwrap().mem_id;
    store.invalidate(ME, &old, "changed").unwrap();
    let past = store.put(ME, &fact("the port was 80")).unwrap().mem_id;
    let other = rusqlite::Connection::open(dir.path.join("ctx.db")).unwrap();
    let sql = "UPDATE items SET valid_until = '2020-01-01T00:00:00Z' WHERE mem_id = ?";
    other.execute(sql, [past.as_str()]).unwrap();
    let mut page = fact("a page says the port is 82");
    page.taint = Taint::from_level(TaintLevel::External);
    store.put(ME, &page).unwrap();
    // Text from outside that somebody gave a better level is still text from outside.
    let mut sly = fact("somebody says the port is 83");
    sly.taint = Taint::trusted_system().with_label(TaintLabel::UntrustedText);
    store.put(ME, &sly).unwrap();
    let mut task = fact("the port of a task is 84");
    task.task_id = Some(TaskId::generate());
    store.put(ME, &task).unwrap();
    store.put("uid:0", &fact("the port of root is 85")).unwrap();

    let mut find = |ask: Ask<'_>| -> Vec<String> {
        let hits = store.search(ME, &ask).unwrap();
        let mut last: Vec<_> = hits
            .iter()
            .map(|i| i.content[i.content.len() - 2..].to_string())
            .collect();
        last.sort();
        last
    };
    let ask = || Ask::new("port");
    assert_eq!(find(ask()), ["82", "83", "84"]);
    assert_eq!(
        find(Ask {
            stale: true,
            ..ask()
        }),
        ["80", "81", "82", "83", "84"]
    );
    let inside = Some(TaintLevel::AgentInternal);
    assert_eq!(
        find(Ask {
            max_taint: inside,
            ..ask()
        }),
        ["84"]
    );
    let trusted = Some(TaintLevel::TrustedSystem);
    assert!(find(Ask {
        max_taint: trusted,
        ..ask()
    })
    .is_empty());
    assert_eq!(
        find(Ask {
            task: task.task_id.as_ref(),
            ..ask()
        }),
        ["84"]
    );
    assert_eq!(find(Ask { limit: 1, ..ask() }).len(), 1);
}

#[test]
fn a_search_can_be_for_one_level_only() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let id = store
        .put(ME, &fact("the log of nginx says all is well"))
        .unwrap()
        .mem_id;
    store.move_to(ME, &id, Tier::Index).unwrap();
    assert_eq!(store.get(ME, &id).unwrap().tier, Tier::Index);
    let mut count = |tiers: &[Tier]| {
        let ask = Ask {
            tiers: tiers.to_vec(),
            ..Ask::new("nginx")
        };
        store.search(ME, &ask).unwrap().len()
    };
    assert_eq!(
        (count(&[Tier::Index]), count(&[Tier::Notes]), count(&[])),
        (1, 2, 3)
    );
    // What is in the window is not kept, and the raw level needs an original.
    assert_eq!(
        store.move_to(ME, &id, Tier::Window).unwrap_err().code,
        "CTX_TIER_INVALID"
    );
    assert_eq!(
        store.move_to(ME, &id, Tier::Raw).unwrap_err().code,
        "CTX_TIER_INVALID"
    );
    let other = store.move_to("uid:0", &id, Tier::Notes).unwrap_err();
    assert_eq!(other.code, "CTX_NOT_FOUND");
}

fn all_answers(store: &mut Store) -> Vec<Vec<String>> {
    let queries = [
        "nginx",
        "port",
        "listens",
        "the server",
        "/srv",
        "march",
        "cafe",
        "space",
    ];
    queries
        .into_iter()
        .map(|query| texts(store, query))
        .collect()
}

#[test]
fn an_index_that_is_gone_is_made_again_and_answers_the_same() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let before = all_answers(&mut store);
    assert!(before.iter().all(|answer| !answer.is_empty()));
    drop(store);
    for name in ["index.db", "index.db-wal", "index.db-shm"] {
        let _ = fs::remove_file(dir.path.join(name));
    }
    let mut store = Store::open(&dir.path).unwrap();
    assert_eq!(all_answers(&mut store), before);
}

#[test]
fn a_damaged_index_is_made_again() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let before = all_answers(&mut store);
    drop(store);
    let file = dir.path.join("index.db");
    let good = fs::read(&file).unwrap();
    let mut holes = good.clone();
    for byte in holes.iter_mut().skip(4096).step_by(7) {
        *byte ^= 0x5a;
    }
    let half = good[..good.len() / 2].to_vec();
    for bad in [holes, half, b"no database at all".repeat(500), Vec::new()] {
        fs::write(&file, &bad).unwrap();
        let mut store = Store::open(&dir.path).unwrap();
        assert_eq!(all_answers(&mut store), before);
        assert!(store.rebuilt().is_some());
    }
    // And one that is well is left as it is.
    assert!(Store::open(&dir.path).unwrap().rebuilt().is_none());
}

/// The notes can go back to an older state without the index: a backup, for example.
#[test]
fn an_index_of_other_notes_is_noticed() {
    let (one, two) = (Dir::new("ctx3"), Dir::new("ctx3"));
    let before = all_answers(&mut filled(&one.path));
    let mut other = Store::open(&two.path).unwrap();
    for number in 0..5 {
        other
            .put(ME, &fact(&format!("nginx number {number}")))
            .unwrap();
    }
    texts(&mut other, "nginx");
    drop(other);
    fs::copy(two.path.join("index.db"), one.path.join("index.db")).unwrap();
    let mut store = Store::open(&one.path).unwrap();
    assert_eq!(all_answers(&mut store), before);
}

#[test]
fn notes_that_went_back_to_an_older_state_get_an_index_of_that_state() {
    let dir = Dir::new("ctx3");
    let before = all_answers(&mut filled(&dir.path));
    let old = fs::read(dir.path.join("ctx.db")).unwrap();
    let mut store = Store::open(&dir.path).unwrap();
    store.put(ME, &fact("nginx is gone")).unwrap();
    assert_ne!(all_answers(&mut store), before);
    drop(store);
    fs::write(dir.path.join("ctx.db"), old).unwrap();
    let mut store = Store::open(&dir.path).unwrap();
    assert_eq!(all_answers(&mut store), before);
    store.put(ME, &fact("nginx came back")).unwrap();
    assert!(texts(&mut store, "nginx").contains(&"nginx came back".to_string()));
    // It has the number that the other one had.
    assert!(texts(&mut store, "gone").is_empty());
}

/// The pages of the file are fine, but what they say is not.
#[test]
fn an_index_that_breaks_while_it_is_used_is_made_again() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let before = all_answers(&mut store);
    let damage = || {
        let other = rusqlite::Connection::open(dir.path.join("index.db")).unwrap();
        other
            .execute("DELETE FROM words_data WHERE id > 10", [])
            .unwrap();
    };
    damage();
    assert_eq!(all_answers(&mut store), before);
    assert!(store.rebuilt().is_some());
    drop(store);
    damage();
    let mut store = Store::open(&dir.path).unwrap();
    assert!(store.rebuilt().is_some());
    assert_eq!(all_answers(&mut store), before);
}

/// Finds everything that has the first letter of the question.
#[derive(Clone, Debug, Default)]
struct Letters {
    known: Arc<Mutex<Vec<(MemoryId, String)>>>,
    broken: bool,
}

impl Vectors for Letters {
    fn add(&mut self, id: &MemoryId, text: &str) -> Result<(), String> {
        self.known
            .lock()
            .unwrap()
            .push((id.clone(), text.to_string()));
        Ok(())
    }

    fn nearest(&self, query: &str, limit: usize) -> Result<Vec<MemoryId>, String> {
        if self.broken {
            return Err("the model is not there".to_string());
        }
        let known = self.known.lock().unwrap();
        let near = known
            .iter()
            .filter(|(_, text)| text.starts_with(&query[..1]));
        Ok(near.map(|(id, _)| id.clone()).take(limit).collect())
    }
}

#[test]
fn vectors_can_add_what_the_words_do_not_find_and_are_never_needed() {
    let dir = Dir::new("ctx3");
    let mut store = filled(&dir.path);
    let letters = Letters::default();
    store.use_vectors(Box::new(letters.clone())).unwrap();
    // It gets to know what was there before, and what comes later.
    let mut secret = fact("unrelated but from outside");
    secret.taint = Taint::from_level(TaintLevel::External);
    store.put(ME, &secret).unwrap();
    assert_eq!(texts(&mut store, "utilisateurs"), [TEXTS[5], &*secret.text]);
    assert_eq!(letters.known.lock().unwrap().len(), 9);
    // The same rules hold for what it finds.
    let ask = Ask {
        max_taint: Some(TaintLevel::AgentInternal),
        ..Ask::new("utilisateurs")
    };
    assert_eq!(store.search(ME, &ask).unwrap().len(), 1);
    assert!(store
        .search("uid:0", &Ask::new("utilisateurs"))
        .unwrap()
        .is_empty());
    // What both find comes before what one finds.
    assert_eq!(texts(&mut store, "port nginx")[..2], [TEXTS[2], TEXTS[0]]);

    let broken = Letters {
        broken: true,
        ..Letters::default()
    };
    store.use_vectors(Box::new(broken)).unwrap();
    assert_eq!(texts(&mut store, "postgresql"), [TEXTS[2]]);
}
