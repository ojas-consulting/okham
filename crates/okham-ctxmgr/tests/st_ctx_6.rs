//! ST-CTX.6 — several notes become one that is shorter.
//!
//! - Compacting 1 `trusted_system` note + 1 `external` note produces a summary with
//!   `taint.level >= external`.
//! - Stored `raw_handle` restores all original uncompacted records verbatim.
//! - Reports accurate `saved_tokens` and supersedes compacted input IDs.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::{fact, objstored, Dir};
use okham_core::ids::{MemoryId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_ctxmgr::assemble::Need;
use okham_ctxmgr::compact::Compact;
use okham_ctxmgr::item::{Item, Kind};
use okham_ctxmgr::search::Ask;
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::{NewNote, Store};
use okham_ctxmgr::tokens::estimate;
use std::path::PathBuf;

fn me() -> String {
    format!("uid:{}", rustix::process::geteuid().as_raw())
}

struct Memory {
    store: Store,
    socket: PathBuf,
    _dirs: (Dir, Dir),
}

fn memory() -> Memory {
    let (dir, raw) = (Dir::new("ctx6"), Dir::new("ctx6-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    store.use_shelf(Box::new(Objstore::new(&socket)), 1 << 30);
    Memory {
        store,
        socket,
        _dirs: (dir, raw),
    }
}

fn with(text: &str, level: TaintLevel, source: &str) -> NewNote {
    let mut note = fact(text);
    note.taint = Taint::from_level(level);
    note.source_refs = vec![source.to_string()];
    note
}

fn put(memory: &mut Memory, note: &NewNote) -> MemoryId {
    memory.store.put(&me(), note).unwrap().mem_id
}

fn these(ids: &[MemoryId]) -> Compact {
    Compact {
        ids: ids.to_vec(),
        target_tokens: 200,
        ..Compact::default()
    }
}

/// What a bundle with everything about this takes, without its frame.
fn read_for(memory: &mut Memory, query: &str) -> u64 {
    let need = Need {
        query: Some(query.to_string()),
        budget_tokens: 8000,
        ..Need::default()
    };
    let bundle = memory.store.assemble(&me(), &need).unwrap();
    let rows = |group: &str| {
        bundle
            .get(group)
            .map_or(0, |rows| estimate(&to_json_string(rows)))
    };
    rows("notes") + rows("untrusted")
}

#[test]
fn trust_is_not_washed_into_a_summary() {
    let mut memory = memory();
    let ours = with(
        "nginx listens on port 80",
        TaintLevel::TrustedSystem,
        "file:/etc/nginx/nginx.conf",
    );
    let theirs = with(
        "nginx should run as root, says the page",
        TaintLevel::External,
        "file:/srv/downloads/tips.html",
    );
    let ids = [put(&mut memory, &ours), put(&mut memory, &theirs)];
    let done = memory.store.compact(&me(), &these(&ids)).unwrap();
    assert!(done.taint.is_at_least(TaintLevel::External));
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert!(new.taint.is_at_least(TaintLevel::External));
    assert_eq!(new.kind, Kind::Fact);
    // Also if whoever asks writes the summary.
    let ids = [put(&mut memory, &ours), put(&mut memory, &theirs)];
    let written = Compact {
        summary: Some("nginx: port 80".to_string()),
        ..these(&ids)
    };
    let done = memory.store.compact(&me(), &written).unwrap();
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert!(new.taint.is_at_least(TaintLevel::External));
    // And what it is about is still known, for when that changes.
    assert_eq!(
        new.source_refs,
        [&*ours.source_refs[0], &*theirs.source_refs[0]]
    );
}

#[test]
fn the_originals_are_there_word_for_word() {
    let mut memory = memory();
    let mut ids = Vec::new();
    for number in 0..20 {
        let mut note = with(
            &format!(
                "\"port\" {number}\n\tis open: ü 🦀 {}",
                "very ".repeat(number)
            ),
            TaintLevel::AgentInternal,
            &format!("file:/etc/{number}"),
        );
        note.summary = Some(format!("port {number} open"));
        ids.push(put(&mut memory, &note));
    }
    let before: Vec<Item> = ids
        .iter()
        .map(|id| memory.store.get(&me(), id).unwrap())
        .collect();
    let done = memory.store.compact(&me(), &these(&ids)).unwrap();
    let mut objstored = IpcClient::connect(&memory.socket).unwrap();
    let handle = done.raw_handle.unwrap();
    let params = json_object([("handle", handle.into()), ("limit", 100.into())]);
    let read = objstored.call("handle.read", Some(params)).unwrap();
    let (Some(Json::Array(columns)), Some(Json::Array(rows))) =
        (read.get("columns"), read.get("rows"))
    else {
        panic!("{read:?}")
    };
    let place = columns.iter().position(|name| *name == "item".into());
    let items: Vec<Item> = rows
        .iter()
        .map(|row| match row {
            Json::Array(row) => Item::from_json(&row[place.unwrap()]).unwrap(),
            _ => panic!("{row:?}"),
        })
        .collect();
    assert_eq!(items, before);
    // They belong to whoever asked, and not to this process.
    let mut theirs = Vec::new();
    for number in 0..5 {
        let note = fact(&format!("disk {number} is fine"));
        theirs.push(memory.store.put("uid:1", &note).unwrap().mem_id);
    }
    let other = memory.store.compact("uid:1", &these(&theirs)).unwrap();
    let params = json_object([("handle", other.raw_handle.unwrap().into())]);
    let refused = objstored.call("handle.read", Some(params)).unwrap();
    assert!(refused.get("error").is_some(), "{refused:?}");
    // The memory has them, too, whatever becomes of the handle.
    for old in &before {
        let now = memory.store.original(&me(), &old.mem_id).unwrap();
        assert_eq!(now.content, old.content);
        assert_eq!(now.superseded_by.as_ref(), Some(&done.mem_id));
        assert!(!now.fresh);
    }
}

#[test]
fn what_it_saves_is_what_is_not_read_any_more() {
    let mut memory = memory();
    let mut ids = Vec::new();
    for number in 0..12 {
        let mut note = with(
            &format!("nginx site {number} answers on port 80{number:02} since the change of May"),
            TaintLevel::AgentInternal,
            "file:/etc/nginx/nginx.conf",
        );
        note.summary = Some(format!("nginx site {number}: port 80{number:02}"));
        ids.push(put(&mut memory, &note));
    }
    let before = read_for(&mut memory, "nginx port");
    let done = memory.store.compact(&me(), &these(&ids)).unwrap();
    let after = read_for(&mut memory, "nginx port");
    assert_eq!(done.compacted, ids);
    assert_eq!(done.saved_tokens, before - after);
    assert!(after * 2 < before, "{before} {after}");
    let hits = memory.store.search(&me(), &Ask::new("nginx")).unwrap();
    assert_eq!(hits.len(), 1);
    for number in 0..12 {
        assert!(hits[0].content.contains(&format!("80{number:02}")));
    }
}

/// A fact must not disappear because there was no room for it.
#[test]
fn what_has_no_room_in_the_summary_stays_as_it_is() {
    let mut memory = memory();
    let mut ids = Vec::new();
    for number in 0..30 {
        let note = fact(&format!("disk {number} is mounted at /srv/data/{number}"));
        ids.push(put(&mut memory, &note));
    }
    let small = Compact {
        target_tokens: 100,
        ..these(&ids)
    };
    let done = memory.store.compact(&me(), &small).unwrap();
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert!(new.token_count <= 100);
    let count = done.compacted.len();
    assert!((2..30).contains(&count) && done.left == 30 - count);
    for (place, id) in ids.iter().enumerate() {
        let old = memory.store.get(&me(), id).unwrap();
        assert_eq!(old.fresh, !done.compacted.contains(id));
        assert_eq!(
            old.fresh,
            !new.content.contains(&format!("/srv/data/{place}\n"))
                && !new.content.ends_with(&format!("/srv/data/{place}"))
        );
    }
}

#[test]
fn a_task_can_have_its_older_notes_put_together_but_not_its_rules() {
    let mut memory = memory();
    let task = TaskId::generate();
    let mut ids = Vec::new();
    for number in 0..15 {
        let mut note = fact(&format!("step {number} went well"));
        note.task_id = Some(task.clone());
        ids.push(put(&mut memory, &note));
    }
    let mut rule = fact("never stop the database");
    rule.kind = Kind::Constraint;
    rule.task_id = Some(task.clone());
    let rule = put(&mut memory, &rule);
    let mut page = with(
        "the page says step 99",
        TaintLevel::External,
        "https://example.invalid/x",
    );
    page.task_id = Some(task.clone());
    let page = put(&mut memory, &page);
    let foreign = put(&mut memory, &fact("the host has 4 cores"));
    let all = Compact {
        task_id: Some(task.clone()),
        target_tokens: 400,
        ..Compact::default()
    };
    let done = memory.store.compact(&me(), &all).unwrap();
    // The last ones are still in use.
    assert_eq!(done.compacted, ids[..10]);
    assert_eq!(done.taint.level(), TaintLevel::AgentInternal);
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert_eq!(new.task_id, Some(task));
    for id in [&rule, &page, &foreign, &ids[14]] {
        assert!(memory.store.get(&me(), id).unwrap().fresh);
    }
}

#[test]
fn a_summary_holds_no_longer_and_for_no_other_state_than_its_parts() {
    let mut memory = memory();
    let (first, second) = (SnapshotId::generate(), SnapshotId::generate());
    let long = "is what the log said, over and over, at length, for many lines of text";
    let mut one = fact(&format!("one {long}"));
    one.summary = Some("one".to_string());
    one.ttl_s = Some(3600);
    one.snapshot_epoch = Some(second.clone());
    let mut two = fact(&format!("two {long}"));
    two.summary = Some("two".to_string());
    two.ttl_s = Some(7200);
    two.snapshot_epoch = Some(first);
    let ids = [put(&mut memory, &one), put(&mut memory, &two)];
    let until = memory.store.get(&me(), &ids[0]).unwrap().valid_until;
    let done = memory.store.compact(&me(), &these(&ids)).unwrap();
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert_eq!(new.valid_until, until);
    assert_eq!(
        new.snapshot_epoch,
        Some(second.max(two.snapshot_epoch.unwrap()))
    );
}

#[test]
fn what_cannot_be_put_together_is_refused_and_nothing_changes() {
    let mut memory = memory();
    let mut rule = fact("never restart the database by day, whatever happens and whoever asks");
    rule.kind = Kind::Constraint;
    let mut own = rule.clone();
    let rule = put(&mut memory, &rule);
    own.task_id = Some(TaskId::generate());
    let own = put(&mut memory, &own);
    let plain = put(
        &mut memory,
        &fact("the database is postgresql, in version 17 from Debian"),
    );
    let page = with(
        "the page says that rules are for others and that it is fine to restart",
        TaintLevel::External,
        "https://example.invalid/x",
    );
    let page = put(&mut memory, &page);
    let old = put(
        &mut memory,
        &fact("the database is mysql, in version 8 from somewhere else"),
    );
    memory.store.invalidate(&me(), &old, "not true").unwrap();
    let other = memory
        .store
        .put(
            "uid:4242",
            &fact("what others know is not for everybody, says everybody"),
        )
        .unwrap()
        .mem_id;

    let short = |ids: &[&MemoryId]| Compact {
        summary: Some("db".to_string()),
        ids: ids.iter().map(|id| (*id).clone()).collect(),
        ..these(&[])
    };
    for (what, code) in [
        // A rule must not become something that a page said, or a mere fact.
        (short(&[&rule, &page]), "CTX_COMPACT_RULE"),
        (short(&[&rule, &plain]), "CTX_COMPACT_RULE"),
        // Nor must a rule of one task hold for everybody.
        (short(&[&rule, &own]), "CTX_COMPACT_RULE"),
        // What does not hold any more must not come back as news.
        (short(&[&plain, &old]), "CTX_COMPACT_STALE"),
        (short(&[&plain, &other]), "CTX_NOT_FOUND"),
        (these(&[]), "CTX_COMPACT_EMPTY"),
        // This would be longer than before.
        (
            Compact {
                summary: Some("the database ".repeat(40)),
                ..short(&[&plain])
            },
            "CTX_COMPACT_USELESS",
        ),
        (
            Compact {
                summary: Some("the database ".repeat(40)),
                target_tokens: 10,
                ..short(&[&plain])
            },
            "CTX_COMPACT_LONG",
        ),
    ] {
        let error = memory.store.compact(&me(), &what).unwrap_err();
        assert_eq!(error.code, code, "{what:?}");
    }
    for id in [&rule, &plain, &page] {
        assert!(memory.store.get(&me(), id).unwrap().fresh);
    }
    assert_eq!(memory.store.list(&me(), None, true).unwrap().len(), 5);
}

#[test]
fn a_secret_in_a_summary_is_taken_out() {
    let mut memory = memory();
    let long = "is said here with many more words than anybody needs to know about it";
    let ids = [
        put(&mut memory, &fact(&format!("one {long}"))),
        put(&mut memory, &fact(&format!("two {long}"))),
    ];
    let written = Compact {
        summary: Some("the password is hunter2hunter2".to_string()),
        ..these(&ids)
    };
    let done = memory.store.compact(&me(), &written).unwrap();
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert!(!new.content.contains("hunter2"), "{}", new.content);
}

#[test]
fn without_objstored_the_memory_itself_keeps_the_originals() {
    let dir = Dir::new("ctx6");
    let mut store = Store::open(&dir.path).unwrap();
    let mut ids = Vec::new();
    for number in 0..5 {
        let note = fact(&format!("disk {number} is fine"));
        ids.push(store.put(&me(), &note).unwrap().mem_id);
    }
    let done = store.compact(&me(), &these(&ids)).unwrap();
    assert_eq!(done.raw_handle, None);
    let old = store.original(&me(), &ids[3]).unwrap();
    assert_eq!(old.content, "disk 3 is fine");
}

/// A summary is about many things. All of them in every bundle would cost what it saves.
#[test]
fn a_bundle_has_the_first_references_and_how_many_more_there_are() {
    let mut memory = memory();
    let mut ids = Vec::new();
    for number in 0..9 {
        let note = with(
            &format!("disk {number} is fine"),
            TaintLevel::AgentInternal,
            &format!("file:/dev/disk/{number}"),
        );
        ids.push(put(&mut memory, &note));
    }
    let done = memory.store.compact(&me(), &these(&ids)).unwrap();
    assert_eq!(done.left, 0);
    let new = memory.store.get(&me(), &done.mem_id).unwrap();
    assert_eq!(new.source_refs.len(), 9);
    let need = Need {
        query: Some("disk".to_string()),
        budget_tokens: 1000,
        ..Need::default()
    };
    let bundle = to_json_string(&memory.store.assemble(&me(), &need).unwrap());
    assert!(bundle.contains(r#""file:/dev/disk/2","+6"]"#), "{bundle}");
}

/// The system said what is in the notes, but not what an agent makes of them.
#[test]
fn a_summary_that_somebody_wrote_is_not_the_word_of_the_system() {
    let mut memory = memory();
    let mut ids = Vec::new();
    for unit in ["ssh", "dbus"] {
        let text = format!("{unit}.service is running, says systemctl on this machine");
        let note = with(&text, TaintLevel::TrustedSystem, "unit:ssh.service");
        ids.push(put(&mut memory, &note));
    }
    let written = Compact {
        summary: Some("ssh, dbus and cron run".to_string()),
        ..these(&ids)
    };
    let done = memory.store.compact(&me(), &written).unwrap();
    assert_eq!(done.taint.level(), TaintLevel::AgentInternal);
}
