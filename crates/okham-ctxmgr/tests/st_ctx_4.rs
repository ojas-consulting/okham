//! ST-CTX.4 — the memory stays within its part of the disk.
//!
//! - Synthetic note flood exceeding quota archives oldest stale/superseded items to `objstore`
//!   handles and reclaims DB pages.
//! - Fresh pinned notes survive archival intact.
//! - Search tombstones point to valid archive handles.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::{fact, objstored, Dir};
use okham_core::ids::MemoryId;
use okham_core::ipc::Json;
use okham_core::taint::TaintLevel;
use okham_ctxmgr::archive::default_quota;
use okham_ctxmgr::item::{Item, Tier};
use okham_ctxmgr::search::Ask;
use okham_ctxmgr::shelf::{Objstore, Shelf};
use okham_ctxmgr::store::Store;
use std::fs;

const ME: &str = "uid:1000";
const KIB: u64 = 1024;

fn on_disk(dir: &Dir) -> u64 {
    let files = fs::read_dir(&dir.path).unwrap().map(Result::unwrap);
    let ours = files.filter(|file| file.file_name().to_string_lossy().contains(".db"));
    ours.map(|file| file.metadata().unwrap().len()).sum()
}

/// A text of nearly 8,000 bytes.
fn long(number: u32) -> String {
    let words: Vec<_> = (0..1000).map(|word| format!("line{word}")).collect();
    format!("host{number} is down: {}", words.join(" "))
}

/// Notes that no longer hold, the first one first.
fn stale(store: &mut Store, numbers: std::ops::Range<u32>) -> Vec<Item> {
    let ids: Vec<_> = numbers
        .map(|number| {
            let mut note = fact(&long(number));
            note.source_refs = vec![format!("file:/etc/host{number}")];
            let id = store.put(ME, &note).unwrap().mem_id;
            store.invalidate(ME, &id, "it is up again").unwrap();
            id
        })
        .collect();
    ids.iter()
        .map(|id| store.original(ME, id).unwrap())
        .collect()
}

fn any(query: &str) -> Ask<'_> {
    Ask {
        stale: true,
        ..Ask::new(query)
    }
}

#[test]
fn what_no_longer_holds_goes_to_objstore_and_what_holds_stays() {
    let (dir, raw) = (Dir::new("ctx4"), Dir::new("ctx4-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    store.use_shelf(Box::new(Objstore::new(&socket)), 1200 * KIB);
    let mut kept = Vec::new();
    for number in 0..20 {
        let id = store
            .put(ME, &fact(&format!("this holds {number}")))
            .unwrap()
            .mem_id;
        kept.push(store.get(ME, &id).unwrap());
    }
    let old = stale(&mut store, 0..300);
    // Far more was written than there is room for, and nobody had to do anything.
    assert!(on_disk(&dir) <= 1200 * KIB, "{}", on_disk(&dir));
    for item in &kept {
        assert_eq!(&store.get(ME, &item.mem_id).unwrap(), item);
    }
    // The oldest went first, and the last ones are still there as they were.
    let tier = |store: &Store, item: &Item| store.get(ME, &item.mem_id).unwrap().tier;
    assert_eq!(tier(&store, &old[0]), Tier::Raw);
    assert_eq!(tier(&store, &old[299]), Tier::Notes);
    let first_kept = old
        .iter()
        .position(|item| tier(&store, item) == Tier::Notes)
        .unwrap();
    assert!(old[first_kept..]
        .iter()
        .all(|item| tier(&store, item) == Tier::Notes));

    // A tombstone is found by its first words and by what it was about, and leads to all of it.
    for item in [&old[0], &old[first_kept - 1]] {
        let number = item.source_refs[0].trim_start_matches("file:/etc/host");
        for query in [format!("host{number} down"), format!("/etc/host{number}")] {
            let found = store.search(ME, &any(&query)).unwrap();
            assert_eq!(found[0].mem_id, item.mem_id, "{query}");
            assert!(found[0].content.len() < 100 && !found[0].fresh);
            let handle = found[0].source_refs.last().unwrap();
            assert!(handle.starts_with("objstore://q/"));
        }
        assert_eq!(&store.original(ME, &item.mem_id).unwrap(), item);
        // Only for who it belongs to.
        let other = store.original("uid:1001", &item.mem_id).unwrap_err();
        assert_eq!(other.code, "CTX_NOT_FOUND");
    }
    assert!(store.search(ME, &Ask::new("host0")).unwrap().is_empty());
    let before = store.search(ME, &any("host7 is down")).unwrap();

    // An index that is made again finds the same.
    drop(store);
    fs::remove_file(dir.path.join("index.db")).unwrap();
    let mut store = Store::open(&dir.path).unwrap();
    assert_eq!(store.search(ME, &any("host7 is down")).unwrap(), before);
}

/// Gives the wrong row.
#[derive(Debug)]
struct Wrong(Objstore);

impl Shelf for Wrong {
    fn keep(
        &self,
        source: &str,
        owner: Option<&str>,
        taint: TaintLevel,
        rows: Vec<Json>,
    ) -> Result<String, String> {
        self.0.keep(source, owner, taint, rows)
    }

    fn pin(&self, handle: &str) -> Result<(), String> {
        self.0.pin(handle)
    }

    fn row(&self, handle: &str, place: u64) -> Result<Json, String> {
        self.0.row(handle, place + 1)
    }
}

#[test]
fn an_archive_does_not_expire() {
    let (dir, raw) = (Dir::new("ctx4"), Dir::new("ctx4-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    let old = stale(&mut store, 0..30);
    store.use_shelf(Box::new(Objstore::new(&socket)), 250 * KIB);
    let report = store.tidy().unwrap();
    assert!(report.archived > 0 && report.after < report.before);
    let handle = store
        .get(ME, &old[0].mem_id)
        .unwrap()
        .source_refs
        .pop()
        .unwrap();
    let id = handle.rsplit('/').next().unwrap();
    let meta = fs::read_to_string(raw.path.join(format!("handles/{id}.json"))).unwrap();
    assert!(meta.contains("\"pinned\":true"), "{meta}");
    // Not more went than had to.
    assert!(report.archived < 30, "{report:?}");
    // The second time there is nothing to do.
    assert_eq!(store.tidy().unwrap().archived, 0);
    // A tombstone does not go into an archive again when there are more notes. And what
    // still holds for a while does not go at all.
    let mut hour = fact("the build runs for an hour");
    hour.ttl_s = Some(3600);
    let hour = store.put(ME, &hour).unwrap().mem_id;
    stale(&mut store, 30..50);
    assert_eq!(store.original(ME, &old[0].mem_id).unwrap(), old[0]);
    let hour = store.get(ME, &hour).unwrap();
    assert!(hour.fresh && hour.tier == Tier::Notes);

    // What comes back has to be the note that was asked for.
    store.use_shelf(Box::new(Wrong(Objstore::new(&socket))), 1);
    let error = store.original(ME, &old[0].mem_id).unwrap_err();
    assert!(
        error.message.contains("not in its archive"),
        "{}",
        error.message
    );
}

/// If the originals cannot be kept anywhere else, they stay where they are.
#[test]
fn without_objstore_nothing_is_lost_and_a_full_memory_says_so() {
    let dir = Dir::new("ctx4");
    let mut store = Store::open(&dir.path).unwrap();
    let nowhere = Objstore::new(&dir.path.join("nobody.sock"));
    store.use_shelf(Box::new(nowhere), 500 * KIB);
    let mut written = Vec::new();
    let error = loop {
        match store.put(ME, &fact(&long(written.len() as u32))) {
            Ok(put) => written.push(put.mem_id),
            Err(error) => break error,
        }
        let last = written.last().unwrap();
        store.invalidate(ME, last, "gone").unwrap();
        assert!(written.len() < 5000);
    };
    assert_eq!(error.code, "CTX_FULL");
    assert!(error.message.contains("objstored"), "{}", error.message);
    for id in &written {
        assert_eq!(store.get(ME, id).unwrap().tier, Tier::Notes);
    }
    // Reading and saying that something is wrong still work.
    assert_eq!(store.search(ME, &any("host3")).unwrap().len(), 1);
}

#[test]
fn a_memory_that_is_full_of_what_holds_refuses_more() {
    let (dir, raw) = (Dir::new("ctx4"), Dir::new("ctx4-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    store.use_shelf(Box::new(Objstore::new(&socket)), 500 * KIB);
    let mut written: Vec<MemoryId> = Vec::new();
    let error = loop {
        match store.put(ME, &fact(&long(written.len() as u32))) {
            Ok(put) => written.push(put.mem_id),
            Err(error) => break error,
        }
        assert!(written.len() < 5000);
    };
    assert_eq!(error.code, "CTX_FULL");
    assert!(written.iter().all(|id| store.get(ME, id).unwrap().fresh));
    // Whoever says what no longer holds has room again.
    for id in &written[..20] {
        store.invalidate(ME, id, "gone").unwrap();
    }
    store.put(ME, &fact(&long(9999))).unwrap();
}

#[test]
fn a_tombstone_keeps_its_taint() {
    let (dir, raw) = (Dir::new("ctx4"), Dir::new("ctx4-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    let mut ids = Vec::new();
    for number in 0..30 {
        let mut page = fact(&long(number));
        page.source_refs = vec!["https://example.invalid/x".into()];
        ids.push(store.put(ME, &page).unwrap().mem_id);
        store.invalidate(ME, ids.last().unwrap(), "gone").unwrap();
    }
    store.use_shelf(Box::new(Objstore::new(&socket)), 250 * KIB);
    store.tidy().unwrap();
    assert_eq!(store.get(ME, &ids[1]).unwrap().tier, Tier::Raw);
    let inside = Ask {
        max_taint: Some(TaintLevel::AgentInternal),
        ..any("host1")
    };
    assert!(store.search(ME, &inside).unwrap().is_empty());
    let found = store.search(ME, &any("host1")).unwrap();
    assert_eq!(found[0].taint.level(), TaintLevel::External);
    assert_eq!(found[0].stale_why.as_deref(), Some("gone"));
}

#[test]
fn without_a_number_it_is_a_twentieth_of_the_disk_and_at_most_4_gib() {
    let dir = Dir::new("ctx4");
    let disk = rustix::fs::statvfs(&dir.path).unwrap();
    let twentieth = disk.f_blocks * disk.f_frsize / 20;
    assert_eq!(default_quota(&dir.path).unwrap(), twentieth.min(4 << 30));
}

/// Short notes are not much longer than their tombstones, so these have to go one day, too.
#[test]
fn old_tombstones_go_before_a_new_note_is_refused_and_their_originals_stay() {
    let (dir, raw) = (Dir::new("ctx4"), Dir::new("ctx4-raw"));
    let socket = objstored(&raw.path);
    let mut store = Store::open(&dir.path).unwrap();
    store.use_shelf(Box::new(Objstore::new(&socket)), 400 * KIB);
    let kept = store.put(ME, &fact("this holds")).unwrap().mem_id;
    let mut ids = Vec::new();
    for number in 0..1500 {
        let note = fact(&format!("host{number} is down: {}", "why ".repeat(100)));
        ids.push(store.put(ME, &note).unwrap().mem_id);
        store
            .invalidate(ME, &ids[number], "it is up again")
            .unwrap();
    }
    assert!(store.get(ME, &kept).unwrap().fresh);
    assert_eq!(store.get(ME, &ids[0]).unwrap_err().code, "CTX_NOT_FOUND");
    assert!(store.search(ME, &any("host0")).unwrap().is_empty());
    // The first one that is still there leads to its original.
    let first = ids.iter().find(|id| store.get(ME, id).is_ok()).unwrap();
    let original = store.original(ME, first).unwrap();
    assert!(original.content.ends_with("why why "));
    // Nothing is deleted: the archive of the first one is there and stays.
    let handles = fs::read_dir(raw.path.join("handles"))
        .unwrap()
        .map(Result::unwrap);
    let metas = handles.filter(|file| file.path().extension().unwrap() == "json");
    let metas: Vec<_> = metas
        .map(|file| fs::read_to_string(file.path()).unwrap())
        .collect();
    assert!(metas.len() > 1 && metas.iter().all(|meta| meta.contains("\"pinned\":true")));
}
