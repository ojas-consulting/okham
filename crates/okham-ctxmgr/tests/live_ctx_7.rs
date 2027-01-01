//! Notes on a real machine that changes: `live_ctx_7 --ignored serve` answers at
//! `/run/okham/ctxmgr/ctxmgr.sock`, with the directory in `NOTES`, until it is stopped. Not a
//! part of any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::{MemoryId, SnapshotId};
use okham_core::ipc::{json_object, IpcServer, Json, Router};
use okham_ctxmgr::assemble::Need;
use okham_ctxmgr::compact::Compact;
use okham_ctxmgr::outdated::Undone;
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::Store;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const ME: &str = "uid:0";

#[test]
#[ignore = "for a test machine"]
fn serve() {
    let dir = std::env::var_os("NOTES").expect("NOTES");
    let socket = Path::new("/run/okham/objstore/objstore.sock");
    let mut store = Store::open(dir.as_ref()).unwrap();
    store.use_shelf(Box::new(Objstore::new(socket)), 1 << 30);
    store.follow(Box::new(Objstore::new(socket)), Path::new("/var/lib/dpkg"));
    let store = Arc::new(Mutex::new(store));
    let mut router = Router::new();
    let text = |json: &Json, name: &str| json.get(name).and_then(Json::as_str).map(str::to_string);

    let notes = Arc::clone(&store);
    router.register("put", move |_, params| {
        let mut note = fact(&text(params, "text").unwrap());
        note.source_refs = text(params, "about").into_iter().collect();
        let epoch = text(params, "epoch");
        note.snapshot_epoch = epoch.map(|id| SnapshotId::parse(&id).unwrap());
        let start = Instant::now();
        let put = notes.lock().unwrap().put(ME, &note).unwrap();
        let time = start.elapsed().as_micros() as i64;
        Ok(json_object([
            ("id", put.mem_id.as_str().into()),
            ("us", time.into()),
        ]))
    });
    let notes = Arc::clone(&store);
    router.register("ask", move |_, params| {
        let need = Need {
            query: text(params, "query"),
            budget_tokens: 8000,
            ..Need::default()
        };
        let start = Instant::now();
        let bundle = notes.lock().unwrap().assemble(ME, &need).unwrap();
        let time = start.elapsed().as_micros() as i64;
        Ok(json_object([("bundle", bundle), ("us", time.into())]))
    });
    let notes = Arc::clone(&store);
    router.register("compact", move |_, params| {
        let Some(Json::Array(ids)) = params.get("ids") else {
            panic!("ids")
        };
        let ids = ids.iter().filter_map(Json::as_str);
        let what = Compact {
            ids: ids.map(|id| MemoryId::parse(id).unwrap()).collect(),
            target_tokens: 1000,
            ..Compact::default()
        };
        let done = notes.lock().unwrap().compact(ME, &what).unwrap();
        Ok(json_object([("id", done.mem_id.as_str().into())]))
    });
    let notes = Arc::clone(&store);
    router.register("why", move |_, _| {
        let mut store = notes.lock().unwrap();
        let synced = store.sync().unwrap();
        let all = store.list(ME, None, true).unwrap();
        let stale = all.into_iter().filter(|item| !item.fresh);
        let stale = stale.map(|item| {
            let why = item.stale_why.unwrap_or_default();
            format!("{}: {why}", item.content).into()
        });
        let unwatched = synced.unwatched.into_iter().map(Json::from);
        Ok(json_object([
            ("stale", Json::Array(stale.collect())),
            ("unwatched", Json::Array(unwatched.collect())),
            ("trouble", synced.trouble.into()),
        ]))
    });
    let notes = Arc::clone(&store);
    router.register("ctx.invalidate_events", move |_, params| {
        let undone = Undone::from_json(params.get("undone").unwrap()).unwrap();
        let count = notes.lock().unwrap().undone(&undone).unwrap();
        println!("told: {undone:?}, {count} notes");
        Ok(json_object([
            ("ok", true.into()),
            ("invalidated_count", count.into()),
        ]))
    });
    let peers = PeerAuthenticator::new(AccessPolicy::same_user());
    let own = Path::new("/run/okham/ctxmgr/ctxmgr.sock");
    let server = IpcServer::bind(own, Arc::new(router), peers).unwrap();
    server.serve().unwrap();
}
