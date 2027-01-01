//! ST-CTX.9 — what an engine keeps for us makes room before it gets too full.
//!
//! - When 85 % of what the engine can keep is in use, leases go within 2 s, before a new pin
//!   fails: expired, then lowest priority, then used longest ago.
//! - Leases never take more than 40 % of it. A pin that does not fit says `denied_pressure` and
//!   is no error.
//! - Every eviction is `ctx.kv.evicted` in the audit log, with whether the engine freed it.
//! - How full it is comes from the engine itself, in tokens. One that does not say it has no
//!   share that could be kept to.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

#[path = "common/engines.rs"]
mod engines;

use engines::{As, Fake};
use okham_core::audit_trail::AuditTrail;
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_ctxmgr::engine::mock::MockEngine;
use okham_ctxmgr::engine::{Kept, Prompt};
use okham_ctxmgr::engines::{Server, Settings};
use okham_ctxmgr::kv::{Pool, Use, Wish};
use okham_ctxmgr::lease::{Lease, LeaseState};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ME: &str = "uid:1000";
const OTHER: &str = "uid:4242";

struct Shared(Arc<InMemoryAuditSink>);

impl AuditSink for Shared {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

/// Room for 10,000 tokens: 4,000 for the leases, pressure from 8,500 on.
struct Bench {
    engine: MockEngine,
    pool: Pool,
    log: Arc<InMemoryAuditSink>,
    now: Instant,
}

/// So many messages have ten tokens each, in the stand-in and in the guess.
fn wish(name: &str, tokens: usize, priority: u64) -> Wish {
    let message = |at: usize| {
        let text = if at == 0 { name } else { "" };
        json_object([
            ("role", "u".into()),
            ("content", format!("{text:5}").into()),
        ])
    };
    Wish {
        task_id: Some(TaskId::generate()),
        plan_id: None,
        prompt: Prompt {
            model: None,
            messages: (0..tokens / 10).map(message).collect(),
            tools: None,
        },
        priority,
        ttl_s: 300,
    }
}

impl Bench {
    fn new() -> Self {
        let engine = MockEngine::new(10_000);
        let log = Arc::new(InMemoryAuditSink::default());
        let trail = AuditTrail::new(Box::new(Shared(Arc::clone(&log))));
        Self {
            pool: Pool::new(Arc::new(engine.clone())).with_audit(Arc::new(trail)),
            engine,
            log,
            now: Instant::now(),
        }
    }

    /// Pin it, one second after whatever was before.
    fn pin(&mut self, owner: &str, name: &str, tokens: usize, priority: u64) -> Lease {
        self.now += Duration::from_secs(1);
        let lease = self
            .pool
            .pin(owner, &wish(name, tokens, priority), self.now);
        lease.unwrap()
    }

    fn others(&self, tokens: u64) {
        self.engine.state().others = tokens;
    }

    fn has(&self) -> Vec<String> {
        let state = self.engine.state();
        state.kept.iter().map(|(name, _)| name.clone()).collect()
    }

    fn evicted(&self) -> Vec<String> {
        let events = self.log.events();
        let evicted = events.iter().filter(|it| it.event_type == "ctx.kv.evicted");
        let id = |event: &AuditEvent| event.detail.get("lease_id")?.as_str().map(str::to_string);
        evicted.filter_map(id).collect()
    }
}

fn ids(leases: &[&Lease]) -> Vec<String> {
    leases.iter().map(|it| it.lease_id.to_string()).collect()
}

const KEPT: LeaseState = LeaseState::Likely;
const DENIED: LeaseState = LeaseState::DeniedPressure;

#[test]
fn leases_never_take_more_than_their_share() {
    let mut bench = Bench::new();
    let first = bench.pin(ME, "a", 1_500, 50);
    let second = bench.pin(ME, "b", 1_500, 50);
    assert_eq!((first.state, second.state), (KEPT, KEPT));
    // It was used last, so the other one has to go.
    bench.now += Duration::from_secs(1);
    let id = &first.lease_id;
    bench.pool.touch(ME, id, Use::default(), bench.now).unwrap();
    let third = bench.pin(OTHER, "c", 1_500, 50);
    assert_eq!(third.state, KEPT);
    assert_eq!(bench.has(), ids(&[&first, &third]));
    assert_eq!(bench.evicted(), ids(&[&second]));
    // More than the whole share: nobody has to go for what cannot be.
    assert_eq!(bench.pin(ME, "d", 6_000, 100).state, DENIED);
    assert_eq!(bench.has(), ids(&[&first, &third]));
}

#[test]
fn what_matters_less_makes_no_room_for_itself() {
    let mut bench = Bench::new();
    let low = bench.pin(ME, "low", 800, 10);
    let high = bench.pin(ME, "high", 2_400, 90);
    // `low` would have gone, but that is not enough: it stays.
    assert_eq!(bench.pin(OTHER, "middle", 1_700, 50).state, DENIED);
    assert_eq!(bench.pin(OTHER, "small", 900, 5).state, DENIED);
    assert_eq!(bench.has(), ids(&[&low, &high]));
    assert!(bench.evicted().is_empty());
    assert_eq!(bench.pin(OTHER, "middle", 1_000, 50).state, KEPT);
    assert_eq!(bench.evicted(), ids(&[&low]));
}

#[test]
fn under_pressure_the_expired_go_first_then_the_unimportant_then_the_unused() {
    let mut bench = Bench::new();
    let short = Wish {
        ttl_s: 5,
        ..wish("expired", 500, 100)
    };
    bench.pool.pin(ME, &short, bench.now).unwrap();
    let important = bench.pin(ME, "important", 500, 90);
    let old = bench.pin(ME, "old", 500, 50);
    let new = bench.pin(OTHER, "new", 500, 50);
    let low = bench.pin(ME, "low", 500, 10);
    // Others use more: 8,600 are taken, the expired lease frees 500 of it.
    bench.others(6_100);
    bench.now += Duration::from_secs(6);
    bench.pool.tidy(bench.now);
    assert_eq!(bench.has(), ids(&[&important, &old, &new, &low]));
    assert!(bench.evicted().is_empty());
    for (others, gone) in [
        (6_500, vec![&low]),
        (7_000, vec![&low, &old]),
        (7_500, vec![&low, &old, &new]),
        (9_900, vec![&low, &old, &new, &important]),
    ] {
        bench.others(others);
        bench.pool.tidy(bench.now);
        assert_eq!(bench.evicted(), ids(&gone), "{others}");
    }
    // Nothing of ours is left, and there is still no room: that is no error.
    assert_eq!(bench.pin(ME, "more", 100, 100).state, DENIED);
    let event = &bench.log.events()[0];
    assert_eq!(event.task_id, low.task_id);
    assert_eq!(event.detail.get("reason"), Some(&"pressure".into()));
    assert_eq!(event.detail.get("tokens"), Some(&500_i64.into()));
    assert_eq!(event.detail.get("freed"), Some(&true.into()));
}

#[test]
fn a_new_beginning_is_not_what_brings_the_pressure() {
    let mut bench = Bench::new();
    let old = bench.pin(ME, "old", 1_000, 50);
    bench.others(7_000);
    // 8,000 are taken. More would be too many, so the old one goes first.
    assert_eq!(bench.pin(ME, "new", 600, 50).state, KEPT);
    assert_eq!(bench.evicted(), ids(&[&old]));
    assert_eq!(bench.pin(ME, "big", 2_000, 100).state, DENIED);
    assert_eq!(bench.has().len(), 1);
}

#[test]
fn what_lies_in_a_file_takes_no_share_but_there_are_only_so_many_files() {
    let mut bench = Bench::new();
    bench.engine.state().keeps = Kept::Held;
    bench.engine.state().most = Some(3);
    // The mock counts it as in use, which a file is not.
    bench.engine.state().total = 100_000;
    let low = bench.pin(ME, "low", 3_000, 10);
    let others = [("b", 60), ("c", 50)].map(|(name, it)| bench.pin(ME, name, 3_000, it));
    assert_eq!(low.state, LeaseState::Held);
    assert_eq!(bench.pin(ME, "d", 3_000, 5).state, DENIED);
    assert!(others.iter().all(|it| it.state != KEPT));
    let new = bench.pin(ME, "e", 3_000, 50);
    assert_eq!(new.state, LeaseState::Held);
    assert_eq!(bench.evicted().len(), 1);
}

#[test]
fn a_crowd_makes_room_within_two_seconds() {
    let engine = MockEngine::new(100_000);
    engine.state().takes = Duration::from_millis(10);
    let pool = Pool::new(Arc::new(engine.clone()));
    let now = Instant::now();
    for i in 0..60 {
        let lease = pool.pin(ME, &wish(&format!("p{i}"), 400, 50), now).unwrap();
        assert_eq!(lease.state, KEPT);
    }
    engine.state().others = 84_000;
    let start = Instant::now();
    pool.tidy(now);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(engine.state().kept.len(), 2);
}

#[test]
fn one_user_cannot_fill_the_list() {
    let mut bench = Bench::new();
    let mut denied = 0;
    for i in 0..200 {
        let lease = bench.pin(ME, &format!("p{i}"), 10, 100);
        denied += u32::from(lease.state == DENIED);
        bench.now -= Duration::from_secs(1);
    }
    assert_eq!((bench.has().len(), denied), (64, 136));
    assert_eq!(bench.pin(OTHER, "x", 10, 1).state, KEPT);
}

#[test]
fn what_the_engine_did_not_let_go_still_counts() {
    let mut bench = Bench::new();
    let lease = bench.pin(ME, "a", 2_500, 50);
    bench.engine.state().fails = true;
    bench.pool.unpin(ME, &lease.lease_id, bench.now).unwrap();
    // It is asked again after a while, not with every call.
    bench.engine.state().fails = false;
    assert_eq!(bench.pin(ME, "b", 2_000, 50).state, LeaseState::NotPossible);
    assert_eq!(bench.has(), ids(&[&lease]));
    bench.now += Duration::from_secs(10);
    assert_eq!(bench.pin(ME, "b", 2_000, 50).state, KEPT);
    assert_eq!(bench.has().len(), 1);
}

#[test]
fn the_summary_says_how_full_it_is() {
    let mut bench = Bench::new();
    bench.pin(ME, "a", 1_500, 50);
    bench.pin(OTHER, "b", 500, 50);
    bench.others(3_000);
    let status = bench.pool.status(ME, bench.now);
    let number = |key: &str| status.get(key).and_then(Json::as_i64);
    assert_eq!(number("pool_tokens"), Some(2_000));
    assert_eq!(number("pool_cap_tokens"), Some(4_000));
    assert_eq!(number("room_tokens"), Some(10_000));
    assert_eq!(number("used_tokens"), Some(5_000));
    let Some(Json::Array(leases)) = status.get("leases") else {
        panic!("leases")
    };
    assert_eq!(leases.len(), 1);
}

#[test]
fn each_engine_says_itself_how_full_it_is() {
    for what in [As::Vllm, As::Sglang] {
        let fake = Fake::new(what);
        let settings = format!(r#"{{"url": "{}"}}"#, fake.url);
        let server = Server::new(Settings::parse(&settings).unwrap());
        let log = Arc::new(InMemoryAuditSink::default());
        let trail = AuditTrail::new(Box::new(Shared(Arc::clone(&log))));
        let pool = Pool::new(Arc::new(server)).with_audit(Arc::new(trail));
        let now = Instant::now();
        assert_eq!(pool.pin(ME, &wish("a", 100, 50), now).unwrap().state, KEPT);
        fake.state().full = 90;
        let status = pool.status(ME, now);
        assert_eq!(status.get("room_tokens"), Some(&1_000_i64.into()));
        assert_eq!(status.get("used_tokens"), Some(&900_i64.into()));
        assert_eq!(status.get("pool_tokens"), Some(&0_i64.into()));
        // It is said that these only drop it when they need the room themselves.
        assert_eq!(log.events()[0].detail.get("freed"), Some(&false.into()));
        let denied = pool.pin(ME, &wish("b", 100, 50), now).unwrap();
        assert_eq!(denied.state, DENIED, "{what:?}");
    }
}

#[test]
fn nonsense_and_silence_of_a_server_hold_nobody_up() {
    let answers: [&[u8]; 3] = [
        b"SSH-2.0-OpenSSH_10.0\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{",
        b"H",
    ];
    for answer in answers {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let settings = format!(r#"{{"url": "http://{}"}}"#, listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]);
                // Drop by drop, and never an end.
                while stream.write_all(answer).is_ok() && answer.len() == 1 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        let server = Server::new(Settings::parse(&settings).unwrap());
        let pool = Pool::new(Arc::new(server));
        let start = Instant::now();
        let lease = pool.pin(ME, &wish("a", 100, 50), start).unwrap();
        assert_eq!(lease.state, LeaseState::NotPossible);
        assert!(start.elapsed() < Duration::from_millis(1_500));
        let status = pool.status(ME, start);
        assert!(status.get("trouble").is_some());
    }
}
