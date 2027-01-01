//! ST-CTX.8 — a model engine is asked to keep the beginning of a prompt, whichever engine it is.
//!
//! - One interface asks each engine what it can do. There are adapters for llama.cpp server,
//!   vLLM, SGLang and any server with the API of OpenAI, which includes Strata.
//! - Each lease says what was really done: `held`, only `likely`, or `not_possible`.
//! - Without an engine the answer is `backend: "none"` with exit `0`, and no plan stops.
//! - `ctx.kv.find` names the lease that a prompt begins with, and what to add to the request.
//! - `hit_count`, `ttl_s`, `tokens` and `last_used_at` are right across `pin`, `touch` and
//!   `unpin`, and cached against uncached tokens and time are counted.
//! - All lease IDs begin with `kvl-`.
//!
//! vLLM, SGLang and Strata are stand-ins here, made from their documentation.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

#[path = "common/engines.rs"]
mod engines;

use engines::{As, Fake};
use okham_core::ids::{PlanId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_ctxmgr::engine::mock::MockEngine;
use okham_ctxmgr::engine::{Kept, NoEngine, Prompt};
use okham_ctxmgr::engines::{Server, Settings};
use okham_ctxmgr::kv::{Pool, Use, Wish};
use okham_ctxmgr::lease::{Lease, LeaseState};
use okham_databus::registry::Registry;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ME: &str = "uid:1000";
const OTHER: &str = "uid:4242";

fn message(role: &str, text: &str) -> Json {
    json_object([("role", role.into()), ("content", text.into())])
}

/// A long beginning about `topic`.
fn long(topic: &str) -> Prompt {
    let rules: Vec<String> = (0..60).map(|i| format!("{topic} rule {i}")).collect();
    prompt(vec![message("system", &rules.join(" "))])
}

fn prompt(messages: Vec<Json>) -> Prompt {
    Prompt {
        model: None,
        messages,
        tools: None,
    }
}

fn and(prompt: &Prompt, more: Vec<Json>) -> Prompt {
    let mut prompt = prompt.clone();
    prompt.messages.extend(more);
    prompt
}

fn wish(prompt: Prompt) -> Wish {
    Wish {
        task_id: Some(TaskId::generate()),
        plan_id: Some(PlanId::parse("p-7").unwrap()),
        prompt,
        priority: 50,
        ttl_s: 300,
    }
}

fn is_valid(lease: &Lease) {
    let schemas = Registry::load(None).unwrap();
    let schema = schemas.get("ctxmgr.kv_lease.v1").unwrap();
    assert_eq!(schema.check(&lease.to_json()), Ok(()));
    assert_eq!(Lease::from_json(&lease.to_json()).unwrap(), *lease);
    assert!(lease.lease_id.as_str().starts_with("kvl-"));
}

fn after(now: Instant, seconds: u64) -> Instant {
    now + Duration::from_secs(seconds)
}

fn pool(fake: &Fake) -> Pool {
    let settings = format!(r#"{{"url": "{}"}}"#, fake.url);
    Pool::new(Arc::new(Server::new(Settings::parse(&settings).unwrap())))
}

/// What a program does: its question behind the beginning, with what the lease says.
fn ask(fake: &Fake, lease: &Lease, prompt: &Prompt, question: &str) -> u64 {
    let mut messages = prompt.messages.clone();
    messages.extend(lease.first_turn.clone());
    messages.push(message("user", question));
    let mut fields = vec![
        ("model".to_string(), Json::from("tiny")),
        ("messages".to_string(), Json::Array(messages)),
    ];
    let Json::Object(more) = &lease.request_fields else {
        panic!("request_fields")
    };
    fields.extend(more.clone());
    let body = okham_core::ipc::to_json_string(&Json::Object(fields));
    let host = fake.url.strip_prefix("http://").unwrap();
    let mut stream = std::net::TcpStream::connect(host).unwrap();
    let head = "POST /v1/chat/completions HTTP/1.0\r\nContent-Length: ";
    let request = format!("{head}{}\r\n\r\n{body}", body.len());
    std::io::Write::write_all(&mut stream, request.as_bytes()).unwrap();
    let answer = std::io::read_to_string(stream).unwrap();
    let answer = okham_core::ipc::parse_json(answer.split_once("\r\n\r\n").unwrap().1).unwrap();
    let details = answer.get("usage").unwrap().get("prompt_tokens_details");
    let cached = details.and_then(|it| it.get("cached_tokens")?.as_i64());
    cached.unwrap_or(0) as u64
}

#[test]
fn without_an_engine_everything_goes_on_as_always() {
    let pool = Pool::new(Arc::new(NoEngine));
    let now = Instant::now();
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    is_valid(&lease);
    assert_eq!(lease.backend, "none");
    assert_eq!(lease.state, LeaseState::NotPossible);
    assert_eq!(pool.find(ME, &long("a"), now).unwrap(), None);
    // A plan that uses it as if it were there gets no error either.
    let touched = pool.touch(ME, &lease.lease_id, Use::default(), now);
    assert_eq!(touched.unwrap().backend, "none");
    let unpinned = pool.unpin(ME, &lease.lease_id, now).unwrap();
    assert_eq!(unpinned.state, LeaseState::NotPossible);
    let status = pool.status(ME, now);
    assert_eq!(status.get("backend"), Some(&"none".into()));
    assert_eq!(status.get("leases"), Some(&Json::Array(Vec::new())));
    assert_eq!(status.get("trouble"), None);
}

#[test]
fn a_lease_counts_how_often_it_was_of_use_and_what_it_saved() {
    let engine = MockEngine::new(100_000);
    let pool = Pool::new(Arc::new(engine.clone()));
    let now = Instant::now();
    let long = prompt((0..10).map(|i| message("user", &i.to_string())).collect());
    let first = pool.pin(ME, &wish(long.clone()), now).unwrap();
    is_valid(&first);
    assert_eq!((first.state, first.tokens), (LeaseState::Likely, 100));
    assert_eq!((first.hit_count, first.ttl_s), (0, 300));
    // The same beginning is the same lease, and is not read again.
    let again = pool.pin(ME, &wish(long.clone()), after(now, 5)).unwrap();
    assert_eq!(again.lease_id, first.lease_id);
    assert_eq!(engine.state().kept.len(), 1);

    std::thread::sleep(Duration::from_millis(5));
    let found = Use {
        prompt_tokens: Some(150),
        cached_tokens: Some(98),
        prompt_ms: Some(70),
    };
    let used = pool
        .touch(ME, &first.lease_id, found, after(now, 10))
        .unwrap();
    is_valid(&used);
    assert_eq!((used.hit_count, used.reused_tokens), (1, 98));
    assert!(used.last_used_at > first.last_used_at);
    // This time the engine had dropped it: no hit, and it is told so before the next use.
    let lost = Use {
        cached_tokens: Some(3),
        ..found
    };
    let used = pool
        .touch(ME, &first.lease_id, lost, after(now, 20))
        .unwrap();
    assert_eq!((used.hit_count, used.reused_tokens), (1, 101));
    pool.find(ME, &long, after(now, 21)).unwrap().unwrap();
    assert_eq!(engine.state().restored, [first.lease_id.to_string()]);
    // Without numbers it is a use all the same.
    let used = pool.touch(ME, &first.lease_id, Use::default(), after(now, 22));
    assert_eq!(used.unwrap().hit_count, 2);
    let status = pool.status(ME, after(now, 23));
    let number = |key: &str| status.get(key).and_then(Json::as_i64).unwrap();
    assert_eq!((number("requests"), number("prompt_tokens")), (3, 300));
    assert_eq!((number("reused_tokens"), number("prompt_ms")), (101, 140));
    // Reading 100 tokens took 2 s.
    assert!((2015..=2025).contains(&number("saved_ms")), "{status:?}");
    assert_eq!(pool.status(OTHER, now).get("requests"), None);

    let gone = pool.unpin(ME, &first.lease_id, after(now, 30)).unwrap();
    assert_eq!((gone.state, gone.hit_count), (LeaseState::Released, 2));
    assert!(engine.state().kept.is_empty());
    let error = pool.touch(ME, &first.lease_id, found, now).unwrap_err();
    assert_eq!(error.code, "CTX_NO_LEASE");
}

#[test]
fn a_lease_ends_when_nobody_uses_it() {
    let engine = MockEngine::new(100_000);
    let pool = Pool::new(Arc::new(engine.clone()));
    let now = Instant::now();
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    // Each use starts the time again.
    let id = &lease.lease_id;
    pool.touch(ME, id, Use::default(), after(now, 299)).unwrap();
    pool.find(ME, &long("a"), after(now, 597)).unwrap().unwrap();
    pool.tidy(after(now, 890));
    assert_eq!(engine.state().kept.len(), 1);
    pool.tidy(after(now, 898));
    assert!(engine.state().kept.is_empty());
}

#[test]
fn the_longest_beginning_that_is_there_is_found() {
    let pool = Pool::new(Arc::new(MockEngine::new(100_000)));
    let now = Instant::now();
    let short = long("a");
    let longer = and(
        &short,
        vec![message("user", "x"), message("assistant", "y")],
    );
    pool.pin(ME, &wish(short.clone()), now).unwrap();
    let best = pool.pin(ME, &wish(longer.clone()), now).unwrap();
    let next = and(&longer, vec![message("user", "z")]);
    let find = |owner: &str, prompt: &Prompt| {
        let found = pool.find(owner, prompt, now).unwrap();
        found.map(|lease| lease.lease_id)
    };
    assert_eq!(find(ME, &next), Some(best.lease_id.clone()));
    let other_way = and(&short, vec![message("user", "z")]);
    let shorter = find(ME, &other_way).unwrap();
    assert_ne!(shorter, best.lease_id);
    // Tools and the model come before the messages.
    let with_tools = Prompt {
        tools: Some(Json::Array(vec![Json::Object(Vec::new())])),
        ..next.clone()
    };
    let other_model = Prompt {
        model: Some("b".to_string()),
        ..next.clone()
    };
    assert_eq!(find(ME, &with_tools), None);
    assert_eq!(find(ME, &other_model), None);
    assert_eq!(find(ME, &long("b")), None);
    // What others have is nobody's business.
    assert_eq!(find(OTHER, &next), None);
    let theirs = pool.pin(OTHER, &wish(longer), now).unwrap();
    assert_ne!(theirs.lease_id, best.lease_id);
    for result in [
        pool.touch(OTHER, &best.lease_id, Use::default(), now),
        pool.unpin(OTHER, &best.lease_id, now),
    ] {
        assert_eq!(result.unwrap_err().code, "CTX_NO_LEASE");
    }
}

#[test]
fn an_engine_that_does_not_answer_stops_no_plan() {
    let engine = MockEngine::new(100_000);
    let pool = Pool::new(Arc::new(engine.clone()));
    let now = Instant::now();
    let kept = pool.pin(ME, &wish(long("a")), now).unwrap();
    engine.state().fails = true;
    let lease = pool.pin(ME, &wish(long("b")), now).unwrap();
    is_valid(&lease);
    assert_eq!(lease.state, LeaseState::NotPossible);
    let status = pool.status(ME, now);
    assert!(status.get("trouble").unwrap().as_str().is_some());
    // What nobody can say anything about is not promised any longer.
    assert_eq!(pool.find(ME, &long("a"), now).unwrap(), None);
    let gone = pool.touch(ME, &kept.lease_id, Use::default(), now);
    assert_eq!(gone.unwrap_err().code, "CTX_NO_LEASE");
}

#[test]
fn others_get_an_answer_while_a_beginning_is_read() {
    let engine = MockEngine::new(100_000);
    engine.state().reads = Duration::from_millis(600);
    let pool = Arc::new(Pool::new(Arc::new(engine.clone())));
    let now = Instant::now();
    let reads = Arc::clone(&pool);
    let first = std::thread::spawn(move || reads.pin(ME, &wish(long("a")), now).unwrap());
    std::thread::sleep(Duration::from_millis(150));
    let start = Instant::now();
    // Asked for twice, read once.
    let same = pool.pin(ME, &wish(long("a")), now).unwrap();
    is_valid(&same);
    assert_eq!(same.state, LeaseState::Reading);
    let other = pool.pin(OTHER, &wish(long("b")), now).unwrap();
    assert_eq!(other.state, LeaseState::DeniedPressure);
    pool.status(OTHER, now);
    // Nobody needs it any more, before it is there.
    let gone = pool.unpin(ME, &same.lease_id, now).unwrap();
    assert_eq!(gone.state, LeaseState::Released);
    assert!(start.elapsed() < Duration::from_millis(300));
    assert_eq!(first.join().unwrap().state, LeaseState::Released);
    assert!(engine.state().kept.is_empty());
}

#[test]
fn a_lease_that_makes_no_sense_is_refused() {
    let pool = Pool::new(Arc::new(MockEngine::new(100_000)));
    let good = wish(long("a"));
    for (wrong, about) in [
        (wish(prompt(Vec::new())), "messages"),
        (wish(prompt(vec!["text".into()])), "messages"),
        (
            wish(Prompt {
                tools: Some("x".into()),
                ..long("a")
            }),
            "tools",
        ),
        (
            Wish {
                ttl_s: 0,
                ..good.clone()
            },
            "ttl_s",
        ),
        (
            Wish {
                ttl_s: 1_000_000_000,
                ..good.clone()
            },
            "ttl_s",
        ),
        (
            Wish {
                priority: 101,
                ..good.clone()
            },
            "priority",
        ),
    ] {
        let error = pool.pin(ME, &wrong, Instant::now()).unwrap_err();
        assert_eq!(error.code, "CTX_LEASE_INVALID", "{wrong:?}");
        assert!(error.hint.contains(about), "{about}: {}", error.hint);
    }
}

// The engines, each as its documentation says it is.

#[test]
fn each_engine_is_recognised_and_says_what_it_can_do() {
    for (what, name, version, keeps, frees, separates) in [
        (As::Llama, "llama.cpp", "b13368-x", "held", true, false),
        (As::Vllm, "vllm", "0.36.0", "likely", false, true),
        (As::Sglang, "sglang", "1.0.1", "likely", false, true),
        (As::Strata, "strata", "0.1.94", "likely", false, false),
    ] {
        let fake = Fake::new(what);
        let status = pool(&fake).status(ME, Instant::now());
        assert_eq!(status.get("backend"), Some(&name.into()));
        assert_eq!(status.get("version"), Some(&version.into()), "{name}");
        assert_eq!(status.get("keeps"), Some(&keeps.into()), "{name}");
        assert_eq!(status.get("frees"), Some(&frees.into()), "{name}");
        assert_eq!(status.get("separates_users"), Some(&separates.into()));
        assert_eq!(status.get("trouble"), None);
    }
    let fake = Fake::new(As::Silent);
    let status = pool(&fake).status(ME, Instant::now());
    assert_eq!(status.get("backend"), Some(&"openai".into()));
    // It can be said which one it is, and then it has to be that one.
    let settings = format!(r#"{{"url": "{}", "engine": "vllm"}}"#, fake.url);
    let pool = Pool::new(Arc::new(Server::new(Settings::parse(&settings).unwrap())));
    let lease = pool.pin(ME, &wish(long("a")), Instant::now()).unwrap();
    assert_eq!(lease.state, LeaseState::NotPossible);
    let status = pool.status(ME, Instant::now());
    let trouble = status.get("trouble").unwrap().as_str().unwrap().to_string();
    assert!(trouble.contains("not vllm"), "{trouble}");
}

#[test]
fn llama_cpp_brings_a_beginning_back_after_others_used_its_slot() {
    for what in [As::Llama, As::LlamaHybrid] {
        let fake = Fake::new(what);
        let pool = pool(&fake);
        let now = Instant::now();
        let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
        is_valid(&lease);
        assert_eq!(lease.state, LeaseState::Held, "{what:?}");
        assert_eq!(lease.first_turn.is_empty(), what == As::Llama);
        // Somebody else takes both slots, before the first use, and then again and again.
        fake.others();
        let found = pool.find(ME, &long("a"), now).unwrap().unwrap();
        let cached = ask(&fake, &found, &long("a"), "Which port?");
        assert!(cached >= 180, "{what:?}: {cached}");
        let used = |cached: u64| Use {
            cached_tokens: Some(cached),
            ..Use::default()
        };
        pool.touch(ME, &lease.lease_id, used(cached), now).unwrap();
        for question in ["Which port?", "Which host?", "Why?"] {
            fake.others();
            let next = and(&long("a"), vec![message("user", question)]);
            let found = pool.find(ME, &next, now).unwrap().unwrap();
            assert_eq!(found.state, LeaseState::Held);
            let cached = ask(&fake, &found, &long("a"), question);
            assert!(cached >= 180, "{what:?}: {cached} of {}", lease.tokens);
            pool.touch(ME, &lease.lease_id, used(cached), now).unwrap();
        }
        // The one slot works on something: the other one gets it, from the file.
        let at = lease
            .request_fields
            .get("id_slot")
            .unwrap()
            .as_i64()
            .unwrap() as usize;
        fake.state().busy[at] = true;
        let found = pool.find(ME, &long("a"), now).unwrap().unwrap();
        assert_ne!(found.request_fields, lease.request_fields);
        assert!(ask(&fake, &found, &long("a"), "Which port?") >= 180);
        // When it is over, the prompt is neither in a slot of ours nor in its file.
        pool.unpin(ME, &lease.lease_id, now).unwrap();
        let state = fake.state();
        let files = state.files.as_ref().unwrap().values();
        assert!(files.into_iter().all(Vec::is_empty));
    }
}

#[test]
fn llama_cpp_that_cannot_save_only_likely_keeps_it() {
    let fake = Fake::new(As::Llama);
    fake.state().files = None;
    let settings = format!(r#"{{"url": "{}", "pool_cap_pct": 90}}"#, fake.url);
    let settings = Settings::parse(&settings).unwrap();
    let limits = settings.limits;
    let pool = Pool::new(Arc::new(Server::new(settings))).with_limits(limits);
    let now = Instant::now();
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    assert_eq!(lease.state, LeaseState::Likely);
    assert!(ask(&fake, &lease, &long("a"), "Which port?") >= 180);
    assert_eq!(pool.status(ME, now).get("keeps"), Some(&"likely".into()));
}

#[test]
fn a_file_for_each_lease_and_no_more_than_are_allowed() {
    let fake = Fake::new(As::Llama);
    let settings = format!(r#"{{"url": "{}", "files": 2}}"#, fake.url);
    let pool = Pool::new(Arc::new(Server::new(Settings::parse(&settings).unwrap())));
    let now = Instant::now();
    for (at, topic) in ["a", "b", "c", "d"].into_iter().enumerate() {
        let lease = pool
            .pin(ME, &wish(long(topic)), after(now, at as u64))
            .unwrap();
        assert_eq!(lease.state, LeaseState::Held);
    }
    assert_eq!(fake.state().files.as_ref().unwrap().len(), 2);
    assert_eq!(pool.find(ME, &long("a"), after(now, 9)).unwrap(), None);
    for topic in ["c", "d"] {
        let found = pool.find(ME, &long(topic), after(now, 9)).unwrap().unwrap();
        assert!(ask(&fake, &found, &long(topic), "Which port?") >= 180);
    }
}

#[test]
fn vllm_and_sglang_keep_the_prompts_of_each_user_apart() {
    for what in [As::Vllm, As::Sglang] {
        let fake = Fake::new(what);
        let pool = pool(&fake);
        let now = Instant::now();
        let short = prompt(vec![message("system", "You help.")]);
        let mine = pool.pin(ME, &wish(short.clone()), now).unwrap();
        assert_eq!(mine.state, LeaseState::Likely);
        let theirs = pool.pin(OTHER, &wish(short), now).unwrap();
        let salt = |lease: &Lease| lease.request_fields.get("cache_salt").cloned().unwrap();
        assert_ne!(salt(&mine), salt(&theirs));
        assert_eq!(fake.chats()[0].get("cache_salt"), Some(&salt(&mine)));
        let session = mine.request_fields.get("session_id").cloned();
        pool.unpin(ME, &mine.lease_id, now).unwrap();
        let closed = fake.state().closed.clone();
        match what {
            As::Sglang => {
                assert_eq!(session, Some(mine.lease_id.as_str().into()));
                assert_eq!(closed, [mine.lease_id.to_string()]);
            }
            _ => assert_eq!((session, closed.len()), (None, 0)),
        }
    }
}

#[test]
fn an_engine_that_goes_on_only_from_an_earlier_end_gets_a_first_turn() {
    let fake = Fake::new(As::Strata);
    let pool = pool(&fake);
    let now = Instant::now();
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    is_valid(&lease);
    assert_eq!(lease.state, LeaseState::Likely);
    assert_eq!(lease.first_turn.len(), 2);
    assert!(ask(&fake, &lease, &long("a"), "Which port?") >= 180);
    // It was tried out once. After that each beginning is one request.
    let before = fake.chats().len();
    let lease = pool.pin(ME, &wish(long("b")), now).unwrap();
    assert_eq!(fake.chats().len(), before + 1);
    assert!(ask(&fake, &lease, &long("b"), "Which port?") >= 180);
}

#[test]
fn an_engine_that_keeps_nothing_is_not_said_to_do_it() {
    let fake = Fake::new(As::Forgetful);
    let pool = pool(&fake);
    let now = Instant::now();
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    assert_eq!(lease.state, LeaseState::NotPossible);
    assert_eq!(pool.find(ME, &long("a"), now).unwrap(), None);
    // From now on nobody waits for it.
    let before = fake.chats().len();
    pool.pin(ME, &wish(long("b")), now).unwrap();
    assert_eq!(fake.chats().len(), before);
    let status = pool.status(ME, now);
    assert_eq!(status.get("keeps"), Some(&"not_possible".into()));
}

#[test]
fn an_engine_that_does_not_count_is_known_by_its_speed() {
    let fake = Fake::new(As::Silent);
    let lease = pool(&fake)
        .pin(ME, &wish(long("a")), Instant::now())
        .unwrap();
    assert_eq!(lease.state, LeaseState::Likely);
    // With so little nobody can tell, so nothing is said.
    let short = prompt(vec![message("system", "You help.")]);
    let lease = pool(&fake).pin(ME, &wish(short), Instant::now()).unwrap();
    assert_eq!(lease.state, LeaseState::NotPossible);
}

#[test]
fn a_key_is_sent_and_not_shown() {
    let fake = Fake::new(As::Llama);
    fake.state().key = Some("s3cret".to_string());
    let path = std::env::temp_dir().join(format!("st-ctx-8-{}", std::process::id()));
    std::fs::write(&path, "s3cret\n").unwrap();
    let key_file = path.display();
    let settings = format!(r#"{{"url": "{}", "key_file": "{key_file}"}}"#, fake.url);
    let settings = Settings::parse(&settings).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(!format!("{settings:?}").contains("s3cret"));
    let with = Pool::new(Arc::new(Server::new(settings)));
    let lease = with.pin(ME, &wish(long("a")), Instant::now()).unwrap();
    assert_eq!(lease.state, LeaseState::Held);
    let lease = pool(&fake)
        .pin(ME, &wish(long("a")), Instant::now())
        .unwrap();
    assert_eq!(lease.state, LeaseState::NotPossible);
}

#[test]
fn settings_that_make_no_sense_are_refused() {
    for (wrong, about) in [
        ("[]", "object"),
        ("{}", "url"),
        (r#"{"url": "http://192.0.2.1:80"}"#, "url"),
        (r#"{"url": "http://localhost.example.org:80"}"#, "url"),
        (r#"{"url": "https://127.0.0.1:1"}"#, "url"),
        (r#"{"url": "http://[::1]:80", "engine": "x"}"#, "engine"),
        (r#"{"url": "http://[::1]:80", "slots": 1}"#, "slots"),
        (r#"{"url": "http://[::1]:80", "files": 0}"#, "files"),
        (
            r#"{"url": "http://[::1]:80", "pool_cap_pct": 0}"#,
            "pool_cap_pct",
        ),
        (r#"{"url": "http://[::1]:80", "high_pct": 101}"#, "high_pct"),
        (
            r#"{"url": "http://[::1]:80", "key_file": "/nonexistent"}"#,
            "key_file",
        ),
    ] {
        let error = Settings::parse(wrong).unwrap_err();
        assert!(error.contains(about), "{wrong}: {error}");
    }
    let text = r#"{"url": "http://localhost:80", "pool_cap_pct": 20, "high_pct": 95}"#;
    let limits = Settings::parse(text).unwrap().limits;
    assert_eq!((limits.pool_cap_pct, limits.high_pct), (20, 95));
}

#[test]
fn the_best_that_is_said_is_no_more_than_what_was_done() {
    let engine = MockEngine::new(100_000);
    let pool = Pool::new(Arc::new(engine.clone()));
    let now = Instant::now();
    engine.state().keeps = Kept::Held;
    let lease = pool.pin(ME, &wish(long("a")), now).unwrap();
    assert_eq!(lease.state, LeaseState::Held);
    engine.state().keeps = Kept::Likely;
    let lease = pool.find(ME, &long("a"), now).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::Likely);
    engine.state().kept.clear();
    assert_eq!(pool.find(ME, &long("a"), now).unwrap(), None);
}
