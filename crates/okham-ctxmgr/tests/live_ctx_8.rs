//! A real model engine: `ENGINE='{"url": "http://127.0.0.1:8080"}' live_ctx_8 --ignored steps
//! --nocapture`. Not a part of any other run.
//!
//! Five questions about the same long text: as always, and with a lease. Before each one
//! somebody else asks something long, as on a machine that is used.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_ctxmgr::engine::Prompt;
use okham_ctxmgr::engines::{Server, Settings};
use okham_ctxmgr::kv::{Pool, Use, Wish};
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

fn message(role: &str, text: &str) -> Json {
    json_object([("role", role.into()), ("content", text.into())])
}

fn text(about: &str, length: usize) -> Prompt {
    let rule = |i: usize| {
        format!(
            "Rule {i} of {about}: service {} has port {}.",
            i * 7,
            8000 + i
        )
    };
    let rules: Vec<String> = (0..length).map(rule).collect();
    Prompt {
        model: None,
        messages: vec![message("system", &rules.join(" "))],
        tools: None,
    }
}

/// Tokens, tokens that were not read again, ms.
fn ask(url: &str, model: &str, messages: Vec<Json>, more: &Json) -> (u64, u64, u64) {
    let mut fields = vec![
        ("model".to_string(), Json::from(model)),
        ("messages".to_string(), Json::Array(messages)),
        ("max_tokens".to_string(), 1.into()),
    ];
    if let Json::Object(more) = more {
        fields.extend(more.clone());
    }
    let body = to_json_string(&Json::Object(fields));
    let start = Instant::now();
    let mut stream = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
    let head = "POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n";
    write!(stream, "{head}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let answer = std::io::read_to_string(stream).unwrap();
    let ms = start.elapsed().as_millis() as u64;
    let answer = parse_json(answer.split_once("\r\n\r\n").unwrap().1).unwrap();
    let usage = answer.get("usage").unwrap_or_else(|| panic!("{answer:?}"));
    let number = |json: Option<&Json>, key: &str| json?.get(key)?.as_i64();
    let details = usage.get("prompt_tokens_details");
    let cached = number(details, "cached_tokens").or(number(answer.get("timings"), "cache_n"));
    let tokens = number(Some(usage), "prompt_tokens").unwrap();
    (tokens as u64, cached.unwrap_or(0) as u64, ms)
}

#[test]
#[ignore = "for a test machine"]
fn steps() {
    let settings = std::env::var("ENGINE").unwrap();
    let json = parse_json(&settings).unwrap();
    let url = json.get("url").and_then(Json::as_str).unwrap().to_string();
    let model = json
        .get("model")
        .and_then(Json::as_str)
        .unwrap_or("x")
        .to_string();
    let number = |name: &str, usual| std::env::var(name).map_or(usual, |it| it.parse().unwrap());
    let (length, others) = (number("RULES", 100), number("OTHERS", 2));
    let run = Instant::now().elapsed().as_nanos() + u128::from(std::process::id());
    let settings = Settings::parse(&settings).unwrap();
    let limits = settings.limits;
    let pool = Pool::new(Arc::new(Server::new(settings))).with_limits(limits);
    let none = Json::Object(Vec::new());
    // `ONLY=1` leaves out the questions without a lease.
    let only = number("ONLY", 0) == 1;
    for with in [false, true].into_iter().filter(|with| *with || !only) {
        let same = text(&format!("house {run} {with}"), length);
        let (mut tokens, mut cached, mut ms) = (0, 0, 0);
        if with {
            let wish = Wish {
                task_id: None,
                plan_id: None,
                prompt: same.clone(),
                priority: 50,
                ttl_s: 600,
            };
            let start = Instant::now();
            let lease = pool.pin("uid:1", &wish, Instant::now()).unwrap();
            ms += start.elapsed().as_millis() as u64;
            println!("pin {ms} ms: {}", to_json_string(&lease.to_json()));
        }
        for step in 0..5 {
            for other in 0..others {
                let other = text(&format!("other {run} {with} {step} {other}"), length / 2);
                let mut messages = other.messages;
                messages.push(message("user", "Port of rule 3?"));
                ask(&url, &model, messages, &none);
            }
            let mut messages = same.messages.clone();
            let question = message("user", &format!("Port of rule {step}?"));
            let start = Instant::now();
            let prompt = Prompt {
                messages: [&same.messages[..], &[question.clone()]].concat(),
                ..same.clone()
            };
            let lease = pool.find("uid:1", &prompt, Instant::now()).unwrap();
            let found = start.elapsed().as_millis() as u64;
            let fields = lease
                .as_ref()
                .map_or(none.clone(), |it| it.request_fields.clone());
            messages.extend(lease.iter().flat_map(|it| it.first_turn.clone()));
            messages.push(question);
            let done = ask(&url, &model, messages, &fields);
            println!("{with} {step}: {done:?}, found in {found} ms");
            if let Some(lease) = lease {
                let what = Use {
                    prompt_tokens: Some(done.0),
                    cached_tokens: Some(done.1),
                    prompt_ms: Some(done.2),
                };
                pool.touch("uid:1", &lease.lease_id, what, Instant::now())
                    .unwrap();
            }
            (tokens, cached, ms) = (tokens + done.0, cached + done.1, ms + done.2 + found);
        }
        println!("lease {with}: {tokens} tokens, {cached} not read again, {ms} ms in all");
    }
    println!("{}", to_json_string(&pool.status("uid:1", Instant::now())));
}
