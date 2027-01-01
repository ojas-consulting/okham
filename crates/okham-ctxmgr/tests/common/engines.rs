//! Stand-ins for model engines. They answer as the documentation of the real ones says, and have
//! a "model" whose tokens are words. What they cannot show is whether the documentation is right.

#![allow(dead_code)] // no test uses all of it

use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// What it pretends to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum As {
    /// llama.cpp server, b13368.
    Llama,
    /// The same with a model that cannot take back what it has read.
    LlamaHybrid,
    /// vLLM 0.36.0.
    Vllm,
    /// SGLang 1.0.1 with `--enable-session-radix-cache`.
    Sglang,
    /// Strata 0.1.94: goes on only from where an earlier prompt ended.
    Strata,
    /// Something that keeps nothing.
    Forgetful,
    /// Something that keeps prefixes, but says nothing about it.
    Silent,
}

pub struct State {
    pub slots: Vec<Vec<String>>,
    pub busy: Vec<bool>,
    /// The number of the last request.
    pub tasks: Vec<i64>,
    /// With `--slot-save-path`.
    pub files: Option<HashMap<String, Vec<String>>>,
    /// What others have: salt and words.
    pub cache: Vec<(String, Vec<String>)>,
    pub closed: Vec<String>,
    /// Of 1000 tokens, in percent.
    pub full: u64,
    /// The paths that were asked, and the bodies.
    pub asked: Vec<(String, Json)>,
    /// The key that it wants.
    pub key: Option<String>,
}

pub struct Fake {
    pub url: String,
    state: Arc<Mutex<State>>,
}

impl Fake {
    pub fn new(what: As) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            slots: vec![Vec::new(); 2],
            busy: vec![false; 2],
            tasks: vec![-1; 2],
            files: Some(HashMap::new()),
            cache: Vec::new(),
            closed: Vec::new(),
            full: 0,
            asked: Vec::new(),
            key: None,
        }));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let state = Arc::clone(&shared);
                std::thread::spawn(move || serve(what, &state, stream.unwrap()));
            }
        });
        Self { url, state }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Somebody else uses all slots.
    pub fn others(&self) {
        let mut state = self.state();
        state.slots = vec![vec!["other".to_string()]; 2];
        state.tasks.iter_mut().for_each(|task| *task += 1);
    }

    /// The bodies of the chats that were asked.
    pub fn chats(&self) -> Vec<Json> {
        let state = self.state();
        let chats = state
            .asked
            .iter()
            .filter(|it| it.0 == "/v1/chat/completions");
        chats.map(|it| it.1.clone()).collect()
    }
}

fn serve(what: As, state: &Mutex<State>, stream: TcpStream) {
    let mut reader = BufReader::new(stream);
    let (mut line, mut length, mut key) = (String::new(), 0, None);
    reader.read_line(&mut line).unwrap();
    let path = line.split(' ').nth(1).unwrap_or("").to_string();
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap() <= 2 {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.trim().parse().unwrap();
        }
        if let Some(value) = line.strip_prefix("Authorization: Bearer ") {
            key = Some(value.trim().to_string());
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body = parse_json(&String::from_utf8(body).unwrap()).unwrap_or(Json::Null);
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    state.asked.push((path.clone(), body.clone()));
    let (status, text) = if state.key.is_some() && state.key != key {
        (401, "{}".to_string())
    } else {
        answer(what, &mut state, &path, &body)
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n",
        text.len()
    );
    let _ = reader.get_mut().write_all((head + &text).as_bytes());
}

fn text(json: &Json, key: &str) -> String {
    json.get(key)
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string()
}

/// As the template of a chat would write it.
fn words(body: &Json) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    if let Some(tools) = body.get("tools") {
        words.push(to_json_string(tools));
    }
    let Some(Json::Array(messages)) = body.get("messages") else {
        panic!("messages")
    };
    for message in messages {
        words.push(format!("<{}>", text(message, "role")));
        words.extend(text(message, "content").split(' ').map(str::to_string));
        words.push("</>".to_string());
    }
    words.push("<assistant>".to_string());
    words
}

fn common(a: &[String], b: &[String]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| a == b).count()
}

fn answer(what: As, state: &mut State, path: &str, body: &Json) -> (u16, String) {
    let ok = |text: &str| (200, text.to_string());
    let none = (404, r#"{"error": "not found"}"#.to_string());
    let is_llama = matches!(what, As::Llama | As::LlamaHybrid);
    match path {
        "/health" if what == As::Strata => {
            ok(r#"{"service":"strata","status":"ok","version":"0.1.94"}"#)
        }
        "/health" if is_llama => ok(r#"{"status": "ok"}"#),
        "/health" => ok(""),
        "/v1/models" => ok(r#"{"object":"list","data":[{"id":"tiny","object":"model"}]}"#),
        "/version" if what == As::Vllm => ok(r#"{"version":"0.36.0"}"#),
        "/metrics" if what == As::Vllm => ok(&format!(
            "# HELP vllm:kv_cache_usage_perc KV-cache usage.\n\
             vllm:kv_cache_usage_perc{{engine=\"0\",model_name=\"tiny\"}} {}\n\
             vllm:cache_config_info{{block_size=\"10\",enable_prefix_caching=\"True\",\
             engine=\"0\",num_gpu_blocks=\"100\"}} 1.0\n",
            state.full as f64 / 100.0
        )),
        "/metrics" if what == As::Sglang => ok(&format!(
            "sglang:token_usage{{model_name=\"tiny\"}} {}\n",
            state.full as f64 / 100.0
        )),
        "/server_info" if what == As::Sglang => ok(
            r#"{"max_total_num_tokens":1000,"version":"1.0.1","disable_radix_cache":false,
                "enable_session_radix_cache":true}"#,
        ),
        "/close_session" if what == As::Sglang => {
            state.closed.push(text(body, "session_id"));
            ok("")
        }
        "/props" if is_llama => ok(
            r#"{"default_generation_settings":{"n_ctx":500},"total_slots":2,"build_info":"b13368-x"}"#,
        ),
        "/slots" if is_llama => {
            let slot = |(busy, task): (&bool, &i64)| {
                json_object([
                    ("is_processing", (*busy).into()),
                    ("id_task", (*task).into()),
                ])
            };
            let slots = state.busy.iter().zip(&state.tasks).map(slot);
            ok(&to_json_string(&Json::Array(slots.collect())))
        }
        "/v1/chat/completions" => chat(what, state, body),
        _ => match path.strip_prefix("/slots/").filter(|_| is_llama) {
            Some(rest) => slot(state, rest, body),
            None => none,
        },
    }
}

fn slot(state: &mut State, rest: &str, body: &Json) -> (u16, String) {
    let (at, what) = rest.split_once("?action=").unwrap();
    let at: usize = at.parse().unwrap();
    if what == "erase" {
        state.slots[at].clear();
        return (200, "{}".to_string());
    }
    let off = r#"{"error":{"code":501,"type":"not_supported_error"}}"#;
    let Some(files) = &mut state.files else {
        return (501, off.to_string());
    };
    let name = text(body, "filename");
    match what {
        "save" => {
            files.insert(name, state.slots[at].clone());
        }
        _ => match files.get(&name) {
            Some(words) => state.slots[at] = words.clone(),
            None => return (400, "{}".to_string()),
        },
    }
    (200, "{}".to_string())
}

fn chat(what: As, state: &mut State, body: &Json) -> (u16, String) {
    assert_eq!(text(body, "model"), "tiny");
    let words = words(body);
    let cached = match what {
        As::Llama | As::LlamaHybrid => {
            let at = body.get("id_slot").and_then(Json::as_i64).unwrap_or(0) as usize;
            state.tasks[at] += 1;
            let had = std::mem::replace(&mut state.slots[at], words.clone());
            match common(&had, &words) {
                part if what == As::LlamaHybrid && part < had.len() => 0,
                part => part,
            }
        }
        As::Strata => {
            let whole = |(_, had): &(String, Vec<String>)| {
                (common(had, &words) == had.len()).then_some(had.len())
            };
            state.cache.iter().filter_map(whole).max().unwrap_or(0)
        }
        As::Forgetful => 0,
        _ => {
            let salt = text(body, "cache_salt");
            let same = state.cache.iter().filter(|(of, _)| *of == salt);
            same.map(|(_, had)| common(had, &words)).max().unwrap_or(0)
        }
    };
    state.cache.push((text(body, "cache_salt"), words.clone()));
    if what == As::Silent {
        std::thread::sleep(Duration::from_millis(4 * (words.len() - cached) as u64));
    }
    let details = match what {
        // Neither says it unless it was started with an option for that.
        As::Vllm | As::Sglang | As::Silent => String::new(),
        _ => format!(r#","prompt_tokens_details":{{"cached_tokens":{cached}}}"#),
    };
    let text = format!(
        r#"{{"choices":[{{"index":0,"message":{{"role":"assistant","content":"Fine"}}}}],
            "usage":{{"prompt_tokens":{},"completion_tokens":1{details}}}}}"#,
        words.len()
    );
    (200, text)
}
