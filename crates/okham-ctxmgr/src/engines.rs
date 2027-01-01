//! The model engines that ctxmgrd can ask (ST-CTX.8): what each offers for the beginning of a
//! prompt, as its own documentation describes it.
//!
//! | Engine | Read of | What it offers | So a lease is |
//! |---|---|---|---|
//! | llama.cpp server | v1.2.0 (b13368) | slots that a request can choose, and that can be saved to a file, restored and erased | `held` with `--slot-save-path`, otherwise `likely` |
//! | vLLM | v0.36.0 | a cache of prefixes for all, apart for each `cache_salt` | `likely` |
//! | SGLang | v1.0.1 | a radix tree for all, apart for each `cache_salt`; a session is dropped later than the rest | `likely` |
//! | any other with the API of OpenAI | | nothing that is written down, so it is tried out | `likely` if the trial says so |
//!
//! No one of them can pin something in the memory of the GPU, and vLLM and SGLang can only
//! forget everything at once, which would be at the cost of everybody.

use crate::engine::{Abilities, Engine, Extra, Kept, Prompt, Read, Room};
use crate::http::{Http, SILENT, SOON};
use crate::kv::Limits;
use crate::read::Fields;
use okham_core::ipc::{json_object, parse_json, Json};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The most that reading a beginning can take.
const PATIENCE: Duration = Duration::from_secs(600);
/// The most that a file of a slot can take.
const FILE_PATIENCE: Duration = Duration::from_secs(60);
/// Shorter beginnings are read at once, and say nothing about the engine.
const WORTH: u64 = 64;
/// If the engine does not count, a beginning that takes less than this says nothing.
const SLOW: f64 = 0.3;
/// So many files of slots, unless somebody says otherwise. Each can have some 100 MB.
const FILES: usize = 4;
/// Their names. They are used again, since the server cannot delete them.
const FILE: &str = "okham-ctxmgrd";

/// Which kind of engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The server of llama.cpp.
    LlamaCpp,
    /// vLLM.
    Vllm,
    /// SGLang.
    Sglang,
    /// Any other that knows `/v1/chat/completions`.
    OpenAi,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::LlamaCpp, Kind::Vllm, Kind::Sglang, Kind::OpenAi];

    /// What it is called.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Kind::LlamaCpp => "llama.cpp",
            Kind::Vllm => "vllm",
            Kind::Sglang => "sglang",
            Kind::OpenAi => "openai",
        }
    }
}

/// Where the engine is, and how much of it may be used.
#[derive(Debug, Clone)]
pub struct Settings {
    http: Http,
    /// Without it, it is found out.
    kind: Option<Kind>,
    model: Option<String>,
    files: usize,
    /// How much of the engine may be used.
    pub limits: Limits,
}

impl Settings {
    /// Read them: `{"url": "http://127.0.0.1:8080"}`, and `engine`, `model`, `key_file`,
    /// `files`, `pool_cap_pct` and `high_pct` if needed.
    ///
    /// # Errors
    ///
    /// Names the setting that is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let json = parse_json(text).map_err(|error| error.to_string())?;
        let known = [
            "url",
            "engine",
            "model",
            "key_file",
            "files",
            "pool_cap_pct",
            "high_pct",
        ];
        let fields = Fields::of(&json, &known)?;
        let number = |key: &str, usual: u64, most: u64| match fields.get(key) {
            None => Ok(usual),
            Some(_) => match fields.number(key)? {
                number if (1..=most).contains(&number) => Ok(number),
                _ => Err(format!("{key}: has to be 1 to {most}")),
            },
        };
        let text = |key: &str| fields.get(key).map(|_| fields.text(key)).transpose();
        let kind = match text("engine")? {
            None | Some("auto") => None,
            Some(name) => {
                let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name);
                let names = Kind::ALL.map(Kind::name).join(", ");
                Some(kind.ok_or(format!("engine: has to be auto, {names}"))?)
            }
        };
        let key = |path: &str| {
            let key = std::fs::read_to_string(path).map_err(|error| format!("key_file: {error}"));
            key.map(|key| key.trim().to_string())
        };
        let key = text("key_file")?.map(key).transpose()?;
        let http = Http::new(fields.text("url")?, key).ok_or(
            "url: has to be http://127.0.0.1:PORT, http://[::1]:PORT or http://localhost:PORT, \
             and a key has to be one word",
        )?;
        let usual = Limits::default();
        Ok(Self {
            http,
            kind,
            model: text("model")?.map(str::to_string),
            files: number("files", FILES as u64, 64)? as usize,
            limits: Limits {
                pool_cap_pct: number("pool_cap_pct", usual.pool_cap_pct, 100)?,
                high_pct: number("high_pct", usual.high_pct, 100)?,
            },
        })
    }

    /// Read them from a file.
    ///
    /// # Errors
    ///
    /// If it cannot be read, or something in it is wrong.
    pub fn open(path: &PathBuf) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string());
        let settings = text.and_then(|text| Self::parse(&text));
        settings.map_err(|error| format!("{}: {error}", path.display()))
    }
}

/// How a beginning is found again.
#[derive(Debug, Clone, PartialEq)]
enum Way {
    /// Whatever follows it.
    Prefix,
    /// Only if what follows begins as it did the first time: with this.
    Turns(Vec<Json>),
    /// Never.
    Not,
}

/// What was found out about the engine.
#[derive(Debug, Clone)]
struct Known {
    kind: Kind,
    /// What it calls itself, if that is not `kind`.
    says: Option<String>,
    version: Option<String>,
    /// It keeps something at all, as far as it says.
    caches: bool,
    /// The slots of llama.cpp, or the room of SGLang in tokens.
    slots: Vec<Slot>,
    room: u64,
    /// SGLang keeps sessions longer.
    sessions: bool,
    /// The slots can be saved. `None`: not tried yet.
    saves: Option<bool>,
    files: Vec<Option<String>>,
    way: Option<Way>,
}

#[derive(Debug, Clone, Default)]
struct Slot {
    /// The lease that was there last.
    name: Option<String>,
    /// When, as a number that grows.
    turn: u64,
    /// What the server had done last there when the lease was read or used. If that has changed,
    /// somebody else was there.
    task: Option<i64>,
}

/// An engine that is asked over HTTP.
#[derive(Debug)]
pub struct Server {
    settings: Settings,
    /// Only while it answers. One that was started again has forgotten everything.
    known: Mutex<Option<Known>>,
}

/// What was said about one short request.
struct Said {
    tokens: u64,
    cached: Option<u64>,
    seconds: f64,
    reply: String,
}

impl Said {
    /// Whether what `first` had read was not read again.
    fn reuses(&self, first: &Said) -> bool {
        match self.cached {
            Some(cached) => cached * 2 >= first.tokens,
            None => first.seconds >= SLOW && self.seconds * 2.0 < first.seconds,
        }
    }
}

impl Server {
    /// The engine that `settings` name. It is not asked yet: it can start later than ctxmgrd.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            known: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Known>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is known about the engine. The first time it is asked.
    fn known(&self) -> Result<Known, String> {
        if let Some(known) = &*self.lock() {
            return Ok(known.clone());
        }
        let known = self.meet()?;
        Ok(self.lock().insert(known).clone())
    }

    fn change(&self, change: impl FnOnce(&mut Known)) {
        if let Some(known) = &mut *self.lock() {
            change(known);
        }
    }

    /// If it does not answer, it is met again next time.
    fn heard<T>(&self, answer: Result<T, String>) -> Result<T, String> {
        if matches!(&answer, Err(why) if why.starts_with(SILENT)) {
            *self.lock() = None;
        }
        answer
    }

    fn get(&self, path: &str) -> Result<Option<Json>, String> {
        let answer = self.settings.http.get(path)?;
        Ok(answer.good().ok())
    }

    fn metrics(&self) -> Result<Option<String>, String> {
        let answer = self.settings.http.get("/metrics")?;
        Ok((answer.status == 200).then_some(answer.text))
    }

    /// Find out who it is.
    fn meet(&self) -> Result<Known, String> {
        let mut known = Known {
            kind: Kind::OpenAi,
            says: None,
            version: None,
            caches: true,
            slots: Vec::new(),
            room: 0,
            sessions: false,
            saves: None,
            files: vec![None; self.settings.files],
            way: None,
        };
        let is_open = |kind: Kind| self.settings.kind.map_or(true, |it| it == kind);
        let text =
            |json: &Json, key: &str| json.get(key).and_then(Json::as_str).map(str::to_string);
        // Whoever says its name is that one, whatever else it imitates.
        let health = self.get("/health")?;
        if let Some(name) = health.as_ref().and_then(|it| text(it, "service")) {
            if is_open(Kind::OpenAi) {
                known.says = Some(name);
                known.version = health.as_ref().and_then(|it| text(it, "version"));
                return Ok(known);
            }
        }
        if is_open(Kind::Sglang) {
            if let Some(info) = self.get("/server_info")? {
                let says = |key: &str| info.get(key) == Some(&Json::Bool(true));
                if let Some(room) = number(&info, "max_total_num_tokens") {
                    known.kind = Kind::Sglang;
                    known.version = text(&info, "version");
                    known.room = room;
                    known.caches = !says("disable_radix_cache");
                    known.sessions = says("enable_session_radix_cache");
                    return Ok(known);
                }
            }
        }
        if is_open(Kind::LlamaCpp) {
            if let Some(props) = self.get("/props")? {
                if let Some(slots) = number(&props, "total_slots") {
                    let one = props.get("default_generation_settings");
                    known.kind = Kind::LlamaCpp;
                    known.version = text(&props, "build_info");
                    known.slots = vec![Slot::default(); slots.min(1024) as usize];
                    known.room = one.and_then(|it| number(it, "n_ctx")).unwrap_or(0) * slots;
                    return Ok(known);
                }
            }
        }
        if is_open(Kind::Vllm) {
            let metrics = self.metrics()?.filter(|text| text.contains("\nvllm:"));
            if let Some(metrics) = metrics {
                let has = |key: &str| label(&metrics, key);
                let count = |key: &str| has(key)?.parse::<u64>().ok();
                known.kind = Kind::Vllm;
                known.version = self.get("/version")?.and_then(|it| text(&it, "version"));
                known.caches = has("enable_prefix_caching") != Some("False");
                known.room =
                    count("num_gpu_blocks").unwrap_or(0) * count("block_size").unwrap_or(0);
                return Ok(known);
            }
        }
        if !is_open(Kind::OpenAi) {
            let kind = self.settings.kind.map_or("", Kind::name);
            return Err(format!("the model server is not {kind}"));
        }
        if self.get("/v1/models")?.is_none() {
            return Err("the model server does not know /v1/models".to_string());
        }
        Ok(known)
    }

    /// Have `prompt` read with `more` behind it, and one token written.
    fn chat(&self, prompt: &Prompt, more: &[Json], fields: &Extra) -> Result<Said, String> {
        let model = match prompt.model.clone().or(self.settings.model.clone()) {
            Some(model) => Some(model),
            None => self.model()?,
        };
        let messages = prompt.messages.iter().chain(more).cloned().collect();
        let mut body = vec![
            ("messages".to_string(), Json::Array(messages)),
            ("max_tokens".to_string(), 1.into()),
            ("temperature".to_string(), 0.into()),
        ];
        body.extend(model.map(|model| ("model".to_string(), model.into())));
        body.extend(
            prompt
                .tools
                .clone()
                .map(|tools| ("tools".to_string(), tools)),
        );
        body.extend(fields.iter().cloned());
        let start = Instant::now();
        let path = "/v1/chat/completions";
        let answer = self
            .settings
            .http
            .post(path, &Json::Object(body), PATIENCE)?;
        let answer = answer.good()?;
        let seconds = start.elapsed().as_secs_f64();
        let usage = answer.get("usage");
        let tokens = usage.and_then(|usage| number(usage, "prompt_tokens"));
        let timings = answer.get("timings").and_then(|it| number(it, "cache_n"));
        let details = usage.and_then(|usage| usage.get("prompt_tokens_details"));
        let cached = details.and_then(|it| number(it, "cached_tokens"));
        let reply = match answer.get("choices") {
            Some(Json::Array(choices)) => choices.first().and_then(|one| one.get("message")),
            _ => None,
        };
        let reply = reply.and_then(|message| message.get("content")?.as_str());
        Ok(Said {
            tokens: tokens.ok_or("the model server does not say how long the prompt was")?,
            cached: cached.or(timings),
            seconds,
            reply: reply
                .filter(|text| !text.is_empty())
                .unwrap_or("OK")
                .to_string(),
        })
    }

    fn model(&self) -> Result<Option<String>, String> {
        let models = self.get("/v1/models")?;
        let first = models.as_ref().and_then(|models| match models.get("data") {
            Some(Json::Array(all)) => all.first()?.get("id")?.as_str(),
            _ => None,
        });
        Ok(first.map(str::to_string))
    }

    /// Whether, and how, a beginning is found again. `first` was the request that read it, and
    /// `back` brings the engine back to where it was then, if it can do that.
    fn try_out(
        &self,
        prompt: &Prompt,
        first: &Said,
        fields: &Extra,
        back: &dyn Fn() -> Result<(), String>,
    ) -> Result<Way, String> {
        back()?;
        if self
            .chat(prompt, &[user("What now?")], fields)?
            .reuses(first)
        {
            return Ok(Way::Prefix);
        }
        // Some only go on from where a prompt ended, and that was behind the first question.
        let turn = first_turn(&first.reply);
        let mut reused = false;
        for question in ["What now?", "And then?"] {
            back()?;
            let next = [&turn[..], &[user(question)]].concat();
            // The second one counts: it branches off.
            reused = self.chat(prompt, &next, fields)?.reuses(first);
        }
        if !reused {
            return Ok(Way::Not);
        }
        Ok(Way::Turns(turn))
    }

    /// The way of this engine. It is tried out once, with the first beginning that is worth it.
    fn way(
        &self,
        known: &Known,
        prompt: &Prompt,
        first: &Said,
        fields: &Extra,
        back: &dyn Fn() -> Result<(), String>,
    ) -> Result<Way, String> {
        let says_enough =
            first.tokens >= WORTH && (first.cached.is_some() || first.seconds >= SLOW);
        match &known.way {
            Some(Way::Turns(_)) => Ok(Way::Turns(first_turn(&first.reply))),
            Some(way) => Ok(way.clone()),
            None if !says_enough => Ok(Way::Not),
            None => {
                let way = self.try_out(prompt, first, fields, back)?;
                self.change(|known| known.way = Some(way.clone()));
                Ok(way)
            }
        }
    }

    /// For each slot whether it works on something, and what it did last. Nothing if the server
    /// does not tell.
    fn slots(&self) -> Result<Vec<(bool, Option<i64>)>, String> {
        let Some(Json::Array(slots)) = self.get("/slots")? else {
            return Ok(Vec::new());
        };
        let is_busy = |slot: &Json| slot.get("is_processing") == Some(&Json::Bool(true));
        let task = |slot: &Json| slot.get("id_task")?.as_i64();
        Ok(slots
            .iter()
            .map(|slot| (is_busy(slot), task(slot)))
            .collect())
    }

    /// The slot for a lease: where it is, or else one that nobody works with, the one that was
    /// chosen longest ago. Says whether the lease is there already.
    fn choose(&self, name: &str) -> Result<(usize, bool), String> {
        let slots = self.slots()?;
        let mut known = self.lock();
        let known = known.as_mut().ok_or("the model server was started again")?;
        let turn = 1 + known.slots.iter().map(|slot| slot.turn).max().unwrap_or(0);
        let rank = |(at, slot): &(usize, &mut Slot)| {
            let is_there = slot.name.as_deref() == Some(name);
            let is_busy = slots.get(*at).is_some_and(|slot| slot.0);
            (is_busy, !is_there, slot.turn)
        };
        let (at, slot) = known
            .slots
            .iter_mut()
            .enumerate()
            .min_by_key(rank)
            .ok_or("no slots")?;
        let now = slots.get(at).and_then(|slot| slot.1);
        let is_as_it_was = slot.task.is_none() || slot.task == now;
        let was_there = slot.name.as_deref() == Some(name) && is_as_it_was;
        *slot = Slot {
            name: Some(name.to_string()),
            turn,
            task: None,
        };
        Ok((at, was_there))
    }

    /// Save, restore or erase a slot. Returns whether the server did it.
    fn slot(&self, at: usize, what: &str, file: Option<usize>) -> Result<bool, String> {
        let body = match file {
            Some(file) => json_object([("filename", format!("{FILE}-{file}").into())]),
            None => Json::Object(Vec::new()),
        };
        let path = format!("/slots/{at}?action={what}");
        let answer = self.settings.http.post(&path, &body, FILE_PATIENCE)?;
        Ok(answer.good().is_ok())
    }

    /// Have the slot saved, if the server can do that.
    fn save(&self, known: &Known, at: usize, name: &str) -> Result<bool, String> {
        let free = known.files.iter().position(Option::is_none);
        let Some(file) = free.filter(|_| known.saves != Some(false)) else {
            return Ok(false);
        };
        let saved = self.slot(at, "save", Some(file))?;
        self.change(|known| {
            known.saves = Some(saved);
            known.files[file] = saved.then(|| name.to_string());
        });
        Ok(saved)
    }

    fn read_into_slot(&self, known: &Known, prompt: &Prompt, name: &str) -> Result<Read, String> {
        let (at, _) = self.choose(name)?;
        let fields: Extra = vec![("id_slot".to_string(), at.into())];
        let first = self.chat(prompt, &[user(".")], &fields)?;
        // Now, before anything else is asked: some can only go on from exactly here.
        let mut saved = self.save(known, at, name)?;
        let file = self.file(name);
        let restore = || self.slot(at, "restore", file).map(|_| ());
        let mut way = match saved {
            true => self.way(known, prompt, &first, &fields, &restore)?,
            false => self.way(known, prompt, &first, &fields, &nothing)?,
        };
        if saved && known.way.is_none() && way == Way::Not {
            // Perhaps only the file is of no use.
            saved = false;
            self.change(|known| (known.saves, known.way) = (Some(false), None));
            way = self.way(known, prompt, &first, &fields, &nothing)?;
        }
        self.used(name);
        Ok(result(way, first, fields, saved))
    }

    fn file(&self, name: &str) -> Option<usize> {
        let known = self.lock();
        let mut files = known.as_ref()?.files.iter();
        files.position(|file| file.as_deref() == Some(name))
    }
}

fn nothing() -> Result<(), String> {
    Ok(())
}

/// What came of reading a beginning.
fn result(way: Way, first: Said, fields: Extra, held: bool) -> Read {
    let kept = match (&way, held) {
        (Way::Not, _) => Kept::No,
        (_, true) => Kept::Held,
        (_, false) => Kept::Likely,
    };
    Read {
        kept,
        tokens: first.tokens,
        seconds: first.seconds,
        fields,
        first_turn: if let Way::Turns(turn) = way {
            turn
        } else {
            Vec::new()
        },
    }
}

fn message(role: &str, text: &str) -> Json {
    json_object([("role", role.into()), ("content", text.into())])
}

fn user(text: &str) -> Json {
    message("user", text)
}

/// The question that a beginning is read with, and what was said to it.
fn first_turn(reply: &str) -> Vec<Json> {
    vec![user("."), message("assistant", reply)]
}

fn number(json: &Json, key: &str) -> Option<u64> {
    json.get(key)?.as_i64()?.try_into().ok()
}

/// The value of a label of `vllm:cache_config_info`.
fn label<'a>(metrics: &'a str, key: &str) -> Option<&'a str> {
    let mut lines = metrics.lines();
    let line = lines.find(|line| line.starts_with("vllm:cache_config_info{"))?;
    let (_, rest) = line.split_once(&format!("{key}=\""))?;
    Some(rest.split_once('"')?.0)
}

/// The highest value of a gauge, over all parts of the engine.
fn gauge(metrics: &str, name: &str) -> Option<f64> {
    let values = metrics.lines().filter_map(|line| {
        let rest = line.strip_prefix(name)?;
        let rest = rest.starts_with(['{', ' ']).then_some(rest)?;
        rest.rsplit(' ').next()?.parse::<f64>().ok()
    });
    values.reduce(f64::max)
}

impl Engine for Server {
    fn name(&self) -> String {
        let known = self.lock();
        match (&*known, self.settings.kind) {
            (Some(known), _) => {
                let kind = known.kind.name().to_string();
                known.says.clone().unwrap_or(kind)
            }
            (None, Some(kind)) => kind.name().to_string(),
            (None, None) => "unknown".to_string(),
        }
    }

    fn abilities(&self) -> Result<Abilities, String> {
        let known = self.known()?;
        let saves = known.kind == Kind::LlamaCpp && known.saves != Some(false);
        let keeps = match known.way {
            _ if !known.caches => Kept::No,
            Some(Way::Not) => Kept::No,
            _ if saves => Kept::Held,
            _ => Kept::Likely,
        };
        Ok(Abilities {
            keeps,
            frees: known.kind == Kind::LlamaCpp,
            separates: matches!(known.kind, Kind::Vllm | Kind::Sglang),
            most: saves.then_some(known.files.len()),
            version: known.version,
        })
    }

    fn room(&self) -> Result<Option<Room>, String> {
        let known = self.known()?;
        let total = known.room;
        let part = |used: f64| (used.clamp(0.0, 1.0) * total as f64) as u64;
        let used = match known.kind {
            _ if total == 0 => None,
            Kind::OpenAi => None,
            Kind::LlamaCpp => {
                let slots = self.heard(self.slots())?;
                let count = slots.iter().filter(|slot| slot.0).count();
                Some(part(count as f64 / known.slots.len().max(1) as f64))
            }
            Kind::Vllm | Kind::Sglang => {
                let name = match known.kind {
                    Kind::Vllm => "vllm:kv_cache_usage_perc",
                    _ => "sglang:token_usage",
                };
                let metrics = self.heard(self.metrics())?;
                metrics.and_then(|text| gauge(&text, name)).map(part)
            }
        };
        Ok(used.map(|used| Room { total, used }))
    }

    fn read(&self, prompt: &Prompt, name: &str, owner: &str) -> Result<Read, String> {
        let known = self.known()?;
        let text = |key: &str, value: &str| (key.to_string(), Json::from(value));
        let read = match known.kind {
            Kind::LlamaCpp => self.read_into_slot(&known, prompt, name),
            Kind::OpenAi => {
                let fields = Vec::new();
                let first = self.chat(prompt, &[user(".")], &fields);
                first.and_then(|first| {
                    let way = self.way(&known, prompt, &first, &fields, &nothing)?;
                    Ok(result(way, first, fields, false))
                })
            }
            Kind::Vllm | Kind::Sglang => {
                let mut fields = vec![text("cache_salt", owner)];
                if known.sessions {
                    fields.push(text("session_id", name));
                }
                // Both say that they find any prefix again, so there is nothing to try out.
                let first = self.chat(prompt, &[user(".")], &fields);
                first.map(|first| result(Way::Prefix, first, fields, false))
            }
        };
        self.heard(read)
    }

    fn ready(&self, name: &str, lost: bool) -> Result<(Kept, Extra), String> {
        let known = self.known()?;
        if known.kind != Kind::LlamaCpp {
            return Ok((Kept::Likely, Vec::new()));
        }
        let (at, was_there) = self.heard(self.choose(name))?;
        let fields = vec![("id_slot".to_string(), at.into())];
        let file = self.file(name);
        // If only an exact end is of use, the last request has gone on from there.
        let moved = matches!(known.way, Some(Way::Turns(_)));
        if file.is_some() && (!was_there || lost || moved) {
            let restored = self.heard(self.slot(at, "restore", file))?;
            let kept = if restored { Kept::Held } else { Kept::No };
            return Ok((kept, fields));
        }
        Ok(match (file, was_there) {
            (Some(_), _) => (Kept::Held, fields),
            (None, true) => (Kept::Likely, fields),
            // Somebody else has the slot now.
            (None, false) => (Kept::No, fields),
        })
    }

    fn used(&self, name: &str) {
        // Only while it is known: this is no reason to look for the server.
        let is_slot = |slot: &Slot| slot.name.as_deref() == Some(name);
        let known = self
            .lock()
            .as_ref()
            .map(|known| known.slots.iter().position(is_slot));
        let Some(Some(at)) = known else {
            return;
        };
        if let Ok(slots) = self.slots() {
            let task = slots.get(at).and_then(|slot| slot.1);
            self.change(|known| {
                known
                    .slots
                    .iter_mut()
                    .skip(at)
                    .take(1)
                    .for_each(|it| it.task = task)
            });
        }
    }

    fn free(&self, name: &str) -> Result<bool, String> {
        let known = self.known()?;
        if known.sessions {
            let body = json_object([("session_id", name.into())]);
            let closed = self.settings.http.post("/close_session", &body, SOON);
            self.heard(closed)?;
        }
        if known.kind != Kind::LlamaCpp {
            return Ok(false);
        }
        let file = self.file(name);
        let slots = known.slots.iter().enumerate();
        // More than one, if the first was busy when it was needed again.
        for (at, _) in slots.filter(|(_, slot)| slot.name.as_deref() == Some(name)) {
            self.heard(self.slot(at, "erase", None))?;
            // The file cannot be deleted, but it can be written again without the prompt.
            if file.is_some() {
                self.heard(self.slot(at, "save", file))?;
            }
        }
        self.change(|known| {
            for slot in &mut known.slots {
                slot.name = slot.name.take().filter(|it| it != name);
            }
            if let Some(file) = file {
                known.files[file] = None;
            }
        });
        Ok(true)
    }
}
