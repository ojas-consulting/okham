//! What a model engine can do about the beginning of a prompt, whichever engine it is
//! (ST-CTX.8).
//!
//! No common engine can pin a beginning in the memory of a GPU. What they offer differs: some
//! write it to a file, some keep the prompts of a session longer than others, most only keep
//! what was used last. So each says what it did: [`Kept`].

use okham_core::ipc::Json;
use std::fmt::Debug;

/// How sure it is that a beginning need not be read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kept {
    /// It will be read again as always.
    No,
    /// The engine has it now, and drops it when it needs the room.
    Likely,
    /// The engine can bring it back, also when it has dropped it.
    Held,
}

/// What an engine can do, as it says itself or as was tried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abilities {
    /// The best that it does.
    pub keeps: Kept,
    /// Whether one beginning can be freed. Without that it goes when its time comes.
    pub frees: bool,
    /// Whether the prompts of one user cannot be found out by another through the time it takes.
    pub separates: bool,
    /// So many it can hold, if there is a limit.
    pub most: Option<usize>,
    /// Its name with the version, if it says one.
    pub version: Option<String>,
}

/// How much an engine can keep, in tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// All of it.
    pub total: u64,
    /// What is in use at the moment, by whomever. Not what is only kept for later.
    pub used: u64,
}

/// What to add to a request.
pub type Extra = Vec<(String, Json)>;

/// The beginning of a prompt, as the engine gets it.
#[derive(Debug, Clone, PartialEq)]
pub struct Prompt {
    /// Which model. Without it the one that the engine has.
    pub model: Option<String>,
    /// `messages` of a chat.
    pub messages: Vec<Json>,
    /// `tools` of a chat. They come before the messages, so they are a part of the beginning.
    pub tools: Option<Json>,
}

/// What an engine did with a beginning.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// Whether it still has it.
    pub kept: Kept,
    /// How long the beginning is.
    pub tokens: u64,
    /// The time it took to read it, in seconds.
    pub seconds: f64,
    /// What to add to each request, so that the engine finds it.
    pub fields: Extra,
    /// Messages that have to follow the beginning in each request. Some engines only go on
    /// from where an earlier conversation ended.
    pub first_turn: Vec<Json>,
}

/// A model engine. An error is a sentence for whoever looks after it.
pub trait Engine: Debug + Send + Sync {
    /// What the kind is called.
    fn name(&self) -> String;

    /// What it can do.
    ///
    /// # Errors
    ///
    /// If it does not answer.
    fn abilities(&self) -> Result<Abilities, String>;

    /// How full it is, or `None` if it does not say.
    ///
    /// # Errors
    ///
    /// If it does not answer.
    fn room(&self) -> Result<Option<Room>, String>;

    /// Read this, and keep it under this name as well as can be done. `owner` is something that
    /// nobody else knows. This takes as long as reading a prompt.
    ///
    /// # Errors
    ///
    /// If it does not do it.
    fn read(&self, prompt: &Prompt, name: &str, owner: &str) -> Result<Read, String>;

    /// It is about to be used: see to it that it is there, and say what to add to the request.
    /// `lost`: it was not found last time.
    ///
    /// # Errors
    ///
    /// If it does not answer.
    fn ready(&self, name: &str, lost: bool) -> Result<(Kept, Extra), String>;

    /// A request that began with it is done. Whoever remembers this can see later whether others
    /// were there in between.
    fn used(&self, _name: &str) {}

    /// It is not needed any more. Returns whether its room is free now.
    ///
    /// # Errors
    ///
    /// If it does not answer.
    fn free(&self, name: &str) -> Result<bool, String>;
}

/// For a machine without a model engine, or whose models are elsewhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEngine;

impl Engine for NoEngine {
    fn name(&self) -> String {
        "none".to_string()
    }

    fn abilities(&self) -> Result<Abilities, String> {
        Ok(Abilities {
            keeps: Kept::No,
            frees: false,
            separates: true,
            most: None,
            version: None,
        })
    }

    fn room(&self) -> Result<Option<Room>, String> {
        Ok(None)
    }

    fn read(&self, _: &Prompt, _: &str, _: &str) -> Result<Read, String> {
        Ok(Read {
            kept: Kept::No,
            tokens: 0,
            seconds: 0.0,
            fields: Vec::new(),
            first_turn: Vec::new(),
        })
    }

    fn ready(&self, _: &str, _: bool) -> Result<(Kept, Extra), String> {
        Ok((Kept::No, Vec::new()))
    }

    fn free(&self, _: &str) -> Result<bool, String> {
        Ok(true)
    }
}

/// An engine that is not there, for tests.
pub mod mock {
    use super::{Abilities, Engine, Extra, Kept, Prompt, Read, Room};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    /// What it does and has.
    #[derive(Debug)]
    pub struct State {
        /// All of its room, in tokens.
        pub total: u64,
        /// What somebody else takes.
        pub others: u64,
        /// It answers nothing.
        pub fails: bool,
        /// Freeing one takes so long.
        pub takes: Duration,
        /// Reading one takes so long.
        pub reads: Duration,
        /// How well it keeps.
        pub keeps: Kept,
        /// Name and tokens of what it has.
        pub kept: Vec<(String, u64)>,
        /// The names that were asked to be ready although they were lost.
        pub restored: Vec<String>,
        /// So many it holds at most.
        pub most: Option<usize>,
    }

    /// A clone is the same engine.
    #[derive(Debug, Clone)]
    pub struct MockEngine(Arc<Mutex<State>>);

    impl MockEngine {
        /// With room for so many tokens. A beginning has ten for each message.
        #[must_use]
        pub fn new(total: u64) -> Self {
            Self(Arc::new(Mutex::new(State {
                total,
                others: 0,
                fails: false,
                takes: Duration::ZERO,
                reads: Duration::ZERO,
                keeps: Kept::Likely,
                kept: Vec::new(),
                restored: Vec::new(),
                most: None,
            })))
        }

        /// To look at it and to change it.
        pub fn state(&self) -> MutexGuard<'_, State> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn answering(&self) -> Result<MutexGuard<'_, State>, String> {
            let state = self.state();
            match state.fails {
                true => Err("the model server does not answer".to_string()),
                false => Ok(state),
            }
        }
    }

    impl Engine for MockEngine {
        fn name(&self) -> String {
            "mock".to_string()
        }

        fn abilities(&self) -> Result<Abilities, String> {
            let state = self.answering()?;
            Ok(Abilities {
                keeps: state.keeps,
                frees: true,
                separates: true,
                most: state.most,
                version: Some("mock 1".to_string()),
            })
        }

        fn room(&self) -> Result<Option<Room>, String> {
            let state = self.answering()?;
            let used = state.others + state.kept.iter().map(|(_, tokens)| tokens).sum::<u64>();
            let total = state.total;
            Ok(Some(Room { total, used }))
        }

        fn read(&self, prompt: &Prompt, name: &str, owner: &str) -> Result<Read, String> {
            let time = self.answering()?.reads;
            std::thread::sleep(time);
            let mut state = self.answering()?;
            let tokens = 10 * prompt.messages.len() as u64;
            state.kept.push((name.to_string(), tokens));
            Ok(Read {
                kept: state.keeps,
                tokens,
                seconds: 2.0,
                fields: vec![("salt".to_string(), owner.into())],
                first_turn: Vec::new(),
            })
        }

        fn ready(&self, name: &str, lost: bool) -> Result<(Kept, Extra), String> {
            let mut state = self.answering()?;
            if lost {
                state.restored.push(name.to_string());
            }
            let has = state.kept.iter().any(|(kept, _)| kept == name);
            Ok((if has { state.keeps } else { Kept::No }, Vec::new()))
        }

        fn free(&self, name: &str) -> Result<bool, String> {
            let time = self.answering()?.takes;
            std::thread::sleep(time);
            self.answering()?.kept.retain(|(kept, _)| kept != name);
            Ok(true)
        }
    }
}
