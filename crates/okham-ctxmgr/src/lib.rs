//! `ctxmgr`: the memory plane (L5).
//!
//! An agent has room for little text at a time, and forgets everything else. This keeps short
//! notes on the machine, finds the ones that matter for a step, packs them into as many tokens
//! as there is room for, and throws them out when what they say is no longer true.
//!
//! | Module | Story |
//! |---|---|
//! | [`item`], [`lease`] | ST-CTX.1: the records |
//! | [`store`] | ST-CTX.2: notes that stay |
//! | [`search`] | ST-CTX.3: finding them again |
//! | [`archive`], [`shelf`] | ST-CTX.4: what no longer holds makes room |
//! | [`assemble`], [`tokens`] | ST-CTX.5: what fits into the window for a step |
//! | [`compact`] | ST-CTX.6: several notes become one that is shorter |
//! | [`outdated`] | ST-CTX.7: a note does not outlive what it is about |
//! | [`kv`], [`engine`], [`engines`] | ST-CTX.8 and 9: a model engine keeps the beginning of a prompt ready |
//! | [`service`] | ST-CTX.10: the methods of `ctxmgrd` |
//! | [`cli`] | ST-CTX.11: the `ctx` command |

#![cfg(target_os = "linux")]

pub mod archive;
pub mod assemble;
pub mod cli;
pub mod compact;
pub mod engine;
pub mod engines;
mod http;
pub mod item;
pub mod kv;
pub mod lease;
pub mod outdated;
mod read;
pub mod search;
pub mod service;
pub mod shelf;
pub mod store;
pub mod tokens;
