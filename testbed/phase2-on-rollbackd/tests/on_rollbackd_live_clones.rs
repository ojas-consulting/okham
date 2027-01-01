//! The unchanged `live_clones.rs` of `okham-planbus`, with the clones of `rollbackd`.

#![cfg(target_os = "linux")]

extern crate phase2_on_rollbackd as okham_planbus;

#[path = "../../../crates/okham-planbus/tests/live_clones.rs"]
mod unchanged;
