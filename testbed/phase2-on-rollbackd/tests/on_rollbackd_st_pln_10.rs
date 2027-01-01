//! The unchanged `st_pln_10.rs` of `okham-planbus`, with the clones of `rollbackd`.

#![cfg(target_os = "linux")]

extern crate phase2_on_rollbackd as okham_planbus;

#[path = "../../../crates/okham-planbus/tests/st_pln_10.rs"]
mod unchanged;
