//! Shared cross-plane foundations for Agent-Native Debian.
//!
//! This crate is the single home for the types and helpers that every plane
//! (`objstore`, `databus`, `planbus`, `rollback`, `ctxmgr`, `caps`, `compat`,
//! `audit`) shares, so no plane has to depend on another plane's crate.
//!
//! # Story scope
//!
//! Implemented: [`ids`] (ST-CORE.2a–2e), [`schema`] timestamps and schema tags
//! (ST-CORE.3), [`taint`] (ST-CORE.4), [`ipc`] (ST-CORE.5), [`auth`]
//! (ST-CORE.6), [`health`] (ST-CORE.7), [`seams`]
//! (ST-CORE.9), [`audit_sink`] (ST-CORE.10) and [`doctor`] (ST-CORE.11).
//! [`packaging`] is an empty placeholder for ST-CORE.12. Each story's
//! acceptance test lives in `tests/st_core_<n>.rs`.
//!
//! # Layout policy
//!
//! Nothing in this crate — and nothing in this workspace — ever modifies,
//! replaces, diverts, or writes to `/bin` or `/usr/bin`. Debian's own
//! binaries there stay untouched so `apt`/`dpkg` upgrades remain clean.
//! Its one dependency, `rustix` on Linux, is plain Rust and needs no kernel
//! headers (`DESIGN.md` ADR-09).

#[cfg(unix)]
pub mod audit_client;
pub mod audit_sink;
pub mod audit_trail;
pub mod auth;
pub mod doctor;
pub mod health;
pub mod ids;
pub mod ipc;
pub mod packaging;
pub mod redact;
pub mod schema;
pub mod seams;
pub mod systemd;
pub mod taint;
pub mod time;
pub mod workspace;
