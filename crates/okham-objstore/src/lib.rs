//! `objstore`: the query plane (L1).
//!
//! Ask the running system in SQL instead of reading command output:
//!
//! ```text
//! obj "SELECT unit, sub_state FROM systemd_units WHERE active_state = 'failed'"
//! ```
//!
//! Nothing that the system knows is copied into a database. Every query reads `/proc`, the filesystem, the
//! dpkg status file, systemd and the journal at that moment. Results that are too
//! long to show stay on the machine, behind a handle that can be queried again.
//!
//! | Module | Story |
//! |---|---|
//! | [`engine`], [`vtab`] | ST-OBJ.1, ST-OBJ.2: read-only SQL with limits |
//! | [`tables`] | ST-OBJ.3 to ST-OBJ.7: what can be asked |
//! | [`handles`] | ST-OBJ.10, ST-OBJ.11: results that are too long |
//! | [`provenance`] | ST-OBJ.13: what made what |
//! | [`changes`] | ST-OBJ.17: what has changed since the last question |
//! | [`service`] | ST-OBJ.15: the daemon |
//! | [`access`] | what an agent task may see |
//! | [`worker`] | one process per query, so that its limits hold |
//! | [`cli`] | ST-OBJ.16: the `obj` command |
//! | [`mod@bench`] | ST-OBJ.19: how long all this takes |

#![cfg(target_os = "linux")]

pub mod access;
pub mod bench;
pub mod changes;
pub mod cli;
pub mod engine;
pub mod handles;
mod moment;
mod mounts;
pub mod provenance;
pub mod service;
pub mod table;
pub mod tables;
mod verbatim;
pub mod vtab;
mod whole;
pub mod worker;
