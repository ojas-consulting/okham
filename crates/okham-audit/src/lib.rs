//! `audit`: the audit plane (L8).
//!
//! What happened on this machine, in sentences for people and in records that nobody can
//! change without it being seen.
//!
//! | Module | Story |
//! |---|---|
//! | [`canonical`] | ST-AUD.1: the one way to write a record down, its hash, and what is signed |
//! | [`record`] | ST-AUD.1: `audit.record.v1` |
//! | [`policy`] | ST-AUD.1: `audit.policy.v1` |
//! | [`event`] | ST-AUD.3: what the daemons report |
//! | [`correlate`] | ST-AUD.7: what belongs together, and what is missing |
//! | [`humanize`] | ST-AUD.3: the same in a sentence, from a template |
//! | [`keys`] | ST-AUD.4: the key that signs |
//! | [`segments`] | ST-AUD.4, ST-AUD.5: the files of the log |
//! | [`intake`] | ST-AUD.5: events on their way to the disk |
//! | [`kernel`] | ST-AUD.6: what the kernel reports about tasks |
//! | [`ingest`], [`old_logs`] | ST-AUD.8: the daemon that writes, and what was before it |
//! | [`verify`], [`anchor`] | ST-AUD.9: whether the log is as it was written |
//! | [`query`] | ST-AUD.10: what people read, and exports |
//! | [`cli`] | ST-AUD.11: the `audit` program |
//! | [`redact`] | ST-AUD.2: secrets go before anything is written |
//! | [`pattern`] | ST-AUD.2: looks for a pattern, in a time that nobody can blow up |

#![cfg(target_os = "linux")]

pub mod anchor;
pub mod canonical;
pub mod cli;
pub mod correlate;
pub mod event;
mod fields;
pub mod humanize;
pub mod ingest;
pub mod intake;
pub mod kernel;
pub mod keys;
pub mod old_logs;
pub mod pattern;
pub mod policy;
pub mod query;
pub mod record;
pub mod redact;
pub mod segments;
pub mod verify;
