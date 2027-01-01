//! `caps`: the security plane (L6).
//!
//! Runs an agent task so that it can only do what its manifest says:
//!
//! ```text
//! cap task run --manifest=task.json -- COMMAND
//! ```
//!
//! systemd builds the sandbox (`DESIGN.md` ADR-13). It starts from an empty root
//! directory and no network, and the manifest adds to that. Before the command starts,
//! `cap` looks from the inside whether the sandbox is really there, because systemd
//! leaves out some protections without an error when a system does not support them.
//!
//! | Module | Story |
//! |---|---|
//! | [`manifest`] | ST-CAP.1: what a task may do |
//! | [`token`] | ST-CAP.1: the same, signed for one task and a short time |
//! | [`broker`] | ST-CAP.1: the methods of `capsd`, which makes and checks tokens |
//! | [`client`] | how `cap` asks `capsd` |
//! | [`peer`] | ST-CAP.14: what every daemon asks before it does something for a task |
//! | [`sandbox`] | ST-CAP.2, ST-CAP.3: the properties for systemd |
//! | [`inside`] | ST-CAP.2: the check before the command starts |
//! | [`apparmor`] | ST-CAP.4: a second lock for the same rules |
//! | [`audit`] | the audit log of what ran |
//! | [`grants`] | ST-CAP.11: questions to a person, and the answers |
//! | [`human`] | ST-CAP.11: the key of that person |
//! | [`human_cli`] | ST-CAP.12: the `cap-human` command |
//! | [`egress`] | ST-CAP.5: the way out for the hosts that are allowed |
//! | [`sink`] | ST-CAP.10: what data from outside may not do |
//! | [`start`] | ST-CAP.13: tasks that `capsd` starts and takes away |
//! | [`taint`] | ST-CAP.8, ST-CAP.9: how far a file can be trusted |
//! | [`inspect`] | ST-CAP.15: what a running task may do and uses |
//! | [`cli`] | ST-CAP.15: the `cap` command |

#![cfg(target_os = "linux")]

pub mod apparmor;
pub mod audit;
pub mod broker;
pub mod cli;
pub mod client;
pub mod egress;
pub mod grants;
pub mod human;
pub mod human_cli;
pub mod inside;
pub mod inspect;
pub mod manifest;
pub mod peer;
pub mod sandbox;
pub mod sink;
pub mod start;
pub mod taint;
pub mod token;

use okham_databus::error::{Category, ErrorEnvelope};

/// The sandbox is not as it has to be, so nothing was started.
pub(crate) fn init_failed(message: &str) -> ErrorEnvelope {
    let hint = "The command was not started. The sandbox needs root, a running systemd and its \
                default kernel features; `journalctl -u 'okham-t*'` can say more.";
    ErrorEnvelope::new("CAP_SANDBOX_INIT_FAILED", Category::Security, message, hint).exit(126)
}
