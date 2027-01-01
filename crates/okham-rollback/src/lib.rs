//! Reliability plane: snapshots, copies of the system, and undo (`DESIGN.md` §3.4).
//!
//! | Module | Story | What it does |
//! |---|---|---|
//! | [`driver`] | ST-RLB.1 | what a file system has to be able to do |
//! | [`snapshot`] | ST-RLB.1 | the record of a snapshot |
//! | [`policy`] | ST-RLB.1 | how long snapshots stay |
//! | [`scope`] | ST-RLB.2 | which directories can be undone |
//! | [`store`] | ST-RLB.6 | the list of snapshots, and what is being done with them |
//! | [`btrfs`] | ST-RLB.3 | the driver for btrfs |
//! | [`runner`] | ST-RLB.3 | runs `btrfs` and others |
//! | [`mounts`] | ST-RLB.3 | what is mounted where |
//! | [`volume`] | ST-RLB.3 | which subvolumes and datasets the scopes are in |
//! | [`zfs`] | ST-RLB.4 | the driver for ZFS |
//! | [`overlay`] | ST-RLB.5 | the driver for all others, which has no undo |
//! | [`tree`] | ST-RLB.7 | compares the files of two states |
//! | [`facts`] | ST-RLB.7 | which services ran, and who waited for connections |
//! | [`apply`] | ST-RLB.8 | changes files back, all of them or none |
//! | [`undo`] | ST-RLB.8 | takes back a step, and finishes that after a crash |
//! | [`settings`] | ST-RLB.8 | what can be changed and is in no file |
//! | `together` | ST-RLB.9 | packages and Nix generations, which go back with the files |
//! | [`clones`] | ST-RLB.10 | copies of the system to try something in |
//! | [`dry_run`] | ST-RLB.11 | what an action would change, without doing it |
//! | [`promote`] | ST-RLB.12 | makes a clone the system |
//! | [`race`] | ST-RLB.12 | several approaches at the same time, and the best one becomes real |
//! | [`gc`] | ST-RLB.13 | removes snapshots, and refuses new ones when the disk is full |
//! | [`service`] | ST-RLB.15 | the methods of `rollbackd` |
//! | [`herald`] | ST-CTX.7 | tells `ctxmgrd` what was undone |
//! | [`diff`] | ST-RLB.7 | what is different between two states, said briefly |

#![cfg(target_os = "linux")]

pub mod apply;
pub mod btrfs;
pub mod cli;
pub mod clones;
pub mod diff;
pub mod driver;
pub mod dry_run;
pub mod facts;
pub mod gc;
pub mod herald;
mod in_use;
pub mod mounts;
pub mod overlay;
pub mod policy;
pub mod promote;
pub mod race;
pub mod runner;
pub mod scope;
pub mod service;
pub mod settings;
pub mod snapshot;
pub mod store;
mod together;
pub mod tree;
pub mod undo;
pub mod volume;
pub mod zfs;

use okham_core::ipc::Json;

/// The members of an object, all of them known.
fn members<'a>(json: &'a Json, known: &[&str]) -> Result<&'a [(String, Json)], String> {
    let Json::Object(members) = json else {
        return Err("it is not an object".to_string());
    };
    match members
        .iter()
        .find(|(key, _)| !known.contains(&key.as_str()))
    {
        Some((key, _)) => Err(format!("{key}: is unknown")),
        None => Ok(members),
    }
}

/// A number that cannot be negative.
fn number(json: &Json, key: &str) -> Result<u64, String> {
    let number = json.get(key).and_then(Json::as_i64);
    let number = number.and_then(|number| u64::try_from(number).ok());
    number.ok_or_else(|| format!("{key}: is not a number from 0"))
}

fn truth(json: &Json, key: &str) -> Result<bool, String> {
    match json.get(key) {
        Some(Json::Bool(value)) => Ok(*value),
        _ => Err(format!("{key}: is neither true nor false")),
    }
}
