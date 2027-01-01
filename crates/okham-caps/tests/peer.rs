//! What every daemon asks before it does something for a caller (ST-CAP.14).
//!
//! The story also names `planbusd`, `rollbackd` and `ctxmgrd`. This is their part of the
//! work that can be done and tested without them. `st_cap_14.rs` is for the whole story.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::client::Permit;
use okham_caps::peer::{foreign, Door, Peer};
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, Json};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::PathBuf;

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TWO: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";
const PEER: PeerCredentials = PeerCredentials {
    pid: 4711,
    uid: 1000,
    gid: 1000,
};
const PLANNER: Door = Door {
    daemon: "planbusd",
    scopes: &["planbus:submit", "planbus:rw"],
};

fn task(id: &str) -> Caller {
    Caller::Task {
        task_id: TaskId::parse_canonical(id).unwrap(),
        credentials: PEER,
    }
}

/// A `capsd` for which the token is the id of the task.
fn permits(scope: &'static str) -> impl Fn(u32, &str) -> Result<Permit, ErrorEnvelope> {
    move |pid, token| {
        assert_eq!(pid, PEER.pid);
        Ok(Permit {
            task_id: TaskId::parse_canonical(token).unwrap(),
            paths: vec![PathBuf::from("/srv/app")],
            scopes: vec![scope.to_string()],
            max_taint_read: TaintLevel::External,
        })
    }
}

fn token(id: &str) -> Json {
    json_object([("cap_token", id.into())])
}

#[test]
fn a_task_with_a_good_token_is_let_in_with_what_it_may_do() {
    let caller = task(ONE);
    let peer = Peer::admit(&caller, &token(ONE), &PLANNER, &permits("planbus:submit")).unwrap();
    assert_eq!(peer.paths(), [PathBuf::from("/srv/app")]);
    assert_eq!(peer.owner(), format!("task:{ONE}"));
}

#[test]
fn people_need_no_token_and_own_what_is_theirs() {
    let caller = Caller::Host { credentials: PEER };
    let nobody = |_: u32, _: &str| -> Result<Permit, ErrorEnvelope> { panic!("not asked") };
    let peer = Peer::admit(&caller, &Json::Null, &PLANNER, &nobody).unwrap();
    assert_eq!(peer.owner(), "uid:1000");
    assert!(peer.paths().is_empty());
}

#[test]
fn without_a_good_token_nobody_gets_in() {
    let refused = |params: &Json, scope| {
        let caller = task(ONE);
        let peer = Peer::admit(&caller, params, &PLANNER, &permits(scope));
        peer.map(|peer| peer.owner()).unwrap_err()
    };
    let good = "planbus:rw";
    assert_eq!(refused(&Json::Null, good).code, "CAP_TOKEN_MISSING");
    assert_eq!(refused(&token(TWO), good).code, "CAP_TOKEN_MISMATCH");
    let error = refused(&token(ONE), "objstore:ro");
    assert_eq!(error.code, "CAP_PERMISSION_DENIED");
    // It says what is missing and where it goes, and that trying again is of no use.
    assert!(error.message.contains("planbusd"), "{}", error.message);
    for part in ["planbus:submit", "planbus:rw", "ipc_scopes"] {
        assert!(error.hint.contains(part), "{}", error.hint);
    }
    assert!(!error.retryable);
}

#[test]
fn without_capsd_no_task_gets_in() {
    let caller = task(ONE);
    let gone = |_: u32, _: &str| {
        let code = "CAP_CAPSD_UNREACHABLE";
        Err(ErrorEnvelope::new(code, Category::Backend, "Gone.", ""))
    };
    let peer = Peer::admit(&caller, &token(ONE), &PLANNER, &gone);
    let error = peer.map(|peer| peer.owner()).unwrap_err();
    assert_eq!(error.code, "CAP_CAPSD_UNREACHABLE");
}

#[test]
fn what_is_of_another_task_is_refused() {
    let caller = task(ONE);
    let peer = Peer::admit(&caller, &token(ONE), &PLANNER, &permits("planbus:rw")).unwrap();
    assert!(peer.own(&format!("task:{ONE}"), "plan").is_ok());
    for owner in [format!("task:{TWO}"), "uid:1000".into(), "uid:0".into()] {
        let error = peer.own(&owner, "plan").unwrap_err();
        assert_eq!(
            error,
            ErrorEnvelope {
                trace_id: error.trace_id.clone(),
                ..foreign("plan")
            }
        );
        assert_eq!(error.code, "CAP_PERMISSION_DENIED");
        assert!(
            !error.message.contains(&owner),
            "it does not say whose it is"
        );
    }
}
