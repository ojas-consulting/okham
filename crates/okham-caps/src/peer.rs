//! What a daemon asks before it does something for a caller (ST-CAP.14).
//!
//! A daemon can do more than the task that calls it. So it lets a task in only with its
//! token, asks `capsd` what that allows, and gives nobody what belongs to someone else.
//! This is here once for all daemons:
//!
//! ```
//! # use okham_caps::{client::Permit, peer::{Ask, Door, Peer}};
//! # use okham_core::{auth::Caller, ipc::Json};
//! # use okham_databus::error::ErrorEnvelope;
//! const DOOR: Door = Door { daemon: "planbusd", scopes: &["planbus:submit"] };
//!
//! fn cancel(caller: &Caller, params: &Json, ask: &Ask, owner: &str) -> Result<(), ErrorEnvelope> {
//!     let peer = Peer::admit(caller, params, &DOOR, ask)?;
//!     peer.own(owner, "plan")?;
//!     // Now it is certain that the plan belongs to the caller.
//!     Ok(())
//! }
//! ```
//!
//! `ask` is [`crate::client::validate`] outside of tests. When `capsd` does not answer, that
//! is an error, and no task gets in.

use crate::client::Permit;
use okham_core::auth::Caller;
use okham_core::ipc::Json;
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::PathBuf;

/// Asks `capsd` about a process and its token.
pub type Ask = dyn Fn(u32, &str) -> Result<Permit, ErrorEnvelope> + Send + Sync;

/// Which daemon a task wants to use, and what it needs for that.
#[derive(Debug, Clone, Copy)]
pub struct Door {
    /// The name of the daemon.
    pub daemon: &'static str,
    /// One of these has to be in `ipc_scopes` of the manifest.
    pub scopes: &'static [&'static str],
}

/// A caller that was let in.
#[derive(Debug)]
pub struct Peer<'a> {
    caller: &'a Caller,
    /// What `capsd` said. Only tasks have one.
    permit: Option<Permit>,
}

impl std::ops::Deref for Peer<'_> {
    type Target = Caller;

    fn deref(&self) -> &Caller {
        self.caller
    }
}

/// Who something belongs to, as a text to keep beside it.
pub fn owner(caller: &Caller) -> String {
    match caller.task_id() {
        Some(task) => format!("task:{task}"),
        None => format!("uid:{}", caller.credentials().uid),
    }
}

impl<'a> Peer<'a> {
    /// Let `caller` in. A task needs a token in `cap_token` that is good for it and for this
    /// `door`. People and root were let in by the socket already.
    ///
    /// # Errors
    ///
    /// Fails when the token is missing or not good, and when `ask` gets no answer.
    pub fn admit(
        caller: &'a Caller,
        params: &Json,
        door: &Door,
        ask: &Ask,
    ) -> Result<Self, ErrorEnvelope> {
        let Some(task) = caller.task_id() else {
            return Ok(Self::unchecked(caller));
        };
        let token = params.get("cap_token").and_then(Json::as_str);
        let token = token.ok_or_else(|| {
            refused(
                "CAP_TOKEN_MISSING",
                "Agent tasks have to send their token.",
                "`obj` and `databus` send OKHAM_CAP_TOKEN. A task that was started with \
                 --without-token has none.",
            )
        })?;
        let permit = ask(caller.credentials().pid, token)?;
        // Who called was found out when it connected, and capsd looked just now.
        if permit.task_id != *task {
            return Err(refused(
                "CAP_TOKEN_MISMATCH",
                "This token belongs to another task.",
                "A task finds its own token in OKHAM_CAP_TOKEN.",
            ));
        }
        let mut scopes = permit.scopes.iter();
        if !scopes.any(|scope| door.scopes.contains(&scope.as_str())) {
            let names: Vec<_> = door.scopes.iter().map(|s| format!("{s:?}")).collect();
            return Err(permission_denied(
                &format!("This task may not ask {}.", door.daemon),
                &format!(
                    "Its manifest needs {} in `ipc_scopes`. {NO_USE}",
                    names.join(" or ")
                ),
            ));
        }
        Ok(Self {
            caller,
            permit: Some(permit),
        })
    }

    /// For methods that tell and change nothing about anybody, such as `schema.list`. It has
    /// no permissions.
    pub fn unchecked(caller: &'a Caller) -> Self {
        let permit = None;
        Self { caller, permit }
    }

    /// The paths in the token of the task, and none for people.
    pub fn paths(&self) -> &[PathBuf] {
        self.permit.as_ref().map_or(&[], |permit| &permit.paths)
    }

    /// The most tainted data that the task was given. What it stores is at least as tainted.
    /// For people this is not known, and `trusted_system` lowers nothing.
    pub fn max_taint_read(&self) -> TaintLevel {
        let permit = self.permit.as_ref();
        permit.map_or(TaintLevel::TrustedSystem, |permit| permit.max_taint_read)
    }

    /// See [`owner`].
    pub fn owner(&self) -> String {
        owner(self.caller)
    }

    /// Go on only if `owner` is the caller. `what` is what it wants, such as `plan`.
    ///
    /// # Errors
    ///
    /// Fails with [`foreign`].
    pub fn own(&self, owner: &str, what: &str) -> Result<(), ErrorEnvelope> {
        if self.owner() == owner {
            return Ok(());
        }
        Err(foreign(what))
    }
}

/// The end of a hint about something that a manifest has to allow. Otherwise an agent tries
/// the same in other words.
pub const NO_USE: &str = "A running task cannot get more, so asking again gives the same.";

fn refused(code: &str, message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(code, Category::Permission, message, hint).exit(126)
}

/// `CAP_PERMISSION_DENIED`: the caller is known and may not do this.
pub fn permission_denied(message: &str, hint: &str) -> ErrorEnvelope {
    refused("CAP_PERMISSION_DENIED", message, hint)
}

/// The answer to a call about something of someone else. It does not say whose it is.
pub fn foreign(what: &str) -> ErrorEnvelope {
    permission_denied(
        &format!("This {what} belongs to another task or user."),
        &format!("Nothing opens it to this task. Make a {what} of your own."),
    )
}
