//! `systemd` integration: no code, on purpose.
//!
//! The ST-CORE.8 slice and service units are plain files in `systemd/` at the
//! repository root, with their users in `sysusers.d/` and their socket paths in
//! `tmpfiles.d/`. `tests/st_core_8.rs` checks them. For the notifications that
//! `Type=notify` and `WatchdogSec=` expect, see [`crate::health`].
