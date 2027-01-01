//! Interaction plane: an agent hands over a whole plan and gets one answer
//! (`DESIGN.md` §3.3).
//!
//! | Module | Story | What it does |
//! |---|---|---|
//! | [`plan`] | ST-PLN.1 | reads `planbus.plan.v1` |
//! | [`order`] | ST-PLN.2 | puts the steps in order |
//! | [`lint`] | ST-PLN.3 | finds checks that cannot fail |
//! | [`trial`] | ST-PLN.10 | tries a plan in a copy of the system |
//! | [`store`] | ST-PLN.4 | keeps plans across a restart |
//! | [`mod@clone`] | ST-PLN.5 | makes copies of the system to try something in |
//! | [`budget`] | ST-PLN.6 | sets the limits that a plan asks for |
//! | [`runner`] | ST-PLN.7 | runs a step as a transient unit |
//! | [`packages`] | ST-PLN.8 | has only one step change packages at a time |
//! | [`check`] | ST-PLN.9 | finds out whether a step did what it should |
//! | [`events`] | ST-PLN.11 | tells what happens to a plan while it happens |
//! | [`engine`] | ST-PLN.12 | runs what will probably come next ahead of time |
//! | [`grant`] | ST-PLN.13 | has a step wait for the permission of a human |
//! | [`lineage`] | ST-PLN.14 | records what a step has made |
//! | [`outside`] | ST-RLB.14 | finds steps that nothing can undo |
//!
//! [`engine`], [`service`], [`report`] and [`cli`] make a daemon and a program of them.
//! A plan that asks for something that is not there is refused or gets a warning, and is
//! never run as if it had been granted.

#[cfg(target_os = "linux")]
pub mod budget;
#[cfg(target_os = "linux")]
pub mod check;
#[cfg(target_os = "linux")]
pub mod cli;
#[cfg(target_os = "linux")]
pub mod clone;
#[cfg(target_os = "linux")]
pub mod engine;
#[cfg(target_os = "linux")]
pub mod events;
#[cfg(target_os = "linux")]
pub mod grant;
#[cfg(target_os = "linux")]
pub mod hide;
#[cfg(target_os = "linux")]
pub mod lineage;
#[cfg(target_os = "linux")]
pub mod lint;
#[cfg(target_os = "linux")]
pub mod order;
#[cfg(target_os = "linux")]
pub mod outside;
#[cfg(target_os = "linux")]
pub mod packages;
#[cfg(target_os = "linux")]
pub mod plan;
#[cfg(target_os = "linux")]
pub mod report;
#[cfg(target_os = "linux")]
pub mod reserve;
#[cfg(target_os = "linux")]
pub mod rollback;
#[cfg(target_os = "linux")]
pub mod runner;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
pub mod store;

/// Where `planbusd` listens.
pub const SOCKET: &str = "/run/okham/planbus/planbus.sock";
#[cfg(target_os = "linux")]
pub mod trial;
