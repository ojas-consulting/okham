//! `databus`: the output plane (L2).
//!
//! Turns what programs print into versioned JSON records, so that an agent never
//! has to read progress bars, colours, pagers or prompts.
//!
//! | Module | Story |
//! |---|---|
//! | [`record`] | ST-DAT.1: record and summary envelopes, output formats |
//! | [`mod@short`] | ADR-43: the same answer in fewer bytes, the default |
//! | [`error`] | ST-DAT.2: one error envelope, exit codes |
//! | [`registry`] | ST-DAT.3, ST-DAT.4: JSON Schemas and validation |
//! | [`launch`] | ST-DAT.5: the non-interactive environment |
//! | [`normalize`] | ST-DAT.6: ANSI and progress bars out of a stream |
//! | [`wrap`] | ST-DAT.8, ST-DAT.9: run a command, spill what is too long |
//! | [`adapters`] | ST-DAT.10, ST-DAT.11: tools that can speak JSON, apt, dpkg, `jc` |
//! | [`files`] | ST-DAT.12: `ls`, `stat`, `find`, `df` |
//! | [`ps`], [`ss`], [`grep`] | ST-DAT.13: processes, sockets, matches |
//! | [`fmt`] | ST-DAT.14: JSON or lines from somewhere else |
//! | `sideband` | ST-DAT.15: the label of data in a pipeline |
//! | [`taint`] | ST-DAT.7: read a taint; `okham-libdatabus` is the library for C |

pub mod adapters;
pub mod error;
pub mod files;
pub mod fmt;
pub mod grep;
pub mod launch;
pub mod normalize;
pub mod ps;
pub mod record;
pub mod registry;
pub mod short;
#[cfg(unix)]
#[cfg(target_os = "linux")]
pub mod sideband;
pub mod spill;
pub mod ss;
pub mod taint;
pub mod wrap;

#[cfg(unix)]
pub mod cli;
