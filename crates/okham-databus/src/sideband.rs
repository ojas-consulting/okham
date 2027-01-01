//! The label of data that goes through a pipeline (ST-DAT.15, `DESIGN.md` §3.2.4 flow B).
//!
//! It is one line of `caps.taint.v1` in a pipe of its own, so that programs which know
//! nothing about labels can stand in between. `OKHAM_TAINT_FD` is where the label of the
//! input comes from, and `OKHAM_TAINT_OUT_FD` is where that of the output goes.
//!
//! Whoever sets one of them says that the data has a label. If it then cannot be read or
//! handed on, nothing runs. The label is on its way before the command starts, and only the
//! first line counts, so a command cannot put another one in front of it.

use crate::error::{Category, ErrorEnvelope};
use crate::taint::parse_taint;
use crate::wrap::WRAPPER_FAILED;
use okham_core::taint::{Taint, TaintLevel};
use rustix::fs::OFlags;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

/// The label of the input.
pub const FROM: &str = "OKHAM_TAINT_FD";
/// The label of the output.
pub const TO: &str = "OKHAM_TAINT_OUT_FD";

/// A label is much shorter.
const MAX: usize = 16 * 1024;
/// The stage before writes it as soon as it runs.
const WAIT: Duration = Duration::from_secs(5);

/// The label of what a stage makes that is itself worth `stage`: the worse of that and the
/// label of its input. The next stage has it when this comes back.
///
/// # Errors
///
/// Fails when there should be a label and it cannot be read, or not be handed on.
pub fn label(stage: TaintLevel) -> Result<Taint, ErrorEnvelope> {
    let mut taint = Taint::from_level(stage);
    if let Some(fd) = number(FROM)? {
        let text = read(&fd).map_err(|why| lost(FROM, &why))?;
        let known = parse_taint(&text).ok_or_else(|| lost(FROM, "it is no caps.taint.v1"))?;
        taint = taint.join(&known);
    }
    if let Some(fd) = number(TO)? {
        write(&fd, &taint).map_err(|error| lost(TO, &error.to_string()))?;
    }
    Ok(taint)
}

/// Whether somebody wants the label of the output.
pub fn is_wanted() -> bool {
    std::env::var_os(TO).is_some()
}

fn lost(variable: &str, why: &str) -> ErrorEnvelope {
    let message = format!("The label of the data at {variable} is lost: {why}.");
    let hint = "Nothing was run. The stage before has to be `databus wrap --stream` with \
                OKHAM_TAINT_OUT_FD, and both need the same pipe.";
    ErrorEnvelope::new("DATABUS_TAINT_LOST", Category::Security, &message, hint)
        .exit(WRAPPER_FAILED)
}

/// The path of the pipe that `variable` names, if it is set.
fn number(variable: &str) -> Result<Option<String>, ErrorEnvelope> {
    let Some(value) = std::env::var_os(variable) else {
        return Ok(None);
    };
    let fd = value.to_str().and_then(|text| text.parse::<u32>().ok());
    // 0, 1 and 2 have the data itself.
    let fd = fd.filter(|fd| *fd > 2);
    let fd = fd.ok_or_else(|| lost(variable, "that is not the number of a pipe"))?;
    Ok(Some(format!("/proc/self/fd/{fd}")))
}

/// Never waits for the other side to open it.
fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.custom_flags(OFlags::NONBLOCK.bits() as i32);
    options
}

fn read(path: &str) -> Result<String, String> {
    let start = Instant::now();
    let mut pipe = options()
        .read(true)
        .open(path)
        .map_err(|error| error.to_string())?;
    let (mut all, mut chunk) = (Vec::new(), [0; 4096]);
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => all.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if start.elapsed() > WAIT {
                    return Err("it did not come".to_string());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error.to_string()),
        }
        if let Some(end) = all.iter().position(|byte| *byte == b'\n') {
            all.truncate(end);
            break;
        }
        if all.len() > MAX {
            return Err("it is too long".to_string());
        }
    }
    String::from_utf8(all).map_err(|_| "it is no text".to_string())
}

fn write(path: &str, taint: &Taint) -> std::io::Result<()> {
    let line = format!("{}\n", taint.to_json());
    options()
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}
