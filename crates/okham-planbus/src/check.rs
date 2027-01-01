//! Finds out whether a step did what it should (ST-PLN.9).
//!
//! Every check is a command that runs as the user of the plan, in a unit of its own with
//! its own time limit. `planbusd` only compares what comes out: if it opened files or
//! connections itself, a plan could reach what its user cannot.

use crate::plan::{shell, Check};
use crate::runner::{End, Outcome};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_databus::error::ErrorEnvelope;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// The argument with which `planbusd` asks a web server instead of being a daemon.
pub const HTTP_STATUS: &str = "--http-status";

/// Prints the state of a unit. If that is not `active`, it also prints what the unit said
/// last, because that is what everybody would ask for next.
const IS_ACTIVE: &str = r#"systemctl is-active -- "$1" && exit 0
journalctl --quiet --no-pager --output=cat --lines=5 --unit="$1" >&2
exit 3"#;

/// The command for a check. `program` is `planbusd` itself.
pub fn argv(check: &Check, program: &Path) -> Vec<String> {
    let words = |words: &[&str]| words.iter().map(|word| (*word).to_string()).collect();
    match check {
        Check::Shell(line) | Check::JsonAssert { cmd: line, .. } => shell(line),
        Check::ObjstoreSql { sql, .. } => words(&["/usr/bin/env", "obj", "--format=jsonl", sql]),
        Check::SystemdActive { unit } => words(&["/bin/sh", "-c", IS_ACTIVE, "is-active", unit]),
        Check::Http { url, .. } => words(&[&program.to_string_lossy(), HTTP_STATUS, url]),
        Check::FileExistsHash { path, sha256: None } => {
            words(&["/usr/bin/env", "stat", "--format=%F", "--", path])
        }
        Check::FileExistsHash { path, .. } => words(&["/usr/bin/env", "sha256sum", "--", path]),
    }
}

/// Whether the check passed. The error says why it did not.
///
/// # Errors
///
/// Anything but a clear yes is a no.
pub fn verdict(check: &Check, outcome: &Outcome, timeout_s: u64) -> Result<(), String> {
    match &outcome.end {
        End::Exited(0) => {}
        End::Exited(code) => {
            return Err(match (check, code) {
                (Check::SystemdActive { .. }, _) => {
                    let state = outcome.output.stdout.trim();
                    format!(
                        "the unit is {}",
                        if state.is_empty() { "unknown" } else { state }
                    )
                }
                (Check::FileExistsHash { .. }, _) => {
                    "the file is not there or cannot be read".to_string()
                }
                (Check::ObjstoreSql { .. }, 127) => "`obj` is not installed".to_string(),
                (Check::ObjstoreSql { .. }, _) => objection(&outcome.output.stdout),
                (Check::Http { .. }, _) => "no answer".to_string(),
                _ => format!("exit code {code}"),
            });
        }
        End::Signaled(signal) => return Err(format!("signal {signal} ended it")),
        End::OutOfTime => return Err(format!("no result within {timeout_s} s")),
        End::OutOfMemory => return Err("it ran out of memory".to_string()),
        End::NotStarted(why) => return Err(format!("it did not start: {why}")),
    }
    let stdout = outcome.output.stdout.trim();
    let json = || {
        let cut = || "it printed too much to read".to_string();
        if outcome.output.omitted > 0 {
            return Err(cut());
        }
        parse_json(stdout).map_err(|error| format!("it did not print JSON: {error}"))
    };
    match check {
        Check::Shell(_) | Check::SystemdActive { .. } => Ok(()),
        Check::ObjstoreSql { expect, .. } => {
            let json = json()?;
            let first = |list: Option<&Json>| match list {
                Some(Json::Array(items)) => items.first().cloned(),
                _ => None,
            };
            let row = first(json.get("rows")).ok_or("the query gave no rows")?;
            let value = first(Some(&row)).ok_or("the query gave no value")?;
            compare(expect.holds(&value), &value)
        }
        Check::JsonAssert { path, expect, .. } => {
            let json = json()?;
            let value = at(&json, path).ok_or_else(|| format!("there is nothing at {path:?}"))?;
            compare(expect.holds(value), value)
        }
        Check::Http { status, .. } => {
            let same = stdout == status.to_string();
            compare(same, &stdout.into())
        }
        Check::FileExistsHash { sha256: None, .. } => Ok(()),
        Check::FileExistsHash {
            sha256: Some(hash), ..
        } => {
            // In front of the hash is a backslash if there are odd characters in the path.
            let actual = stdout.split_whitespace().next().unwrap_or("");
            let actual = actual.trim_start_matches('\\');
            match actual == hash {
                true => Ok(()),
                false => Err(format!("its SHA-256 is {actual}")),
            }
        }
    }
}

fn compare(good: bool, actual: &Json) -> Result<(), String> {
    const SHOWN: usize = 200;
    if good {
        return Ok(());
    }
    let mut text: String = to_json_string(actual).chars().take(SHOWN + 1).collect();
    if text.chars().count() > SHOWN {
        text.pop();
        text.push_str("...");
    }
    Err(format!("it is {text}"))
}

/// What `obj` says went wrong.
fn objection(stdout: &str) -> String {
    let error = parse_json(stdout.trim()).ok();
    let error = error.as_ref().and_then(ErrorEnvelope::from_json);
    error.map_or("`obj` failed".to_string(), |error| {
        error.message.trim_end_matches('.').to_string()
    })
}

/// The value at `a.b[0].c`.
fn at<'a>(json: &'a Json, path: &str) -> Option<&'a Json> {
    let path = path
        .trim()
        .trim_start_matches('$')
        .replace('[', ".")
        .replace(']', "");
    let mut names = path.split('.').filter(|name| !name.is_empty());
    names.try_fold(json, |value, name| match value {
        Json::Array(items) => items.get(name.parse::<usize>().ok()?),
        other => other.get(name),
    })
}

/// Host with port, and path, of an `http://` address.
pub fn address(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(split);
    let path = path.split('#').next().unwrap_or("");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let bare = host.rsplit(']').next().unwrap_or(host);
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let host = match bare.rsplit_once(':') {
        Some((_, port)) => {
            port.parse::<u16>().ok()?;
            host.to_string()
        }
        None => format!("{host}:80"),
    };
    Some((host, path))
}

/// Ask a web server for a page and give back the status code. Follows no redirect.
///
/// # Errors
///
/// Says why there is none.
pub fn http_status(url: &str) -> Result<u16, String> {
    const WAIT: Duration = Duration::from_secs(10);
    let (host, path) = address(url).ok_or("this is no http:// address")?;
    let failed = |error: std::io::Error| format!("{host}: {error}");
    let mut last = format!("{host} has no address");
    for to in host.to_socket_addrs().map_err(failed)? {
        let mut stream = match TcpStream::connect_timeout(&to, WAIT) {
            Ok(stream) => stream,
            Err(error) => {
                last = failed(error);
                continue;
            }
        };
        stream.set_read_timeout(Some(WAIT)).map_err(failed)?;
        let ask = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: planbusd\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(ask.as_bytes()).map_err(failed)?;
        // `HTTP/1.1 200` is all that counts.
        let mut start = [0; 12];
        stream.read_exact(&mut start).map_err(failed)?;
        let start = String::from_utf8_lossy(&start).into_owned();
        let code = start
            .strip_prefix("HTTP/1.")
            .and_then(|rest| rest.get(2..)?.parse().ok());
        return code.ok_or_else(|| format!("{host} does not speak HTTP"));
    }
    Err(last)
}
