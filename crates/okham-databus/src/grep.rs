//! `grep` as records (ST-DAT.13).
//!
//! `path:12:text` cannot be taken apart when the path has a colon. So `grep` is asked for
//! a NUL behind the path. What follows it is a number, `:` or `-`, and the text.

use crate::normalize::Line;
use okham_core::ipc::Json;
use std::ffi::OsString;

/// A line that matched.
pub const MATCH: &str = "grep.match.v1";

/// Longer lines are not kept in one piece. Generated files have lines of some 100 KB.
const MAX_BYTES: usize = 1024 * 1024;

/// The arguments with our format, and whether the matches have a path. They have one when
/// `grep` would print it: not for a single file, which the caller knows. `None` if the
/// caller wants something else than the lines that match.
pub fn adapt(args: &[OsString]) -> Option<(Vec<OsString>, bool)> {
    const LONG: [&str; 22] = [
        "--basic-regexp",
        "--binary",
        "--color",
        "--colour",
        "--dereference-recursive",
        "--extended-regexp",
        "--fixed-strings",
        "--ignore-case",
        "--invert-match",
        "--line-buffered",
        "--line-number",
        "--line-regexp",
        "--no-filename",
        "--no-group-separator",
        "--no-ignore-case",
        "--no-messages",
        "--only-matching",
        "--perl-regexp",
        "--recursive",
        "--text",
        "--with-filename",
        "--word-regexp",
    ];
    const WITH_VALUE: [&str; 15] = [
        "--after-context",
        "--before-context",
        "--binary-files",
        "--color",
        "--colour",
        "--context",
        "--devices",
        "--directories",
        "--exclude",
        "--exclude-dir",
        "--exclude-from",
        "--file",
        "--include",
        "--max-count",
        "--regexp",
    ];
    let words: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let end = words.len();
    let mut end_of_options = end;
    let (mut names, mut recursive, mut pattern) = (None, false, false);
    let mut operands = 0;
    let mut at = 0;
    while at < end {
        let word = words[at].as_str();
        at += 1;
        if word == "--" {
            end_of_options = at - 1;
            operands += end - at;
            break;
        }
        if word.starts_with("--") {
            let (name, value) = match word.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (word, None),
            };
            if value.is_none() && LONG.contains(&name) {
                match name {
                    "--with-filename" => names = Some(true),
                    "--no-filename" => names = Some(false),
                    "--recursive" | "--dereference-recursive" => recursive = true,
                    _ => {}
                }
                continue;
            }
            WITH_VALUE.contains(&name).then_some(())?;
            pattern |= ["--regexp", "--file"].contains(&name);
            let value = value.or_else(|| {
                at += 1;
                words.get(at - 1).map(String::as_str)
            });
            recursive |= name == "--directories" && value == Some("recurse");
            continue;
        }
        let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
            operands += 1;
            continue;
        };
        for (n, letter) in letters.char_indices() {
            match letter {
                'H' => names = Some(true),
                'h' => names = Some(false),
                'r' | 'R' => recursive = true,
                'E'
                | 'F'
                | 'G'
                | 'I'
                | 'P'
                | 'U'
                | 'a'
                | 'i'
                | 'n'
                | 'o'
                | 's'
                | 'v'
                | 'w'
                | 'x'
                | 'y'
                | '0'..='9' => {}
                'A' | 'B' | 'C' | 'D' | 'd' | 'e' | 'f' | 'm' => {
                    pattern |= letter == 'e' || letter == 'f';
                    let mut value = &letters[n + 1..];
                    if value.is_empty() {
                        value = words.get(at)?;
                        at += 1;
                    }
                    recursive |= letter == 'd' && value == "recurse";
                    break;
                }
                _ => return None,
            }
        }
    }
    let files = if pattern {
        operands
    } else {
        operands.max(1) - 1
    };
    let names = names.unwrap_or(recursive || files > 1);
    let ours = [
        "-n",
        if names { "-HZ" } else { "-h" },
        "--color=never",
        "--no-group-separator",
    ];
    let mut all = args.to_vec();
    all.splice(end_of_options..end_of_options, ours.map(OsString::from));
    Some((all, names))
}

/// Splits what `grep` prints: up to a line end, but only behind the NUL of the path.
#[derive(Debug)]
pub struct Matches {
    names: bool,
    record: Vec<u8>,
    in_text: bool,
    /// A part of this record was given away because of its length.
    cut: bool,
    seen: u64,
    start: u64,
}

impl Matches {
    /// `names` is whether there is a path.
    pub fn new(names: bool) -> Self {
        Self {
            names,
            record: Vec::new(),
            in_text: !names,
            cut: false,
            seen: 0,
            start: 0,
        }
    }

    /// How many bytes came in so far.
    pub fn bytes_seen(&self) -> u64 {
        self.seen
    }

    /// Take the next chunk of the stream.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Line> {
        let mut lines = Vec::new();
        for &byte in chunk {
            self.seen += 1;
            if byte == b'\n' && self.in_text {
                let complete = !std::mem::take(&mut self.cut);
                lines.push(self.take(complete));
                self.in_text = !self.names;
                continue;
            }
            self.in_text |= byte == 0;
            self.record.push(byte);
            if self.record.len() == MAX_BYTES {
                self.cut = true;
                lines.push(self.take(false));
            }
        }
        lines
    }

    /// The stream is over.
    pub fn finish(&mut self) -> Option<Line> {
        (!self.record.is_empty()).then(|| self.take(false))
    }

    fn take(&mut self, complete: bool) -> Line {
        Line {
            bytes: std::mem::take(&mut self.record),
            ansi_stripped: false,
            complete,
            offset: std::mem::replace(&mut self.start, self.seen),
        }
    }
}

/// Read one record. `None` if this is not what was asked for.
pub fn row(record: &str, names: bool) -> Option<Json> {
    let mut fields = Vec::new();
    let mut rest = record;
    if names {
        let (path, after) = record.split_once('\0')?;
        fields.push(("path".to_string(), path.into()));
        rest = after;
    }
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let number: i64 = rest[..digits].parse().ok()?;
    let context = match rest.as_bytes().get(digits)? {
        b':' => false,
        b'-' => true,
        _ => return None,
    };
    fields.push(("line_no".to_string(), number.into()));
    fields.push(("match".to_string(), rest[digits + 1..].into()));
    if context {
        fields.push(("context".to_string(), true.into()));
    }
    Some(Json::Object(fields))
}
