//! `ps` as records (ST-DAT.13).
//!
//! `ps` prints its columns for people: how many there are depends on the options, and the
//! times have three formats. So it is asked for the columns that a record needs, with the
//! command line last, because that can contain anything.

use okham_core::ipc::Json;
use std::ffi::OsString;

/// A process.
pub const PROCESS: &str = "ps.process.v1";

/// How much the caller asked for. A record says no more than `ps` would, because the
/// reader pays for every column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Columns {
    /// `ps -e`: the name of the program.
    Name,
    /// `ps ax`: its state and command line.
    CommandLine,
    /// `ps aux` and `ps -ef`: its user and times too.
    Full,
}

impl Columns {
    /// The columns for `-o`, and what they are called in a record.
    fn list(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Columns::Name => &[
                ("pid", "pid"),
                ("ppid", "ppid"),
                ("rss", "rss_bytes"),
                ("comm", "name"),
            ],
            Columns::CommandLine => &[
                ("pid", "pid"),
                ("ppid", "ppid"),
                ("stat", "state"),
                ("rss", "rss_bytes"),
                ("args", "command"),
            ],
            Columns::Full => &[
                ("pid", "pid"),
                ("ppid", "ppid"),
                ("user:32", "user"),
                ("stat", "state"),
                ("pcpu", "cpu_pct"),
                ("rss", "rss_bytes"),
                ("etimes", "elapsed_s"),
                ("cputimes", "cpu_s"),
                ("args", "command"),
            ],
        }
    }

    /// Read one line. `None` if this is not what was asked for.
    pub fn row(self, line: &str) -> Option<Json> {
        let (last, columns) = self.list().split_last()?;
        let mut rest = line;
        let mut fields = Vec::new();
        for (_, name) in columns {
            let (word, after) = rest.trim_start_matches(' ').split_once(' ')?;
            rest = after;
            let value = match *name {
                "user" | "state" => word.into(),
                "cpu_pct" => Json::Number(word.parse().ok()?),
                "rss_bytes" => word.parse::<i64>().ok()?.checked_mul(1024)?.into(),
                _ => word.parse::<i64>().ok()?.into(),
            };
            fields.push(((*name).to_string(), value));
        }
        fields.push((last.1.to_string(), rest.into()));
        Some(Json::Object(fields))
    }
}

/// The options of the caller without those for the look, and with our columns. `None` if
/// the caller chose columns, or wants something that has no place in a record.
pub fn adapt(args: &[OsString]) -> Option<(Vec<OsString>, Columns)> {
    const DROP: [&str; 6] = [
        "--forest",
        "--headers",
        "--no-heading",
        "--no-headers",
        "--no-headings",
        "--noheaders",
    ];
    const WITH_VALUE: [&str; 10] = [
        "--Group",
        "--User",
        "--group",
        "--pid",
        "--ppid",
        "--quick-pid",
        "--sid",
        "--sort",
        "--tty",
        "--user",
    ];
    let mut kept: Vec<OsString> = Vec::new();
    let mut processes = Vec::new();
    let mut columns = Columns::Name;
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        let word = arg.to_str()?;
        if DROP.contains(&word) {
            continue;
        }
        if word.starts_with("--") {
            let (name, value) = word
                .split_once('=')
                .map_or((word, false), |(n, _)| (n, true));
            WITH_VALUE.contains(&name).then_some(())?;
            kept.push(arg.clone());
            if !value {
                kept.push(words.next()?.clone());
            }
            continue;
        }
        // `ps -aux` means `ps aux`, unless there is a user called x.
        let (bsd, letters) = match word.strip_prefix('-') {
            Some(rest) if !rest.starts_with("aux") => (false, rest),
            Some(rest) => (true, rest),
            None => (true, word),
        };
        if letters.is_empty() {
            return None;
        }
        if bsd {
            if columns == Columns::Name {
                columns = Columns::CommandLine;
            }
            if letters.bytes().all(|b| b.is_ascii_digit() || b == b',') {
                processes.push(arg.clone());
                continue;
            }
            let mut rest = String::new();
            for letter in letters.chars() {
                match letter {
                    'a' | 'g' | 'r' | 'T' | 'x' => rest.push(letter),
                    'j' | 'l' | 'u' | 'v' => columns = Columns::Full,
                    'f' | 'h' | 'w' => {}
                    _ => return None,
                }
            }
            // An option of this kind also changes which processes are shown, so one has
            // to stay. This one does nothing else that matters.
            rest.push('w');
            kept.push(rest.into());
            continue;
        }
        let mut rest = String::from("-");
        for (at, letter) in letters.char_indices() {
            match letter {
                'A' | 'N' | 'a' | 'd' | 'e' => rest.push(letter),
                'F' | 'f' | 'j' | 'l' => columns = Columns::Full,
                'H' | 'w' | 'y' => {}
                'C' | 'G' | 'U' | 'g' | 'p' | 'q' | 's' | 't' | 'u' => {
                    let value = &letters[at + 1..];
                    rest.push(letter);
                    rest.push_str(value);
                    kept.push(std::mem::take(&mut rest).into());
                    if value.is_empty() {
                        kept.push(words.next()?.clone());
                    }
                    break;
                }
                _ => return None,
            }
        }
        if rest.len() > 1 {
            kept.push(rest.into());
        }
    }
    let list: Vec<_> = columns.list().iter().map(|(name, _)| *name).collect();
    kept.push("-ww".into());
    // A heading can only be left out one column at a time.
    for name in list {
        kept.extend(["-o".into(), format!("{name}=").into()]);
    }
    // `ps` takes a number without an option only at the end.
    kept.extend(processes);
    Some((kept, columns))
}
