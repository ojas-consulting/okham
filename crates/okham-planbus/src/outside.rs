//! Steps that no snapshot can undo: they change something outside this system (ST-RLB.14).
//!
//! A plan says so with `"non_snapshot_atomic": true`. The usual ones are noticed without
//! that: a mail, a POST, another machine, a running database. What a script does cannot be
//! seen here, and `"non_snapshot_atomic": false` says that the guess is wrong.

use crate::packages::program;
use crate::plan::{Impact, Run, Step};
use okham_core::ids::StepId;

/// Programs that send mail.
const MAIL: [&str; 7] = [
    "mail", "mailx", "s-nail", "sendmail", "mutt", "msmtp", "swaks",
];
/// Programs that talk to a running database.
const DATABASE: [&str; 7] = [
    "psql",
    "mysql",
    "mariadb",
    "mongosh",
    "redis-cli",
    "createdb",
    "dropdb",
];
/// What sends something with this first word.
const SENDS: [(&str, &str); 5] = [
    ("git", "push"),
    ("docker", "push"),
    ("podman", "push"),
    ("npm", "publish"),
    ("cargo", "publish"),
];
/// The first words of SQL that only looks.
const LOOKS: [&str; 4] = ["select", "show", "explain", "describe"];
/// Words with which SQL changes something, wherever they are.
const WRITES: [&str; 14] = [
    "insert", "update", "delete", "drop", "create", "alter", "truncate", "grant", "revoke", "copy",
    "merge", "replace", "call", "into",
];
/// The same for `redis-cli`.
const LOOKS_REDIS: [&str; 12] = [
    "ping", "get", "mget", "hget", "hgetall", "info", "keys", "scan", "ttl", "exists", "type",
    "dbsize",
];
/// What can be before a program, with those of its options that have a value.
const BEFORE: [(&str, &str); 18] = [
    ("sudo", "ughpCTUrRD"),
    ("runuser", "ugG"),
    ("env", "uCS"),
    ("timeout", "sk"),
    ("xargs", "nIPLdasE"),
    ("nice", "n"),
    ("nohup", ""),
    ("setsid", ""),
    ("command", ""),
    ("exec", "a"),
    ("time", "of"),
    ("if", ""),
    ("then", ""),
    ("else", ""),
    ("do", ""),
    ("while", ""),
    ("until", ""),
    ("!", ""),
];

/// Why a step cannot be undone, or `None` if it can.
pub fn reason(step: &Step) -> Option<String> {
    match step.non_snapshot_atomic {
        Some(false) => None,
        None if step.impact_class == Some(Impact::ReadOnly) => None,
        None => noticed(&step.run),
        Some(true) => Some(noticed(&step.run).unwrap_or_else(|| {
            "the plan says that it changes something outside this system".to_string()
        })),
    }
}

/// The steps that cannot be undone, with the reasons.
pub fn steps(steps: &[Step]) -> Vec<(&StepId, String)> {
    let steps = steps.iter();
    steps
        .filter_map(|step| Some((&step.step_id, reason(step)?)))
        .collect()
}

/// About some steps, for people.
pub fn sentence(steps: &[(&StepId, String)]) -> String {
    let one = |(id, why): &(&StepId, String)| format!("{id} cannot be undone: {why}.");
    steps.iter().map(one).collect::<Vec<_>>().join(" ")
}

/// What is said about a step that ran.
pub fn warning(why: &str) -> String {
    format!("This cannot be undone: {why}.")
}

fn noticed(run: &Run) -> Option<String> {
    match run {
        Run::Argv(argv) => command(argv),
        Run::Shell(line) => commands(line).iter().find_map(|words| command(words)),
    }
}

/// What one command does outside, if it does.
fn command(words: &[String]) -> Option<String> {
    let mut words = words;
    while let Some((first, rest)) = words.split_first() {
        let name = program(first);
        let is_variable = first.contains('=') && !first.starts_with('-');
        if is_variable || first == "{" {
            words = rest;
            continue;
        }
        let Some((_, valued)) = BEFORE.iter().find(|(before, _)| *before == name) else {
            break;
        };
        words = after_options(rest, valued);
        if name == "timeout" {
            words = words.get(1..)?;
        }
    }
    let (first, args) = words.split_first()?;
    let name = program(first);
    if args.iter().any(|arg| arg == "--version" || arg == "--help") {
        return None;
    }
    if ["sh", "bash", "dash"].contains(&name) {
        let at = args
            .iter()
            .position(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c'))?;
        return commands(args.get(at + 1)?)
            .iter()
            .find_map(|words| command(words));
    }
    let what = match name {
        "curl" if curl_sends(args) => "it sends data to a server",
        "wget" if wget_sends(args) => "it sends data to a server",
        "ssh" | "sftp" if args.iter().any(|arg| !arg.starts_with('-')) => {
            "it can change another machine"
        }
        "scp" | "rsync" if args.last().is_some_and(|to| is_remote(to)) => {
            "it changes another machine"
        }
        name if MAIL.contains(&name) && !args.is_empty() => "it sends mail",
        name if DATABASE.contains(&name) && !only_looks(name, args) => {
            "it can change a running database"
        }
        name => {
            let word = after_options(args, "Cc").first()?;
            let sends = |(program, sends): &(&str, &str)| *program == name && *sends == word;
            SENDS.iter().find(|one| sends(one))?;
            return Some(format!("it sends something to a server ({name} {word})"));
        }
    };
    Some(format!("{what} ({name})"))
}

/// The words after the options. Those in `valued` have a value, in the next word if not in
/// the same.
fn after_options<'a>(words: &'a [String], valued: &str) -> &'a [String] {
    let mut words = words;
    while let Some((first, rest)) = words.split_first() {
        if !first.starts_with('-') || first == "-" {
            break;
        }
        let has_value = first.len() == 2 && first.ends_with(|c| valued.contains(c));
        words = rest.get(usize::from(has_value)..).unwrap_or_default();
    }
    words
}

fn only_asks(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS"].contains(&method.to_ascii_uppercase().as_str())
}

fn curl_sends(args: &[String]) -> bool {
    let (mut has_data, mut as_query, mut method) = (false, false, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            has_data |= name.starts_with("data") || name.starts_with("form");
            has_data |= name == "json" || name == "upload-file";
            as_query |= name == "get";
            if name == "request" {
                method = value.or_else(|| args.next().cloned());
            }
        } else if let Some(short) = arg.strip_prefix('-') {
            for (at, option) in short.char_indices() {
                match option {
                    'd' | 'F' | 'T' => has_data = true,
                    'G' => as_query = true,
                    'X' => {
                        let here = Some(&short[at + 1..]).filter(|rest| !rest.is_empty());
                        method = here.map(str::to_string).or_else(|| args.next().cloned());
                    }
                    _ => {}
                }
                // The rest of the word is the value of this one.
                if "dFTXoHuAbcemwxKECDPQrtyYz".contains(option) {
                    break;
                }
            }
        }
    }
    match method {
        Some(method) => !only_asks(&method),
        None => has_data && !as_query,
    }
}

fn wget_sends(args: &[String]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let method = match arg.strip_prefix("--method") {
            Some("") => args.next().map(String::as_str),
            Some(value) => value.strip_prefix('='),
            None => None,
        };
        let has_data = arg.starts_with("--post-") || arg.starts_with("--body-");
        if has_data || method.is_some_and(|method| !only_asks(method)) {
            return true;
        }
    }
    false
}

/// `host:path`, as `scp` and `rsync` take it.
fn is_remote(word: &str) -> bool {
    word.split_once(':')
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/'))
}

fn only_looks(name: &str, args: &[String]) -> bool {
    if name == "redis-cli" {
        let word = after_options(args, "hpnaus").first();
        return word.is_some_and(|word| LOOKS_REDIS.contains(&word.to_lowercase().as_str()));
    }
    // Without a command in its arguments it reads one from somewhere else.
    let given = args.iter().enumerate().find_map(|(at, arg)| {
        let long = arg
            .strip_prefix("--command=")
            .or(arg.strip_prefix("--execute="));
        let is_next = arg == "--command"
            || arg == "--execute"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with(['c', 'e']));
        long.or_else(|| args.get(at + 1).filter(|_| is_next).map(String::as_str))
    });
    let sql = given.unwrap_or("").to_lowercase();
    let mut words = sql.split(|c: char| !c.is_alphanumeric() && c != '_');
    let first = words.clone().find(|word| !word.is_empty());
    first.is_some_and(|word| LOOKS.contains(&word)) && !words.any(|word| WRITES.contains(&word))
}

/// The words of every command in a line, as `bash` would split it. Variables stay as they are.
fn commands(line: &str) -> Vec<Vec<String>> {
    let mut all = vec![Vec::new()];
    let mut word: Option<String> = None;
    let mut inside = Vec::new();
    // The ends of the texts that begin after this line.
    let mut ends: Vec<String> = Vec::new();
    let mut chars = line.chars().peekable();
    let mut last = ' ';
    while let Some(c) = chars.next() {
        let before = std::mem::replace(&mut last, c);
        match c {
            '\'' => {
                let text = word.get_or_insert_with(String::new);
                text.extend(chars.by_ref().take_while(|c| *c != '\''));
            }
            '"' => {
                let mut text = String::new();
                while let Some(c) = chars.next().filter(|c| *c != '"') {
                    text.push(c);
                    if c == '\\' {
                        text.extend(chars.next());
                    } else if c == '$' && chars.peek() == Some(&'(') {
                        // To its end, because there can be quotes in it.
                        let mut depth = 0;
                        let nested = chars.by_ref().take_while(|c| {
                            depth += i32::from(*c == '(') - i32::from(*c == ')');
                            depth > 0
                        });
                        inside.push(nested.collect::<String>());
                    }
                }
                word.get_or_insert_with(String::new).push_str(&text);
            }
            '\\' => word
                .get_or_insert_with(String::new)
                .extend(chars.next().filter(|c| *c != '\n')),
            '#' if word.is_none() => {
                while chars.peek().is_some_and(|c| *c != '\n') {
                    chars.next();
                }
            }
            '<' if before == '<' && chars.peek() != Some(&'<') => {
                let mut end = String::new();
                while let Some(c) = chars
                    .peek()
                    .filter(|c| !" \t\n;|&<>)".contains(**c) || end.is_empty() && **c == ' ')
                {
                    if !"-'\"\\ ".contains(*c) || (*c == '-' && !end.is_empty()) {
                        end.push(*c);
                    }
                    chars.next();
                }
                ends.push(end);
                word = None;
            }
            // `2>&1` and `&>file` are no ends.
            '&' if before == '>' || chars.peek() == Some(&'>') => {}
            ';' | '&' | '|' | '(' | ')' | '\n' | '`' | ' ' | '\t' => {
                if let (Some(word), Some(words)) = (word.take(), all.last_mut()) {
                    words.push(word);
                }
                if c != ' ' && c != '\t' {
                    all.push(Vec::new());
                }
                if c == '\n' {
                    for end in ends.drain(..) {
                        // The text up to its end is no command.
                        loop {
                            let line: String = chars.by_ref().take_while(|c| *c != '\n').collect();
                            if line.trim() == end || chars.peek().is_none() {
                                break;
                            }
                        }
                    }
                }
            }
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    if let (Some(word), Some(words)) = (word, all.last_mut()) {
        words.push(word);
    }
    all.extend(inside.iter().flat_map(|line| commands(line)));
    all.retain(|words| !words.is_empty());
    all
}
