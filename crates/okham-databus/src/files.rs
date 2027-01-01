//! `ls -l`, `stat`, `find` and `df` as records (ST-DAT.12).
//!
//! These are not left to `jc`, because a file name can contain anything but NUL: line
//! ends, colours, or text that looks like another line of the listing. So the programs
//! are asked to end every name with a NUL, which all of them can. `df` cannot; its two
//! names are found by the columns of its heading.

use crate::adapters::{Adapted, Reader, RAW};
use crate::normalize::{Line, MAX_LINE_BYTES};
use okham_core::ipc::Json;
use std::ffi::OsString;

/// A file.
pub const ENTRY: &str = "file.entry.v1";
/// A filesystem and its space.
pub const FILESYSTEM: &str = "df.filesystem.v1";

/// A program that ends what it says about a file with a NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// `ls -l --zero`.
    Ls,
    /// `stat --printf` with four parts.
    Stat,
    /// `find`: only the path.
    Paths,
    /// `find -ls`: `-printf` with four parts.
    Find,
}

impl Listing {
    /// How many NULs belong to one file.
    fn parts(self) -> usize {
        match self {
            Listing::Ls | Listing::Paths => 1,
            Listing::Stat | Listing::Find => 4,
        }
    }
}

const STAT_FORMAT: &str = "--printf=%f %s %u %g %h %i %X %Y %Z %t %T %n\\0%U\\0%G\\0%N\\0";
const PATH_FORMAT: &str = "%p\\0";
const FIND_FORMAT: &str = "%s %m %n %i %T@ %p\\0%u\\0%g\\0%y%l\\0";

/// Options for `ls` that only change the look. The last one of a kind counts.
const LS_OPTIONS: [&str; 6] = [
    "--zero",
    "--quoting-style=literal",
    "--show-control-chars",
    "--indicator-style=none",
    "--block-size=1",
    "--time-style=+%s",
];
const DF_OPTIONS: [&str; 2] = [
    "--block-size=1",
    "--output=fstype,size,used,avail,pcent,source,target",
];

/// The adapter for one of the four programs. `None` if the caller wants something else
/// from it than these records.
pub fn adapt(program: &str, args: &[OsString]) -> Option<Adapted> {
    let words: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let end = words.iter().position(|word| word == "--");
    let options = &words[..end.unwrap_or(words.len())];
    let mut adapted = Adapted {
        args: args.to_vec(),
        reader: Reader::Raw,
        schema: RAW,
        env: &[],
    };
    if options
        .iter()
        .any(|word| word == "--help" || word == "--version")
    {
        return ["ls", "stat", "find", "df"]
            .contains(&program)
            .then_some(adapted);
    }
    // Behind the options of the caller, because the last one counts.
    let add = |adapted: &mut Adapted, extra: &[&str]| {
        let at = end.unwrap_or(args.len());
        adapted
            .args
            .splice(at..at, extra.iter().map(OsString::from));
    };
    match program {
        "ls" if ls_is_long(options) => {
            add(&mut adapted, &LS_OPTIONS);
            adapted.reader = Reader::Files(Listing::Ls);
            adapted.schema = ENTRY;
        }
        "stat" if options.iter().all(|word| stat_can(word)) => {
            add(&mut adapted, &[STAT_FORMAT]);
            // Without it the last part has quotes around the names.
            adapted.env = &[("QUOTING_STYLE", "literal")];
            adapted.reader = Reader::Files(Listing::Stat);
            adapted.schema = ENTRY;
        }
        "find" => {
            let (args, listing) = find_args(args, &words)?;
            adapted.args = args;
            adapted.reader = Reader::Files(listing);
            adapted.schema = ENTRY;
        }
        "df" => {
            adapted.args = df_args(args, options)?;
            let at = adapted.args.iter().position(|arg| arg == "--");
            let at = at.unwrap_or(adapted.args.len());
            let extra = DF_OPTIONS.iter().map(OsString::from);
            adapted.args.splice(at..at, extra);
            adapted.reader = Reader::Df;
            adapted.schema = FILESYSTEM;
        }
        _ => return None,
    }
    Some(adapted)
}

/// The letters of `-lah`, but nothing for `--all`, `-` and `file`.
fn letters(word: &str) -> &str {
    match word.strip_prefix('-') {
        Some(rest) if !rest.starts_with('-') => rest,
        _ => "",
    }
}

/// Whether `ls` prints details, and only such that a record has a place for.
fn ls_is_long(options: &[String]) -> bool {
    const LONG: [&str; 14] = [
        "--all",
        "--almost-all",
        "--classify",
        "--color",
        "--dereference",
        "--directory",
        "--file-type",
        "--full-time",
        "--group-directories-first",
        "--human-readable",
        "--inode",
        "--recursive",
        "--reverse",
        "--si",
    ];
    const WITH_VALUE: [&str; 6] = [
        "--block-size=",
        "--classify=",
        "--color=",
        "--indicator-style=",
        "--sort=",
        "--time-style=",
    ];
    let known = |word: &String| match word.strip_prefix("--") {
        Some(_) => {
            LONG.contains(&word.as_str()) || WITH_VALUE.iter().any(|name| word.starts_with(name))
        }
        None => letters(word)
            .chars()
            .all(|c| "1aABbdFhHiklLnNpqQrRStUvX".contains(c)),
    };
    let long = |word: &String| letters(word).contains(['l', 'n']) || word == "--full-time";
    options.iter().all(known) && options.iter().any(long)
}

fn stat_can(word: &str) -> bool {
    !word.starts_with('-') || ["-", "-L", "--dereference"].contains(&word)
}

/// `-P` and `-T` choose columns, and `df` refuses them together with other columns. They
/// are the only options that an adapter takes away.
fn df_args(args: &[OsString], options: &[String]) -> Option<Vec<OsString>> {
    const LONG: [&str; 7] = [
        "--all",
        "--human-readable",
        "--local",
        "--no-sync",
        "--si",
        "--sync",
        "--total",
    ];
    const WITH_VALUE: [&str; 3] = ["--block-size=", "--type=", "--exclude-type="];
    let mut kept = Vec::new();
    let mut value = false;
    for (arg, word) in args.iter().zip(options) {
        if std::mem::take(&mut value) || !word.starts_with('-') || word == "-" {
            kept.push(arg.clone());
        } else if word.starts_with("--") {
            if ["--portability", "--print-type"].contains(&word.as_str()) {
                continue;
            }
            let known = LONG.contains(&word.as_str())
                || WITH_VALUE.iter().any(|name| word.starts_with(name));
            known.then(|| kept.push(arg.clone()))?;
        } else if ["-t", "-x", "-B"].contains(&word.as_str()) {
            value = true;
            kept.push(arg.clone());
        } else if letters(word).chars().all(|c| "ahHklPT".contains(c)) {
            let rest: String = word.chars().filter(|c| !"PT".contains(*c)).collect();
            if rest != "-" {
                kept.push(rest.into());
            }
        } else {
            return None;
        }
    }
    kept.extend_from_slice(&args[options.len()..]);
    Some(kept)
}

/// Print our format wherever `find` would print a path or, with `-ls`, the details. If a
/// call has both, all get the details.
fn find_args(args: &[OsString], words: &[String]) -> Option<(Vec<OsString>, Listing)> {
    const ACTIONS: [&str; 13] = [
        "-delete",
        "-exec",
        "-execdir",
        "-files0-from",
        "-fls",
        "-fprint",
        "-fprint0",
        "-fprintf",
        "-help",
        "-ok",
        "-okdir",
        "-print0",
        "-printf",
    ];
    /// Followed by a new part of the expression and not by a value.
    const NO_VALUE: [&str; 28] = [
        "-a",
        "-and",
        "-d",
        "-daystart",
        "-depth",
        "-empty",
        "-executable",
        "-false",
        "-follow",
        "-ignore_readdir_race",
        "-ls",
        "-mount",
        "-noignore_readdir_race",
        "-nogroup",
        "-noleaf",
        "-not",
        "-nouser",
        "-nowarn",
        "-o",
        "-or",
        "-print",
        "-prune",
        "-quit",
        "-readable",
        "-true",
        "-warn",
        "-writable",
        "-xdev",
    ];
    /// These have to come first, or `find` warns.
    const GLOBAL: [&str; 9] = [
        "-d",
        "-depth",
        "-ignore_readdir_race",
        "-maxdepth",
        "-mindepth",
        "-mount",
        "-noignore_readdir_race",
        "-noleaf",
        "-xdev",
    ];
    let is = |list: &[&str], n: usize| words.get(n).is_some_and(|w| list.contains(&w.as_str()));
    let mut at = 0;
    while words
        .get(at)
        .is_some_and(|word| ["-H", "-L", "-P"].contains(&word.as_str()) || word.starts_with("-O"))
    {
        at += 1;
    }
    while words
        .get(at)
        .is_some_and(|word| !word.starts_with('-') && !["(", "!"].contains(&word.as_str()))
    {
        at += 1;
    }
    while is(&GLOBAL, at) {
        at += if is(&NO_VALUE, at) { 1 } else { 2 };
    }
    let at = at.min(args.len());

    let mut listing = Listing::Paths;
    let mut expression: Vec<OsString> = Vec::new();
    // Where the formats go.
    let mut formats = Vec::new();
    let mut value = false;
    for (arg, word) in args[at..].iter().zip(&words[at..]) {
        let option = !std::mem::take(&mut value) && word.starts_with('-');
        if option && ACTIONS.contains(&word.as_str()) {
            return None;
        }
        if option && ["-print", "-ls"].contains(&word.as_str()) {
            if word == "-ls" {
                listing = Listing::Find;
            }
            expression.extend(["-printf".into(), OsString::new()]);
            formats.push(expression.len() - 1);
            continue;
        }
        value = option && !NO_VALUE.contains(&word.as_str());
        expression.push(arg.clone());
    }
    if formats.is_empty() {
        if !expression.is_empty() {
            // `-o` binds less than an action behind it.
            expression.insert(0, "(".into());
            expression.push(")".into());
        }
        expression.extend(["-printf".into(), OsString::new()]);
        formats.push(expression.len() - 1);
    }
    for at in formats {
        expression[at] = match listing {
            Listing::Find => FIND_FORMAT.into(),
            _ => PATH_FORMAT.into(),
        };
    }
    let mut all = args[..at].to_vec();
    all.extend(expression);
    Some((all, listing))
}

/// This is not what the program was asked to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotUnderstood;

/// Splits a stream at every NUL and changes nothing else.
#[derive(Debug, Default)]
pub struct Records {
    record: Vec<u8>,
    seen: u64,
    start: u64,
}

impl Records {
    /// How many bytes came in so far.
    pub fn bytes_seen(&self) -> u64 {
        self.seen
    }

    /// Take the next chunk of the stream.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Line> {
        let mut records = Vec::new();
        for &byte in chunk {
            self.seen += 1;
            if byte == 0 {
                records.push(self.take(true));
                continue;
            }
            self.record.push(byte);
            // No path is as long. This is something else, and must not fill the memory.
            if self.record.len() == MAX_LINE_BYTES {
                records.push(self.take(false));
            }
        }
        records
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

/// Makes `file.entry.v1` out of what is between the NULs.
#[derive(Debug)]
pub struct Entries {
    listing: Listing,
    /// The first parts of a file whose last part is still to come.
    parts: Vec<String>,
    /// The directory that `ls` is listing. What it prints is relative to that.
    dir: Option<String>,
}

type Fields = Vec<(String, Json)>;

impl Entries {
    /// `args` are those of the command.
    pub fn new(listing: Listing, args: &[OsString]) -> Self {
        let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
        let end = words.iter().position(|word| word == "--");
        let end = end.unwrap_or(words.len());
        let options = words[..end]
            .iter()
            .filter(|w| !w.starts_with('-') || *w == "-");
        let operands: Vec<_> = options.chain(words.iter().skip(end + 1)).collect();
        // For more than one, `ls` says which directory it lists. No option that takes
        // a separate value is let through.
        let dir = match operands[..] {
            [one] if listing == Listing::Ls => Some(one.to_string()),
            _ => None,
        };
        Self {
            listing,
            parts: Vec::new(),
            dir,
        }
    }

    /// Take the text before the next NUL. `Ok(None)` if there is nothing to say yet,
    /// and an error if this is not what was asked for.
    pub fn take(&mut self, record: &str) -> Result<Option<Json>, NotUnderstood> {
        let numbers = match self.listing {
            Listing::Ls | Listing::Paths => 0,
            Listing::Stat => 11,
            Listing::Find => 5,
        };
        if self.parts.is_empty() && numbers > 0 {
            // Look at the first part at once, so that nothing else waits for a second.
            split(record, numbers).ok_or(NotUnderstood)?;
        }
        self.parts.push(record.to_string());
        if self.parts.len() < self.listing.parts() {
            return Ok(None);
        }
        let parts = std::mem::take(&mut self.parts);
        let fields = match self.listing {
            Listing::Ls => return self.ls(&parts[0]),
            Listing::Stat => stat(&parts),
            Listing::Paths => Some(vec![field("path", parts[0].as_str())]),
            Listing::Find => find(&parts),
        };
        fields
            .map(|fields| Some(Json::Object(fields)))
            .ok_or(NotUnderstood)
    }

    fn ls(&mut self, record: &str) -> Result<Option<Json>, NotUnderstood> {
        let is_total = |line: &str| {
            line.strip_prefix("total ")
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        };
        if is_total(record) {
            return Ok(None);
        }
        // An empty line comes before every heading but the first, and never before a file.
        let heading = record.strip_prefix('\n');
        if heading.is_none() {
            if let Some(fields) = self.ls_file(record) {
                return Ok(Some(Json::Object(fields)));
            }
        }
        let (dir, total) = heading
            .unwrap_or(record)
            .rsplit_once(":\n")
            .ok_or(NotUnderstood)?;
        is_total(total).then_some(()).ok_or(NotUnderstood)?;
        self.dir = Some(dir.to_string());
        Ok(None)
    }

    fn ls_file(&self, record: &str) -> Option<Fields> {
        let mut rest = record;
        let mut word = || {
            let (word, after) = rest.trim_start_matches(' ').split_once(' ')?;
            rest = after;
            Some(word)
        };
        let mut first = word()?;
        let inode = first.parse::<i64>().ok();
        if inode.is_some() {
            first = word()?;
        }
        let (kind, mode) = mode(first)?;
        let links: i64 = word()?.parse().ok()?;
        let (owner, group) = (word()?, word()?);
        let size = word()?;
        let device = match size.strip_suffix(',') {
            Some(major) => Some(format!("{major},{}", word()?)),
            None => None,
        };
        let mtime: i64 = word()?.parse().ok()?;
        let mut name = rest;
        let mut target = None;
        if kind == "symlink" {
            // The size of a link is the length of its target. That tells which of
            // several arrows is the real one.
            let length: usize = size.parse().ok()?;
            let at = name.len().checked_sub(length + 4);
            let at = at.filter(|at| name.get(*at..at + 4) == Some(" -> "));
            let at = at.or_else(|| name.find(" -> "))?;
            target = Some(&name[at + 4..]);
            name = &name[..at];
        }
        let path = match &self.dir {
            // A single file, or one of several, is printed as it was given.
            Some(dir) if self.lists(name) => {
                format!("{}/{name}", dir.strip_suffix('/').unwrap_or(dir))
            }
            _ => name.to_string(),
        };
        let mut fields = vec![field("path", path), field("type", kind)];
        match device {
            Some(device) => fields.push(field("device", device)),
            None => fields.push(field("size", size.parse::<i64>().ok()?)),
        }
        fields.push(field("mode", mode));
        fields.extend(names(owner, group));
        fields.push(field("links", links));
        fields.extend(inode.map(|inode| field("inode", inode)));
        fields.push(field("mtime", mtime));
        fields.extend(target.map(|target| field("target", target)));
        Some(fields)
    }

    /// Whether this name is an entry of the directory. In a directory a name has no
    /// slash, and a file that was given is printed the way it was given.
    fn lists(&self, name: &str) -> bool {
        !name.contains('/') && self.dir.as_deref() != Some(name)
    }
}

fn field(name: &str, value: impl Into<Json>) -> (String, Json) {
    (name.to_string(), value.into())
}

/// Without a name, and `ls` with `-n`, there is the number.
fn names(owner: &str, group: &str) -> [(String, Json); 2] {
    [("owner", "uid", owner), ("group", "gid", group)].map(|(name, number, text)| {
        match text.parse::<i64>() {
            Ok(id) => field(number, id),
            Err(_) => field(name, text),
        }
    })
}

/// The first `count` words, and the rest after exactly one space.
fn split(text: &str, count: usize) -> Option<(Vec<&str>, &str)> {
    let mut words: Vec<_> = text.splitn(count + 1, ' ').collect();
    let rest = words.pop().filter(|rest| !rest.is_empty())?;
    let good = |word: &&str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b".-".contains(&b))
    };
    (words.len() == count && words.iter().all(good)).then_some((words, rest))
}

fn stat(parts: &[String]) -> Option<Fields> {
    let (numbers, path) = split(&parts[0], 11)?;
    let raw = u32::from_str_radix(numbers[0], 16).ok()?;
    let kind = kind_of(raw);
    let number = |n: usize| numbers[n].parse::<i64>().ok();
    let mut fields = vec![field("path", path), field("type", kind)];
    if ["char", "block"].contains(&kind) {
        let hex = |n: usize| u32::from_str_radix(numbers[n], 16).ok();
        fields.push(field("device", format!("{},{}", hex(9)?, hex(10)?)));
    } else {
        fields.push(field("size", number(1)?));
    }
    fields.push(field("mode", octal(raw)?));
    fields.push(field("uid", number(2)?));
    fields.push(field("gid", number(3)?));
    fields.push(field("owner", parts[1].as_str()));
    fields.push(field("group", parts[2].as_str()));
    for (name, n) in [
        ("links", 4),
        ("inode", 5),
        ("atime", 6),
        ("mtime", 7),
        ("ctime", 8),
    ] {
        fields.push(field(name, number(n)?));
    }
    let target = parts[3]
        .strip_prefix(path)
        .and_then(|rest| rest.strip_prefix(" -> "));
    fields.extend(target.map(|target| field("target", target)));
    Some(fields)
}

fn find(parts: &[String]) -> Option<Fields> {
    let (numbers, path) = split(&parts[0], 5)?;
    let number = |n: usize| numbers[n].parse::<i64>().ok();
    let mut kind = parts[3].chars();
    let kind = kind_from(kind.next()?);
    let mut fields = vec![field("path", path), field("type", kind)];
    fields.push(field("size", number(0)?));
    fields.push(field("mode", number(1)?));
    fields.extend(names(&parts[1], &parts[2]));
    fields.push(field("links", number(2)?));
    fields.push(field("inode", number(3)?));
    let seconds = numbers[4].split('.').next()?;
    fields.push(field("mtime", seconds.parse::<i64>().ok()?));
    if kind == "symlink" {
        fields.push(field("target", &parts[3][1..]));
    }
    Some(fields)
}

fn kind_from(letter: char) -> &'static str {
    match letter {
        '-' | 'f' => "file",
        'd' => "dir",
        'l' => "symlink",
        'p' => "fifo",
        's' => "socket",
        'c' => "char",
        'b' => "block",
        _ => "unknown",
    }
}

fn kind_of(raw: u32) -> &'static str {
    match raw >> 12 {
        0o01 => "fifo",
        0o02 => "char",
        0o04 => "dir",
        0o06 => "block",
        0o10 => "file",
        0o12 => "symlink",
        0o14 => "socket",
        _ => "unknown",
    }
}

/// 0o644 as the number 644.
fn octal(mode: u32) -> Option<i64> {
    format!("{:o}", mode & 0o7777).parse().ok()
}

/// `drwxr-xr-t`, perhaps with a `+` for an ACL.
fn mode(text: &str) -> Option<(&'static str, i64)> {
    let letters: Vec<char> = text.chars().collect();
    if !(10..=11).contains(&letters.len()) {
        return None;
    }
    let mut bits = 0;
    for (n, letter) in letters[1..10].iter().enumerate() {
        let bit = 0o400 >> n;
        let special = 0o4000 >> (n / 3);
        bits |= match (n % 3, letter) {
            (_, '-') => 0,
            (0, 'r') | (1, 'w') | (2, 'x') => bit,
            (2, 's' | 't') => bit | special,
            (2, 'S' | 'T') => special,
            _ => return None,
        };
    }
    match kind_from(letters[0]) {
        "unknown" => None,
        kind => Some((kind, octal(bits)?)),
    }
}

/// Reads the lines of `df`.
#[derive(Debug, Default)]
pub struct Df {
    /// Where the source and the target begin.
    columns: Option<(usize, usize)>,
}

impl Df {
    /// Take a line. `Ok(None)` for the heading, and an error if this is not what was
    /// asked for.
    pub fn take(&mut self, line: &str) -> Result<Option<Json>, NotUnderstood> {
        let Some((source, target)) = self.columns else {
            let source = line.find("Filesystem");
            let target = line.find("Mounted on");
            self.columns = source.zip(target);
            let good = line.starts_with("Type ") && self.columns.is_some();
            return if good { Ok(None) } else { Err(NotUnderstood) };
        };
        Self::row(line, source, target)
            .map(Some)
            .ok_or(NotUnderstood)
    }

    fn row(line: &str, source: usize, target: usize) -> Option<Json> {
        let characters: Vec<char> = line.chars().collect();
        // `df` counts how wide the characters are in a terminal. Some are not one wide, and
        // then only a single ` /` can say where the place begins.
        let from_here = characters.get(source..)?;
        let target = if from_here.iter().any(|c| *c > '\u{2ff}') {
            let mut places = from_here
                .windows(2)
                .enumerate()
                .filter(|(_, pair)| pair[0] == ' ' && pair[1] == '/');
            let (at, _) = places.next()?;
            places.next().is_none().then_some(source + at + 1)?
        } else {
            target
        };
        let part = |from: usize, to: usize| -> Option<String> {
            (*characters.get(from.checked_sub(1)?)? == ' ').then_some(())?;
            let part: String = characters.get(from..to)?.iter().collect();
            Some(part.trim_end_matches(' ').to_string()).filter(|part| !part.is_empty())
        };
        let names = (part(source, target)?, part(target, characters.len())?);
        let numbers: String = characters[..source].iter().collect();
        let words: Vec<&str> = numbers.split_whitespace().collect();
        let [fstype, size, used, avail, percent] = words[..] else {
            return None;
        };
        let mut fields = vec![
            field("source", names.0),
            field("target", names.1),
            field("fstype", fstype),
        ];
        let percent = percent.trim_end_matches('%');
        for (name, text) in [
            ("size_bytes", size),
            ("used_bytes", used),
            ("avail_bytes", avail),
            ("use_pct", percent),
        ] {
            // `-` means that there is no such number.
            if text != "-" {
                fields.push(field(name, text.parse::<i64>().ok()?));
            }
        }
        Some(Json::Object(fields))
    }
}
