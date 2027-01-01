//! `databus wrap`: run a command and turn what it prints into records
//! (ST-DAT.8, ST-DAT.9, `DESIGN.md` §3.2.4 flow A).
//!
//! Nothing is printed before the command has ended or said more than fits inline.
//! Only then is it known whether the reader gets everything, or the beginning, the
//! end and a handle to all of it.

use crate::error::{Category, End, ErrorEnvelope};
use crate::record::{to_table, Ids, Kind, Record, Summary};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_core::taint::{Taint, TaintLevel};
use std::collections::VecDeque;

/// `OKHAM_MAX_INLINE_BYTES` if nothing else is said.
pub const MAX_INLINE_BYTES: usize = 16 * 1024;

/// Kept free of the inline limit for envelopes, faults and the summary.
const RESERVE: usize = 3 * 1024;
/// What one envelope costs around its payload.
const ENVELOPE: usize = 260;
/// How much of a spilled result is still shown.
const HEAD_BYTES: usize = 1536;
const TAIL_ITEMS: usize = 5;
const TAIL_BYTES: usize = 1024;
/// How many rows go to the store at once.
const BATCH: usize = 256;

/// Where a complete result was put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// `objstore://q/<id>`.
    pub handle: String,
    /// How many rows it has.
    pub rows: u64,
}

/// Takes the rows of one result that is too long to show.
pub trait Spill {
    /// Store some more rows.
    fn add(&mut self, rows: Vec<Json>) -> Result<(), String>;
    /// That was all.
    fn finish(self: Box<Self>) -> Result<Stored, String>;
}

/// Opens a [`Spill`] when one is needed. The argument describes where the rows come
/// from.
pub type OpenSpill<'a> = dyn Fn(&str) -> Result<Box<dyn Spill>, String> + 'a;

/// One thing a command said.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A line that no adapter understood.
    Line {
        /// `stdout` or `stderr`.
        stream: &'static str,
        /// The text without its line end.
        text: String,
        /// Whether escape sequences were taken out.
        stripped: bool,
        /// Whether it had a line end.
        complete: bool,
    },
    /// An object with a schema.
    Data {
        /// Its schema.
        schema: String,
        /// The object.
        data: Json,
    },
}

impl Item {
    /// The row for the store.
    fn row(&self, number: u64) -> Json {
        match self {
            Item::Line { stream, text, .. } => json_object([
                ("n", number.into()),
                ("stream", (*stream).into()),
                ("line", text.as_str().into()),
            ]),
            Item::Data { data, .. } => data.clone(),
        }
    }

    fn same_group(&self, other: &Item) -> bool {
        match (self, other) {
            (Item::Line { stream: a, .. }, Item::Line { stream: b, .. }) => a == b,
            (Item::Data { schema: a, .. }, Item::Data { schema: b, .. }) => a == b,
            _ => false,
        }
    }

    /// About how many bytes this adds to the output after `previous`.
    fn cost(&self, previous: Option<&Item>) -> usize {
        let same = previous.is_some_and(|previous| previous.same_group(self));
        let size = match self {
            Item::Line { text, .. } => to_json_string(&text.as_str().into()).len() + 1,
            Item::Data { data, .. } => {
                let mut size = to_json_string(data).len();
                // In a table a key is written once.
                if let (true, Json::Object(fields)) = (same, data) {
                    size -= fields.iter().map(|(key, _)| key.len() + 3).sum::<usize>();
                }
                size
            }
        };
        size + if same { 0 } else { ENVELOPE }
    }
}

enum Rest {
    /// Everything fits so far.
    Inline,
    /// All rows go to the store, these are still to be sent.
    Stored(Box<dyn Spill>, Vec<Json>),
    /// They cannot be stored.
    Lost(String),
}

/// Collects items, and decides what is shown and what is stored.
pub struct Collector<'a> {
    limit: usize,
    source: String,
    open: &'a OpenSpill<'a>,
    head: Vec<Item>,
    /// The last items, with their numbers.
    tail: VecDeque<(u64, Item)>,
    /// The last lines of stderr. They say why something failed, and must not get lost
    /// between a long beginning and a long end of stdout.
    complaints: VecDeque<(u64, Item)>,
    cost: usize,
    total: u64,
    rest: Rest,
}

/// What came out of a [`Collector`].
pub struct Collected {
    head: Vec<Item>,
    omitted: u64,
    tail: Vec<Item>,
    /// How many items there were.
    pub total: u64,
    /// Where all of them are, if they did not fit.
    pub stored: Option<Stored>,
    /// Why some of them are lost.
    pub lost: Option<String>,
}

impl<'a> Collector<'a> {
    /// `source` says where the items come from, `open` is called if they do not fit
    /// into `max_inline` bytes.
    pub fn new(max_inline: usize, source: String, open: &'a OpenSpill<'a>) -> Self {
        Self {
            limit: max_inline.saturating_sub(RESERVE).max(HEAD_BYTES / 4),
            source,
            open,
            head: Vec::new(),
            tail: VecDeque::new(),
            complaints: VecDeque::new(),
            cost: 0,
            total: 0,
            rest: Rest::Inline,
        }
    }

    /// Take one item.
    pub fn push(&mut self, item: Item) {
        self.total += 1;
        if matches!(self.rest, Rest::Inline) {
            self.cost += item.cost(self.head.last());
            if self.cost <= self.limit {
                self.head.push(item);
                return;
            }
            self.overflow();
        }
        let row = item.row(self.total);
        self.send(row);
        let complaint = matches!(
            item,
            Item::Line {
                stream: "stderr",
                ..
            }
        );
        let last = if complaint {
            &mut self.complaints
        } else {
            &mut self.tail
        };
        last.push_back((self.total, item));
        let too_long = |last: &VecDeque<(u64, Item)>| {
            let bytes: usize = last.iter().map(|(_, item)| item.cost(Some(item))).sum();
            last.len() > TAIL_ITEMS || (last.len() > 1 && bytes > TAIL_BYTES)
        };
        while too_long(last) {
            last.pop_front();
        }
    }

    /// The items do not fit: store them all and keep only the first ones.
    fn overflow(&mut self) {
        self.rest = match (self.open)(&self.source) {
            Ok(spill) => Rest::Stored(spill, Vec::new()),
            Err(reason) => Rest::Lost(reason),
        };
        let head = std::mem::take(&mut self.head);
        let mut cost = 0;
        for (index, item) in head.into_iter().enumerate() {
            self.send(item.row(index as u64 + 1));
            cost += item.cost(self.head.last());
            if cost <= HEAD_BYTES {
                self.head.push(item);
            }
        }
    }

    fn send(&mut self, row: Json) {
        if let Rest::Stored(spill, waiting) = &mut self.rest {
            waiting.push(row);
            if waiting.len() >= BATCH {
                if let Err(reason) = spill.add(std::mem::take(waiting)) {
                    self.rest = Rest::Lost(reason);
                }
            }
        }
    }

    /// No more items.
    pub fn finish(self) -> Collected {
        let (stored, lost) = match self.rest {
            Rest::Inline => (None, None),
            Rest::Lost(reason) => (None, Some(reason)),
            Rest::Stored(mut spill, waiting) => {
                match spill.add(waiting).and_then(|()| spill.finish()) {
                    Ok(stored) => (Some(stored), None),
                    Err(reason) => (None, Some(reason)),
                }
            }
        };
        let mut tail: Vec<_> = self.tail.into_iter().chain(self.complaints).collect();
        tail.sort_by_key(|(number, _)| *number);
        let tail: Vec<_> = tail.into_iter().map(|(_, item)| item).collect();
        Collected {
            omitted: self.total - (self.head.len() + tail.len()) as u64,
            head: self.head,
            tail,
            total: self.total,
            stored,
            lost,
        }
    }
}

impl Collected {
    /// How many items are shown.
    pub fn shown(&self) -> u64 {
        self.total - self.omitted
    }

    /// One record for every run of items of the same kind.
    pub fn records(&self, ids: &Ids, taint: &Taint) -> Vec<Record> {
        let mut groups: Vec<(u64, Vec<&Item>)> = Vec::new();
        for (items, omitted) in [(&self.head, 0), (&self.tail, self.omitted)] {
            for (index, item) in items.iter().enumerate() {
                match groups.last_mut() {
                    Some((_, group)) if index > 0 && group[0].same_group(item) => group.push(item),
                    _ => groups.push((if index == 0 { omitted } else { 0 }, vec![item])),
                }
            }
        }
        let ts = Timestamp::now().to_rfc3339();
        let record = |(seq, (omitted, group)): (usize, &(u64, Vec<&Item>))| {
            let (payload_schema, data) = payload(*omitted, group);
            Record {
                seq: seq as u64,
                ts: ts.clone(),
                ids: ids.clone(),
                kind: Kind::Record,
                payload_schema,
                taint: taint.clone(),
                data,
            }
        };
        groups.iter().enumerate().map(record).collect()
    }
}

/// The schema and data of a record for items of the same kind.
pub(crate) fn payload(omitted: u64, group: &[&Item]) -> (String, Json) {
    if let Item::Data { schema, data } = group[0] {
        let rows = group.iter().filter_map(|item| match item {
            Item::Data { data, .. } => Some(data.clone()),
            Item::Line { .. } => None,
        });
        let rows: Vec<_> = rows.collect();
        return (
            schema.clone(),
            to_table(&rows).unwrap_or_else(|| data.clone()),
        );
    }
    let mut stream = "stdout";
    let mut lines: Vec<Json> = Vec::new();
    let (mut any_stripped, mut all_complete) = (false, true);
    for item in group {
        if let Item::Line {
            stream: name,
            text,
            stripped,
            complete,
        } = item
        {
            stream = name;
            lines.push(text.as_str().into());
            any_stripped |= stripped;
            all_complete &= complete;
        }
    }
    let mut data = vec![("stream".to_string(), stream.into())];
    if omitted > 0 {
        data.push(("omitted".to_string(), omitted.into()));
    }
    data.push(("lines".to_string(), Json::Array(lines)));
    if any_stripped {
        data.push(("ansi_stripped".to_string(), true.into()));
    }
    if !all_complete {
        data.push(("incomplete".to_string(), true.into()));
    }
    (crate::adapters::RAW.to_string(), Json::Object(data))
}

/// Everything there is to say about a command that has ended.
pub struct Report {
    /// Its name.
    pub program: String,
    /// How it ended.
    pub end: End,
    /// What it said.
    pub collected: Collected,
    /// The end of what it said, to find out why it failed.
    pub last_words: String,
    /// Problems with its output.
    pub faults: Vec<ErrorEnvelope>,
    /// A package that could not be installed, and why.
    pub failed_package: Option<(String, String)>,
    /// From start to end.
    pub duration_ms: u64,
    /// What it wrote to stderr.
    pub stderr_bytes: u64,
    /// How far the output can be trusted.
    pub taint: Taint,
}

/// How far the output of a command can be trusted: not at all.
///
/// Neither the name of a program nor its place proves what it prints. `./ps` is not
/// `ps`, and the real `ps` prints command lines that anyone can choose. `databus` also
/// runs as the caller, who could change what it says. The label of its input can only make
/// it worse (`sideband`).
pub const TAINT: TaintLevel = TaintLevel::External;

/// The wrapper itself failed. `timeout(1)` and `docker run` use the same code.
pub const WRAPPER_FAILED: i32 = 125;

impl Report {
    /// The envelopes to print, and what to exit with.
    pub fn envelopes(self, ids: &Ids) -> (Vec<Json>, i32) {
        self.envelopes_or(ids, WRAPPER_FAILED)
    }

    /// The same, with the exit code for a command that did well and whose output is lost.
    pub fn envelopes_or(self, ids: &Ids, lost: i32) -> (Vec<Json>, i32) {
        let records = self.collected.records(ids, &self.taint);
        let mut out: Vec<_> = records.iter().map(Record::to_json).collect();
        out.extend(self.faults.iter().map(ErrorEnvelope::to_json));

        let handle = self
            .collected
            .stored
            .as_ref()
            .map(|stored| stored.handle.clone());
        let spilled = self
            .collected
            .stored
            .as_ref()
            .map_or(0, |stored| stored.rows);
        let exit_code = self.end.exit_code();
        if let Some(reason) = &self.collected.lost {
            let error = ErrorEnvelope::new(
                "DATABUS_SPILL_UNAVAILABLE",
                Category::Backend,
                &format!(
                    "{} printed more than fits here and it could not be stored: {reason}.",
                    self.program
                ),
                "The command did run. Start objstored, or run it again with a filter such as \
                 `| tail`, or with a higher OKHAM_MAX_INLINE_BYTES.",
            );
            let details = json_object([
                ("command_exit_code", exit_code.into()),
                ("lines_or_records", self.collected.total.into()),
            ]);
            let code = if exit_code == 0 { lost } else { exit_code };
            out.push(error.exit(code).details(details).to_json());
            return (out, code);
        }
        // For `grep`, 1 is an answer: no line matched. Errors are 2.
        let no_match = exit_code == 1
            && matches!(self.end, End::Exited(_))
            && ["grep", "egrep", "fgrep", "rg"].contains(&self.program.as_str());
        if exit_code == 0 || no_match {
            let summary = Summary {
                exit_code,
                records_emitted: self.collected.shown(),
                records_spilled: spilled,
                handle,
                duration_ms: self.duration_ms,
                stderr_bytes: self.stderr_bytes,
                taint_max: self.taint.level(),
            };
            out.push(summary.to_json());
            return (out, exit_code);
        }
        let mut error = ErrorEnvelope::command_failed(&self.program, self.end, &self.last_words);
        let mut details = vec![("duration_ms".to_string(), self.duration_ms.into())];
        if let Some((package, reason)) = self.failed_package {
            error.message = format!("{} {package} failed: {reason}.", error.message);
            error.hint = format!("Fix {package} first, then run `dpkg --configure -a`.");
            details.push(("package".to_string(), package.into()));
        }
        error.details = Json::Object(details);
        error.raw_handle = handle;
        out.push(error.to_json());
        (out, exit_code)
    }
}

#[cfg(target_os = "linux")]
pub use process::{run, Options};

#[cfg(target_os = "linux")]
mod process {
    use super::*;
    use crate::adapters::{self, Adapted, Packages, Reader, STATUS_FD};
    use crate::files::{Df, Entries, NotUnderstood, Records};
    use crate::grep::{self, Matches};
    use crate::launch;
    use crate::normalize::{Line, Normalizer};
    use crate::ps::Columns;
    use crate::registry::Schema;
    use crate::sideband;
    use crate::ss::Sockets;
    use okham_core::ipc::parse_json;
    use rustix::process::{kill_process_group, Pid, Signal};
    use std::ffi::{OsStr, OsString};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, ExitStatus, Stdio};
    use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
    use std::time::{Duration, Instant};

    /// A JSON document is not read beyond this size; it stays lines.
    const MAX_DOCUMENT: usize = 32 * 1024 * 1024;
    /// How long to listen after the command has ended. A daemon that it started can
    /// keep the pipe open for ever.
    const LINGER: Duration = Duration::from_millis(300);
    /// Listen no longer than this after the end, even if there is always more: a process
    /// that was left behind may print for ever.
    const LINGER_IN_TOTAL: Duration = Duration::from_secs(10);
    /// Lines that wait to be handled. When there are more, the command has to wait, so
    /// that a fast one cannot fill the memory.
    const WAITING: usize = 256;

    /// How to run a command.
    pub struct Options<'a> {
        /// Read stdout as JSON of this schema instead of using an adapter.
        pub schema: Option<(String, Schema)>,
        /// Show at most this much.
        pub max_inline: usize,
        /// Stop it after this time.
        pub timeout: Option<Duration>,
        /// Whether it reads the stdin of this process. Otherwise there is nothing to read.
        pub input: bool,
        /// How far the output can be trusted.
        pub taint: Taint,
        /// Called if the output does not fit.
        pub open_spill: &'a OpenSpill<'a>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stream {
        Out,
        Err,
        Status,
    }

    enum Event {
        Line(Stream, Line),
        Closed(Stream, u64),
        Exited(std::io::Result<ExitStatus>),
    }

    /// Run `argv` and collect what it says. The error means that it did not start.
    pub fn run(argv: &[OsString], options: &Options<'_>) -> Result<Report, ErrorEnvelope> {
        let start = Instant::now();
        let name = argv[0].to_string_lossy().into_owned();
        let cannot = |error: std::io::Error| ErrorEnvelope::cannot_start(&name, &error);
        let path = std::env::var_os("PATH");
        let program = launch::find_program(&argv[0], path.as_deref()).map_err(cannot)?;
        let base = Path::new(&argv[0]).file_name().unwrap_or(OsStr::new(""));
        let base = base.to_string_lossy().into_owned();
        let adapted = match options.schema {
            Some(_) => adapters::adapt("", &argv[1..]),
            None => adapters::adapt(&base, &argv[1..]),
        };

        let (events, inbox) = sync_channel(WAITING);
        let mut args = adapted.args.clone();
        let mut status_end = None;
        if matches!(adapted.reader, Reader::Apt | Reader::Dpkg) {
            let (ours, theirs) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
                .map_err(|error| cannot(error.into()))?;
            // The child inherits it only without this flag.
            rustix::io::fcntl_setfd(&theirs, rustix::io::FdFlags::empty())
                .map_err(|error| cannot(error.into()))?;
            let number = theirs.as_raw_fd().to_string();
            for arg in &mut args {
                *arg = arg.to_string_lossy().replace(STATUS_FD, &number).into();
            }
            let input = std::fs::File::from(ours);
            read_in_background(Stream::Status, input, Split::lines(), &events);
            status_end = Some(theirs);
        }
        // It needs a session of its own to be kept from a terminal, and to be stopped as a
        // whole. Otherwise it stays in the group of the caller, who can stop both.
        let command_line = if options.timeout.is_some() || launch::has_terminal() {
            launch::in_new_session(&program, &args)
        } else {
            let mut command_line = vec![program.into_os_string()];
            command_line.append(&mut args);
            command_line
        };
        let input = if options.input {
            Stdio::inherit()
        } else {
            Stdio::null()
        };
        let mut child = Command::new(&command_line[0])
            .args(&command_line[1..])
            .envs(launch::AGENT_ENV)
            .env("OKHAM_MODE", "agent")
            // The label was read. It is not there a second time.
            .env_remove(sideband::FROM)
            .env_remove(sideband::TO)
            .envs(adapted.env.iter().copied())
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(cannot)?;
        drop(status_end);
        let mut open = 0;
        if let Some(stdout) = child.stdout.take() {
            let split = match adapted.reader {
                Reader::Files(_) => Split::Nul(Records::default()),
                Reader::Grep(names) => Split::Matches(Matches::new(names)),
                _ => Split::lines(),
            };
            read_in_background(Stream::Out, stdout, split, &events);
            open += 1;
        }
        if let Some(stderr) = child.stderr.take() {
            read_in_background(Stream::Err, stderr, Split::lines(), &events);
            open += 1;
        }
        if matches!(adapted.reader, Reader::Apt | Reader::Dpkg) {
            open += 1;
        }
        let group = Pid::from_child(&child);
        std::thread::spawn(move || {
            let _ = events.send(Event::Exited(child.wait()));
        });

        let source: Vec<_> = argv.iter().map(|arg| arg.to_string_lossy()).collect();
        let source = redact::command(source.iter().map(AsRef::as_ref));
        let mut listener = Listener {
            adapted: &adapted,
            schema: options.schema.as_ref(),
            taint: options.taint.clone(),
            collector: Collector::new(options.max_inline, source, options.open_spill),
            document: Vec::new(),
            document_size: 0,
            packages: Packages::default(),
            last_words: VecDeque::new(),
            faults: Vec::new(),
            stderr_bytes: 0,
            cut_off: None,
            rows: match adapted.reader {
                Reader::Files(listing) => Some(Rows::Files(Entries::new(listing, &argv[1..]))),
                Reader::Df => Some(Rows::Df(Df::default())),
                Reader::Ps(columns) => Some(Rows::Ps(columns)),
                Reader::Ss(protocol) => Some(Rows::Ss(Sockets::new(protocol))),
                Reader::Grep(names) => Some(Rows::Grep(names)),
                _ => None,
            },
            strange: false,
        };
        // A limit beyond what the clock can count is none.
        let deadline = options.timeout.and_then(|limit| start.checked_add(limit));
        let mut end = None;
        let mut ended_at = start;
        while open > 0 || end.is_none() {
            // Look at the clock before every event. Waiting for a pause in the output
            // would let a command that never pauses run for ever.
            if end.is_some() {
                if ended_at.elapsed() >= LINGER_IN_TOTAL {
                    listener.still_printing();
                    break;
                }
            } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                // Its whole session, not only the program itself.
                let _ = kill_process_group(group, Signal::KILL);
                let limit = options.timeout.unwrap_or_default().as_secs();
                end = Some(End::TimedOut(limit));
                ended_at = Instant::now();
            }
            let wait = match (end, deadline) {
                (Some(_), _) => LINGER,
                (None, Some(deadline)) => deadline.saturating_duration_since(Instant::now()),
                (None, None) => Duration::from_secs(3600),
            };
            match inbox.recv_timeout(wait) {
                Ok(Event::Line(stream, line)) => listener.line(stream, line),
                Ok(Event::Closed(stream, bytes)) => {
                    open -= 1;
                    if stream == Stream::Err {
                        listener.stderr_bytes = bytes;
                    }
                }
                Ok(Event::Exited(status)) => {
                    if end.is_none() {
                        end = Some(how_it_ended(status));
                        ended_at = Instant::now();
                    }
                }
                Err(RecvTimeoutError::Timeout) if end.is_some() => break,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        let end = end.unwrap_or(End::Exited(1));
        Ok(listener.report(base, end, start.elapsed()))
    }

    fn how_it_ended(status: std::io::Result<ExitStatus>) -> End {
        match status {
            Ok(status) => match (status.code(), status.signal()) {
                (Some(code), _) => End::Exited(code),
                (None, signal) => End::Signaled(signal.unwrap_or(0)),
            },
            Err(_) => End::Exited(1),
        }
    }

    /// Where one line of a stream ends and the next begins.
    enum Split {
        Lines(Normalizer),
        Nul(Records),
        Matches(Matches),
    }

    impl Split {
        fn lines() -> Self {
            Split::Lines(Normalizer::new())
        }

        fn push(&mut self, chunk: &[u8]) -> Vec<Line> {
            match self {
                Split::Lines(lines) => lines.push(chunk),
                Split::Nul(records) => records.push(chunk),
                Split::Matches(matches) => matches.push(chunk),
            }
        }

        fn finish(&mut self) -> Option<Line> {
            match self {
                Split::Lines(lines) => lines.finish(),
                Split::Nul(records) => records.finish(),
                Split::Matches(matches) => matches.finish(),
            }
        }

        fn bytes_seen(&self) -> u64 {
            match self {
                Split::Lines(lines) => lines.bytes_seen(),
                Split::Nul(records) => records.bytes_seen(),
                Split::Matches(matches) => matches.bytes_seen(),
            }
        }
    }

    fn read_in_background<R>(
        stream: Stream,
        mut input: R,
        mut split: Split,
        events: &SyncSender<Event>,
    ) where
        R: Read + Send + 'static,
    {
        let events = events.clone();
        std::thread::spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                match input.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        for line in split.push(&buffer[..count]) {
                            if events.send(Event::Line(stream, line)).is_err() {
                                return; // Nobody listens any more.
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if let Some(line) = split.finish() {
                let _ = events.send(Event::Line(stream, line));
            }
            let _ = events.send(Event::Closed(stream, split.bytes_seen()));
        });
    }

    /// Reads output that has one item per line, so that a long listing need not wait for
    /// its end.
    enum Rows {
        Files(Entries),
        Df(Df),
        Ps(Columns),
        Ss(Sockets),
        Grep(bool),
    }

    impl Rows {
        fn take(&mut self, line: &Line) -> Result<Option<Json>, NotUnderstood> {
            match self {
                Rows::Files(entries) if line.complete => entries.take(&line.text()),
                Rows::Files(_) => Err(NotUnderstood),
                Rows::Df(df) => df.take(&line.text()),
                Rows::Ps(columns) => columns.row(&line.text()).map(Some).ok_or(NotUnderstood),
                Rows::Ss(sockets) => sockets.take(&line.text()).ok_or(NotUnderstood),
                Rows::Grep(names) if line.complete => {
                    let row = grep::row(&line.text(), *names);
                    row.map(Some).ok_or(NotUnderstood)
                }
                Rows::Grep(_) => Err(NotUnderstood),
            }
        }

        /// A line that is not an item, as it would be without this reader.
        fn as_lines(&self, line: Line) -> Vec<Line> {
            if !matches!(self, Rows::Files(_) | Rows::Grep(_)) {
                return vec![line];
            }
            let mut normalizer = Normalizer::new();
            let mut lines = normalizer.push(&line.bytes);
            if line.complete {
                lines.extend(normalizer.push(b"\n"));
            }
            lines.extend(normalizer.finish());
            lines
        }
    }

    struct Listener<'a> {
        adapted: &'a Adapted,
        schema: Option<&'a (String, Schema)>,
        taint: Taint,
        collector: Collector<'a>,
        /// Lines of stdout that can only be understood together.
        document: Vec<Line>,
        document_size: usize,
        packages: Packages,
        last_words: VecDeque<String>,
        faults: Vec<ErrorEnvelope>,
        stderr_bytes: u64,
        /// Where an unfinished last line of stdout starts.
        cut_off: Option<u64>,
        rows: Option<Rows>,
        /// Whether `rows` did not understand something.
        strange: bool,
    }

    impl Listener<'_> {
        fn line(&mut self, stream: Stream, line: Line) {
            if let (Stream::Out, Some(rows)) = (stream, &mut self.rows) {
                self.cut_off = (!line.complete).then_some(line.offset);
                match rows.take(&line) {
                    Ok(Some(data)) => {
                        let schema = self.adapted.schema.to_string();
                        self.collector.push(Item::Data { schema, data });
                    }
                    Ok(None) => {}
                    Err(NotUnderstood) => {
                        self.strange = true;
                        for line in rows.as_lines(line) {
                            self.cut_off = (!line.complete).then_some(line.offset);
                            self.collector.push(raw("stdout", &line));
                        }
                    }
                }
                return;
            }
            let text = line.text();
            if stream == Stream::Status {
                match self.adapted.reader {
                    Reader::Apt => self.packages.apt_status(&text),
                    _ => self.packages.dpkg_status(&text),
                }
                return;
            }
            // What a command prints on stdout may well mention an error that is not its
            // own. Only an open question there explains a failure.
            if stream == Stream::Err || text.contains("[Y/n]") || text.contains("[y/N]") {
                self.last_words.push_back(text);
                if self.last_words.len() > 20 {
                    self.last_words.pop_front();
                }
            }
            if stream == Stream::Err {
                self.collector.push(raw("stderr", &line));
                return;
            }
            self.cut_off = (!line.complete).then_some(line.offset);
            let as_lines = self.adapted.reader == Reader::Raw && self.schema.is_none();
            if as_lines || self.document_size > MAX_DOCUMENT {
                self.collector.push(raw("stdout", &line));
                return;
            }
            self.document_size += line.bytes.len() + 1;
            self.document.push(line);
            if self.document_size > MAX_DOCUMENT {
                self.give_up("it is too large");
            }
        }

        /// The command has ended, but something it started has not.
        fn still_printing(&mut self) {
            self.faults.push(ErrorEnvelope::new(
                "DATABUS_TRUNCATED_STREAM",
                Category::Io,
                "The command has ended, but a process that it started is still printing. The \
                 rest of that is not here.",
                "Start services with systemd, or send their output to a file.",
            ));
        }

        /// The collected document stays lines.
        fn give_up(&mut self, reason: &str) {
            for line in std::mem::take(&mut self.document) {
                self.collector.push(raw("stdout", &line));
            }
            self.not_understood(reason);
        }

        fn not_understood(&mut self, reason: &str) {
            self.faults.push(
                ErrorEnvelope::new(
                    "DATABUS_PARSE_ERROR",
                    Category::Parse,
                    &format!("The output is not what was expected: {reason}."),
                    "Nothing is missing: it is in the raw.lines.v1 records.",
                )
                .exit(0),
            );
        }

        fn report(mut self, program: String, end: End, duration: Duration) -> Report {
            self.understand(end);
            if self.strange && end == End::Exited(0) {
                self.not_understood("some lines have another format");
            }
            let was_cut = matches!(end, End::Signaled(_) | End::TimedOut(_));
            if let (true, Some(offset)) = (was_cut, self.cut_off) {
                let fault = ErrorEnvelope::new(
                    "DATABUS_TRUNCATED_STREAM",
                    Category::Io,
                    "The last line of stdout is cut off.",
                    "Every line before it is complete.",
                );
                self.faults
                    .push(fault.details(json_object([("offset", offset.into())])));
            }
            let failed = self.packages.failed();
            let failed = failed.map(|(name, why)| (name.to_string(), why.to_string()));
            Report {
                program,
                end,
                collected: self.collector.finish(),
                last_words: Vec::from(self.last_words).join("\n"),
                faults: self.faults,
                failed_package: failed,
                duration_ms: duration.as_millis().try_into().unwrap_or(u64::MAX),
                stderr_bytes: self.stderr_bytes,
                taint: self.taint,
            }
        }

        /// Whether the tool itself prints JSON, so an empty list is what it said.
        fn is_document(&self) -> bool {
            self.schema.is_none() && matches!(self.adapted.reader, Reader::Document(_))
        }

        fn understand(&mut self, end: End) {
            let lines = whole_lines(&self.document);
            if matches!(self.adapted.reader, Reader::Apt | Reader::Dpkg) {
                self.package_report(&lines, end);
                return;
            }
            if lines.iter().all(|line| line.trim().is_empty()) {
                return;
            }
            let items = match (self.schema, self.adapted.reader) {
                (Some((_, schema)), _) => declared(&lines, schema),
                (None, Reader::Document(member)) => parse_json(&lines.join("\n"))
                    .map_err(|error| error.to_string())
                    .and_then(|json| {
                        adapters::document_items(json, member).ok_or("it has no items".to_string())
                    }),
                (None, Reader::Journal) => journal(&lines),
                (None, Reader::Properties) => {
                    adapters::properties(&lines).ok_or("a line has no `=`".to_string())
                }
                (None, Reader::Jc(parser)) => match jc(parser, &lines) {
                    // Not installed: lines are fine, and nothing is wrong.
                    None => Ok(Vec::new()),
                    // If one says nothing, `jc` did not understand all.
                    Some(Ok(items)) if items.iter().any(is_empty) => Ok(Vec::new()),
                    Some(items) => items.map(|items| {
                        items
                            .into_iter()
                            .map(|item| adapters::with_unit(parser, item))
                            .collect()
                    }),
                },
                (None, _) => Ok(Vec::new()),
            };
            let schema = self
                .schema
                .map_or(self.adapted.schema, |(id, _)| id)
                .to_string();
            match items {
                // The command printed something, so items that say nothing are no answer. Then its
                // lines are.
                Ok(items) if !items.iter().all(is_empty) => {
                    for data in items {
                        let data = match self.schema {
                            Some(_) => data,
                            None => adapters::readable_times(data),
                        };
                        let schema = schema.clone();
                        self.collector.push(Item::Data { schema, data });
                    }
                }
                // A failed command explains itself in words; an empty list has none.
                Err(reason) if end == End::Exited(0) => self.give_up(&reason),
                // `findmnt` prints `{"filesystems": []}` if there is none.
                Ok(items) if items.is_empty() && self.is_document() => {}
                _ if lines.concat().trim() == "[]" => {}
                _ => {
                    for line in std::mem::take(&mut self.document) {
                        self.collector.push(raw("stdout", &line));
                    }
                }
            }
        }

        /// One row per package. What apt prints for people only matters when it fails;
        /// otherwise its last lines say how many packages changed.
        fn package_report(&mut self, lines: &[String], end: End) {
            for line in lines {
                self.packages.printed(line);
            }
            for data in self.packages.items() {
                let schema = adapters::APT.to_string();
                self.collector.push(Item::Data { schema, data });
            }
            let counts = |line: &&Line| {
                let text = line.text();
                text.contains(" newly installed") || text.starts_with("All packages")
            };
            let document = std::mem::take(&mut self.document);
            let keep: Vec<_> = if end == End::Exited(0) && document.len() > 5 {
                document.iter().filter(counts).collect()
            } else {
                document.iter().collect()
            };
            for line in keep {
                self.collector.push(raw("stdout", line));
            }
        }
    }

    /// Put lines together that were only cut because of their length.
    fn whole_lines(pieces: &[Line]) -> Vec<String> {
        let mut lines = Vec::new();
        let mut line = Vec::new();
        for (index, piece) in pieces.iter().enumerate() {
            line.extend_from_slice(&piece.bytes);
            if piece.complete || index + 1 == pieces.len() {
                lines.push(String::from_utf8_lossy(&line).into_owned());
                line.clear();
            }
        }
        lines
    }

    fn raw(stream: &'static str, line: &Line) -> Item {
        Item::Line {
            stream,
            text: line.text(),
            stripped: line.ansi_stripped,
            complete: line.complete,
        }
    }

    /// One JSON document or one per line, every item checked.
    fn declared(lines: &[String], schema: &Schema) -> Result<Vec<Json>, String> {
        let items = match parse_json(&lines.join("\n")) {
            Ok(document) => adapters::document_items(document, None).ok_or("it is one value")?,
            Err(_) => {
                let parsed: Result<_, _> = lines
                    .iter()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| parse_json(line).map_err(|error| error.to_string()))
                    .collect();
                parsed?
            }
        };
        for item in &items {
            schema.check(item)?;
        }
        Ok(items)
    }

    fn journal(lines: &[String]) -> Result<Vec<Json>, String> {
        let entry = |line: &String| {
            let entry = parse_json(line).map_err(|error| error.to_string())?;
            adapters::journal_entry(&entry).ok_or("an entry has no time".to_string())
        };
        // "-- No entries --" and similar remarks are not entries.
        let entries = lines.iter().filter(|line| line.starts_with('{'));
        entries.map(entry).collect()
    }

    /// Whether an item says nothing.
    fn is_empty(item: &Json) -> bool {
        match item {
            Json::Null => true,
            Json::Object(fields) => fields.iter().all(|(_, value)| value.is_null()),
            _ => false,
        }
    }

    /// `None` if `jc` is not installed.
    fn jc(parser: &str, lines: &[String]) -> Option<Result<Vec<Json>, String>> {
        let mut child = Command::new("jc")
            .args([&format!("--{parser}"), "-q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take()?;
        let text = lines.join("\n") + "\n";
        let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()));
        let output = child.wait_with_output().ok()?;
        let _ = writer.join();
        let text = String::from_utf8_lossy(&output.stdout);
        Some(if output.status.success() {
            parse_json(text.trim())
                .map_err(|error| error.to_string())
                .and_then(|json| {
                    adapters::document_items(json, None).ok_or("jc gave no items".to_string())
                })
        } else {
            Err(format!("jc has no answer for this {parser} output"))
        })
    }
}
