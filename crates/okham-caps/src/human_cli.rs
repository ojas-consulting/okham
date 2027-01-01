//! The `cap-human` program (ST-CAP.12): a person reads what an agent wants to do, and answers.
//!
//! It talks only to the socket that no agent gets to. It works out itself what is signed, from
//! what it has shown, so nobody can show one thing and have another one signed.

use crate::client::call;
use crate::grants::LONGEST;
use crate::human::{Approval, HumanKey, PUBLIC_KEY, ROUNDS, SHORTEST};
use crate::sink::Action;
use crate::token::{hex, private_text};
use okham_core::ids::GrantId;
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::process::geteuid;
use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions, Termios};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Where `capsd` listens for people.
pub const SOCKET: &str = "/run/okham/caps/human/human.sock";

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: sudo cap-human key new
           make the key that allows things, and choose its passphrase. Once
       sudo cap-human grant list
           what agents ask for now
       sudo cap-human grant show GRANT_ID
           one question, in full
       sudo cap-human grant approve GRANT_ID --ttl=SECONDS
           read what it is about, and allow exactly that, once, within 1 to 3600 seconds
       sudo cap-human grant deny GRANT_ID --reason=TEXT
           refuse it, or take back a yes that was not used. The agent gets to read TEXT

`approve` asks for the passphrase at the terminal. Type it only where no agent can read what
you type: not in a terminal that an agent has started, and not as the user that agents run as.
Log in as another user for this.

--dir=DIR is where the key is, --socket=PATH is another socket. They are for tests.
";

/// Files up to this size together are shown.
const SHOWN: usize = 16 * 1024;
/// So many spaces are not to be overlooked.
const GAP: usize = 8;

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`cap-human --help` shows how it is used.";
    ErrorEnvelope::new("CAP_USAGE", Category::Validation, message, hint).exit(2)
}

fn no(code: &str, message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(code, Category::Permission, message, hint).exit(1)
}

fn cancelled() -> ErrorEnvelope {
    let hint = "The question still waits. `cap-human grant deny` refuses it.";
    no("CAP_HUMAN_CANCELLED", "Nothing was allowed.", hint)
}

fn failed(what: &Path, error: &io::Error) -> ErrorEnvelope {
    let message = format!("{}: {error}.", what.display());
    let hint = "Nothing was allowed.";
    ErrorEnvelope::new("CAP_HUMAN_FAILED", Category::Backend, &message, hint).exit(1)
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String]) -> i32 {
    let answer = match run(args) {
        Ok(None) => return 0,
        Ok(Some(answer)) => {
            println!("{}", ascii(&answer));
            return 0;
        }
        Err(error) => error,
    };
    eprintln!("{}", ascii(&answer.to_json()));
    answer.exit_code.unwrap_or(1)
}

/// JSON without the characters that turn a line around or look like others.
fn ascii(json: &Json) -> String {
    let mut out = String::new();
    for c in to_json_string(json).chars() {
        if c.is_ascii() && c != '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                // Writing to a string cannot fail.
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

struct Place {
    dir: PathBuf,
    socket: PathBuf,
}

impl Place {
    fn secret(&self) -> PathBuf {
        self.dir.join("human.key")
    }

    fn public(&self) -> PathBuf {
        self.dir.join("human.pub")
    }

    fn ask(&self, method: &'static str, params: Json) -> Result<Json, ErrorEnvelope> {
        call(self.socket.clone(), method, params)
    }
}

fn run(args: &[String]) -> Result<Option<Json>, ErrorEnvelope> {
    let dir = Path::new(PUBLIC_KEY).parent().unwrap_or(Path::new("/"));
    let mut place = Place {
        dir: dir.to_path_buf(),
        socket: PathBuf::from(SOCKET),
    };
    let (mut words, mut ttl, mut reason) = (Vec::new(), None, None);
    for arg in args {
        match arg.split_once('=') {
            Some(("--dir", value)) => place.dir = value.into(),
            Some(("--socket", value)) => place.socket = value.into(),
            Some(("--ttl", value)) => ttl = Some(value),
            Some(("--reason", value)) => reason = Some(value),
            _ => words.push(arg.as_str()),
        }
    }
    let usual = place.socket == Path::new(SOCKET) && place.dir == dir;
    let help = matches!(words[..], [] | ["--help" | "-h", ..]);
    if usual && !help && !geteuid().is_root() {
        let message = "Only root can answer what agents ask.";
        return Err(no("CAP_PERMISSION_DENIED", message, "Use sudo."));
    }
    let id = |id: &str| {
        let id = GrantId::parse_canonical(id).ok();
        id.ok_or_else(|| usage("A GRANT_ID looks like gr-, and 26 letters."))
    };
    match (&words[..], ttl, reason) {
        ([] | ["--help" | "-h", ..], ..) => {
            print!("{USAGE}");
            Ok(None)
        }
        (["key", "new"], None, None) => new_key(&place).map(Some),
        (["grant", "list"], None, None) => place.ask("grant.list", Json::Null).map(Some),
        (["grant", "show", name], None, None) => show(&place, &id(name)?).map(Some),
        (["grant", "approve", name], Some(ttl), None) => {
            let seconds = ttl.parse().ok().filter(|ttl| (1..=LONGEST).contains(ttl));
            let seconds =
                seconds.ok_or_else(|| usage(&format!("--ttl is 1 to {LONGEST} seconds.")))?;
            approve(&place, &id(name)?, seconds).map(Some)
        }
        (["grant", "deny", name], None, Some(reason)) if !reason.trim().is_empty() => {
            let (id, reason) = (id(name)?, reason.into());
            let params = json_object([("grant_id", id.as_str().into()), ("reason", reason)]);
            place.ask("grant.deny", params).map(Some)
        }
        (["grant", "approve", _], None, None) => Err(usage("--ttl=SECONDS is missing.")),
        (["grant", "deny", _], None, _) => Err(usage("--reason=TEXT is missing.")),
        _ => Err(usage("There is no such command.")),
    }
}

fn show(place: &Place, id: &GrantId) -> Result<Json, ErrorEnvelope> {
    place.ask(
        "grant.show",
        json_object([("grant_id", id.as_str().into())]),
    )
}

/// Make a key. An old one is never replaced: whoever gets root for a moment could otherwise
/// put their own there with one command, and nobody would notice.
fn new_key(place: &Place) -> Result<Json, ErrorEnvelope> {
    let above = place.dir.parent().unwrap_or(&place.dir);
    for (dir, mode) in [(above, 0o755), (place.dir.as_path(), 0o700)] {
        let mut builder = std::fs::DirBuilder::new();
        let made = builder.recursive(true).mode(mode).create(dir);
        made.map_err(|error| failed(dir, &error))?;
    }
    for file in [place.secret(), place.public()] {
        if file.symlink_metadata().is_ok() {
            let message = format!("There is a key already: {}.", file.display());
            let hint = "Move human.key and human.pub away first if you want another one.";
            return Err(no("CAP_HUMAN_KEY_EXISTS", &message, hint));
        }
    }
    let mut screen = Screen::open()?;
    let wrong = |message: &str| {
        no(
            "CAP_HUMAN_PASSPHRASE",
            message,
            "No key was made. Try again.",
        )
    };
    screen.say("This passphrase is what an agent must never get to know.\n")?;
    let first = screen.secret(&format!("Passphrase, at least {SHORTEST} characters: "))?;
    if first.chars().count() < SHORTEST {
        return Err(wrong("That is too short."));
    }
    if screen.secret("Passphrase, once more: ")? != first {
        return Err(wrong("These are two different ones."));
    }
    let failed = |error: io::Error| failed(&place.dir, &error);
    let file = HumanKey::new_file(ROUNDS).map_err(failed)?;
    let key = HumanKey::unlock(&file, &first).map_err(failed)?;
    for (path, text, mode) in [
        (place.secret(), file, 0o600),
        (place.public(), key.public(), 0o644),
    ] {
        let mut options = OpenOptions::new();
        let to = options.write(true).create_new(true).mode(mode).open(path);
        to.and_then(|mut to| to.write_all(text.as_bytes()))
            .map_err(failed)?;
    }
    Ok(json_object([
        ("ok", true.into()),
        ("public_key", place.public().display().to_string().into()),
    ]))
}

fn approve(place: &Place, id: &GrantId, seconds: u64) -> Result<Json, ErrorEnvelope> {
    // First, so that nobody types a passphrase for nothing.
    let secret = HumanKey::read_file(&place.secret()).map_err(|error| match error.kind() {
        ErrorKind::NotFound => no(
            "CAP_HUMAN_KEY_MISSING",
            "There is no key to allow something with.",
            "`sudo cap-human key new` makes one.",
        ),
        _ => no(
            "CAP_HUMAN_KEY_INSECURE",
            &format!("{}: {error}.", place.secret().display()),
            "If somebody else could read it, make a new key. Otherwise `chmod 600` it.",
        ),
    })?;
    let shown = show(place, id)?;
    let text = |key: &str| shown.get(key).and_then(Json::as_str).unwrap_or_default();
    if text("state") != "pending_human" {
        let message = format!("It is {} already.", text("state"));
        let hint = "`sudo cap-human grant list` has the questions that wait.";
        return Err(no("CAP_GRANT_REFUSED", &message, hint));
    }
    let action = Action::from_shown(shown.get("action").unwrap_or(&Json::Null));
    let mut screen = Screen::open()?;
    screen.say(&question(&shown, seconds))?;
    screen.say(&files(&action)?)?;
    let pass = screen.secret("\nPassphrase to allow exactly this, or Enter to leave it: ")?;
    if pass.is_empty() {
        return Err(cancelled());
    }
    let key = HumanKey::unlock(&secret, &pass);
    let key = key.map_err(|error| failed(&place.secret(), &error))?;
    let public = private_text(&place.public(), 0o022);
    let public = public.map_err(|error| failed(&place.public(), &error))?;
    if public.trim_end() != key.public() {
        let hint = "Nothing was allowed. Try again.";
        let message = "That is not the passphrase.";
        return Err(no("CAP_HUMAN_PASSPHRASE", message, hint));
    }
    let approval = Approval {
        grant_id: id.clone(),
        owner: text("owner").to_string(),
        action_digest: action.digest(),
        expires_at: Timestamp::now().wall_ns() / 1_000_000_000 + seconds,
    };
    let params = json_object([
        ("grant_id", id.as_str().into()),
        ("expires_at", approval.expires_at.into()),
        ("signature", key.sign(&approval).into()),
    ]);
    place.ask("grant.approve", params)
}

/// What an agent wants, for a person.
fn question(shown: &Json, seconds: u64) -> String {
    let text = |key: &str| shown.get(key).and_then(Json::as_str).unwrap_or_default();
    let action = shown.get("action").unwrap_or(&Json::Null);
    let part = |key: &str| action.get(key).unwrap_or(&Json::Null);
    let taint = shown.get("taint").unwrap_or(&Json::Null);
    let origin = taint.get("url").or_else(|| taint.get("source"));
    let mut out = format!(
        "\n{}, asked {}\n",
        line(text("grant_id")),
        line(text("asked_at"))
    );
    let _ = writeln!(
        out,
        "who:    {}",
        line(&who(part("owner").as_str().unwrap_or_default()))
    );
    let _ = writeln!(
        out,
        "what:   {}",
        line(part("sink").as_str().unwrap_or_default())
    );
    if let Json::Object(fields) = part("what") {
        for (name, value) in fields {
            let _ = writeln!(out, "{}:\n{}", line(name), block(value));
        }
    }
    let level = taint
        .get("taint")
        .and_then(Json::as_str)
        .unwrap_or("unknown");
    let _ = write!(out, "made from: {}", line(level));
    if let Some(origin) = origin.and_then(Json::as_str) {
        let _ = write!(out, ", {}", line(origin));
    }
    let reason = text("reason");
    if !reason.is_empty() {
        let _ = write!(
            out,
            "\nthe agent says, and nobody has checked it:\n{}",
            block(&reason.into())
        );
    }
    let _ = writeln!(
        out,
        "\nIf you allow it, it can be done once, within {seconds} s."
    );
    out
}

/// The name of a user, because a number says little.
fn who(owner: &str) -> String {
    let Some(uid) = owner.strip_prefix("uid:") else {
        return owner.to_string();
    };
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut users = users.lines().map(|user| user.split(':'));
    let name = users.find_map(|mut user| {
        let name = user.next()?;
        (user.nth(1)? == uid).then(|| name.to_string())
    });
    format!(
        "{owner} ({})",
        name.unwrap_or_else(|| "no name".to_string())
    )
}

/// What is in the files that the command names. It has to be what the question was about.
fn files(action: &Action) -> Result<String, ErrorEnvelope> {
    let mut out = String::new();
    let Some(Json::Object(files)) = action.json().get("files") else {
        return Ok(out);
    };
    let mut left = SHOWN;
    for (name, digest) in files {
        let changed = || {
            let message = format!("{name} is not as it was when the agent asked.");
            let hint = "`cap-human grant deny` refuses it. The agent can ask again.";
            no("CAP_GRANT_FILE_CHANGED", &message, hint)
        };
        let Some(digest) = digest.as_str() else {
            let message = format!("Nobody can check {name}: it is too long, or closed.");
            let hint = "`cap-human grant deny` refuses it.";
            return Err(no("CAP_GRANT_REFUSED", &message, hint));
        };
        let _ = write!(out, "\nfile {}, ", line(name));
        let mut content = Vec::new();
        let mut hash = Sha256::new();
        let mut from = File::open(name).map_err(|_| changed())?;
        let (mut length, mut buffer) = (0, vec![0; 64 * 1024]);
        loop {
            let got = from.read(&mut buffer).map_err(|_| changed())?;
            if got == 0 {
                break;
            }
            length += got;
            hash.update(&buffer[..got]);
            if length <= left {
                content.extend_from_slice(&buffer[..got]);
            }
        }
        if hex(&hash.finalize()) != digest {
            return Err(changed());
        }
        match String::from_utf8(content) {
            Ok(content) if length <= left => {
                left -= length;
                let _ = writeln!(out, "{length} bytes:\n{}", block(&content.into()));
            }
            _ => {
                let _ = writeln!(
                    out,
                    "{length} bytes, not shown. Look at it before you allow this."
                );
            }
        }
    }
    Ok(out)
}

/// A value with a mark in front of every line, so that nothing in it looks like something else
/// on the screen.
fn block(value: &Json) -> String {
    match value {
        Json::String(text) => {
            let text = text.strip_suffix('\n').unwrap_or(text);
            let lines: Vec<_> = text
                .split('\n')
                .map(|part| format!("  | {}", line(part)))
                .collect();
            lines.join("\n")
        }
        Json::Array(items) if !items.is_empty() => {
            let lines: Vec<_> = items.iter().map(block).collect();
            lines.join("\n")
        }
        other => format!("  | {}", line(&to_json_string(other))),
    }
}

/// One line as it is. What cannot be seen, or looks like something else, is written as a code,
/// in reverse so that it differs from the same code written by an agent.
fn line(text: &str) -> String {
    let mut out = String::new();
    let mark = |out: &mut String, what: &str| {
        let _ = write!(out, "\u{1b}[7m{what}\u{1b}[0m");
    };
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let spaces = rest.len() - rest.trim_start_matches(' ').len();
        if spaces >= GAP {
            mark(&mut out, &format!("[{spaces} spaces]"));
            rest = &rest[spaces..];
            continue;
        }
        match c {
            ' '..='~' => out.push(c),
            other => mark(&mut out, &other.escape_default().to_string()),
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// The terminal that the person sits at, wherever the input and output of the program go.
struct Screen(File);

/// Has the terminal show again what is typed.
struct Quiet<'a>(&'a File, Termios);

impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.0, OptionalActions::Flush, &self.1);
    }
}

impl Screen {
    fn open() -> Result<Self, ErrorEnvelope> {
        let tty = OpenOptions::new().read(true).write(true).open("/dev/tty");
        tty.map(Self).map_err(|_| {
            let message = "A person has to answer this at a terminal, and there is none.";
            let hint = "Log in and run it there. Nothing was allowed.";
            no("CAP_HUMAN_NO_TERMINAL", message, hint)
        })
    }

    fn say(&mut self, text: &str) -> Result<(), ErrorEnvelope> {
        let said = self.0.write_all(text.as_bytes());
        said.map_err(|error| failed(Path::new("/dev/tty"), &error))
    }

    /// Ask for a line that is not shown. What was typed before does not count.
    fn secret(&mut self, prompt: &str) -> Result<String, ErrorEnvelope> {
        let broken = |error: io::Error| failed(Path::new("/dev/tty"), &error);
        let mut line = Vec::new();
        {
            let before = tcgetattr(&self.0).map_err(|error| broken(error.into()))?;
            let mut quiet = before.clone();
            // Without ISIG, because after Ctrl-C the terminal would stay like this.
            let off = LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG;
            quiet.local_modes.remove(off | LocalModes::IEXTEN);
            tcsetattr(&self.0, OptionalActions::Flush, &quiet)
                .map_err(|error| broken(error.into()))?;
            let _quiet = Quiet(&self.0, before);
            (&self.0).write_all(prompt.as_bytes()).map_err(broken)?;
            let mut byte = [0];
            loop {
                (&self.0).read_exact(&mut byte).map_err(broken)?;
                match byte[0] {
                    b'\n' | b'\r' => break,
                    // Ctrl-C and Ctrl-D.
                    3 | 4 => {
                        let _ = (&self.0).write_all(b"\n");
                        return Err(cancelled());
                    }
                    // Backspace takes a whole letter away.
                    8 | 127 => while line.pop().is_some_and(|byte: u8| byte & 0xc0 == 0x80) {},
                    // Ctrl-U.
                    21 => line.clear(),
                    _ => line.push(byte[0]),
                }
            }
        }
        self.say("\n")?;
        String::from_utf8(line).map_err(|_| cancelled())
    }
}
