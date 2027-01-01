//! How much room a text takes in the window of a model (ST-CTX.5).

use okham_core::ipc::{to_json_string, Json};
use std::fmt::Debug;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a program may think about one text,
const PATIENCE: Duration = Duration::from_secs(1);
/// and how long it is left alone after it failed.
const PAUSE: Duration = Duration::from_secs(60);

/// Something that counts tokens.
pub trait Counter: Debug + Send {
    /// The tokens of this text. It is better to say too many than too few.
    fn count(&self, text: &str) -> u64;
}

/// Counts by the kind of the signs, see [`estimate`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Estimate;

impl Counter for Estimate {
    fn count(&self, text: &str) -> u64 {
        estimate(text)
    }
}

/// Lets a program count: the tokenizer of the model. It gets every text as a line with a
/// JSON string and answers with a line that has a number. If it does not, [`estimate`] has to
/// do, and it is started again after a minute.
#[derive(Debug)]
pub struct Program {
    argv: Vec<String>,
    state: Mutex<State>,
}

#[derive(Debug)]
enum State {
    New,
    Running(Running),
    Failed(Instant),
}

#[derive(Debug)]
struct Running {
    child: Child,
    texts: Sender<String>,
    lines: Receiver<String>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn start(argv: &[String]) -> Option<Self> {
        let (program, args) = argv.split_first()?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command.spawn().ok()?;
        let (mut input, output) = (child.stdin.take()?, child.stdout.take()?);
        let (texts, to_write) = channel::<String>();
        let (send, lines) = channel();
        // Reading and writing cannot be given up, but waiting for these threads can.
        std::thread::spawn(move || {
            let mut texts = to_write.iter();
            texts.try_for_each(|line| input.write_all(line.as_bytes()))
        });
        std::thread::spawn(move || {
            let mut lines = BufReader::new(output).lines().map_while(Result::ok);
            lines.try_for_each(|line| send.send(line))
        });
        Some(Self {
            child,
            texts,
            lines,
        })
    }

    fn ask(&mut self, text: &str) -> Option<u64> {
        let line = to_json_string(&Json::String(text.to_string())) + "\n";
        self.texts.send(line).ok()?;
        self.lines.recv_timeout(PATIENCE).ok()?.trim().parse().ok()
    }
}

impl Program {
    /// This program with its arguments. It is started when something is to be counted.
    pub fn new(argv: Vec<String>) -> Self {
        let state = Mutex::new(State::New);
        Self { argv, state }
    }
}

impl Counter for Program {
    fn count(&self, text: &str) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let again = match &*state {
            State::New => true,
            State::Failed(since) => since.elapsed() > PAUSE,
            State::Running(_) => false,
        };
        if again {
            let running = Running::start(&self.argv);
            *state = running.map_or(State::Failed(Instant::now()), State::Running);
        }
        let count = match &mut *state {
            State::Running(running) => running.ask(text),
            _ => None,
        };
        count.unwrap_or_else(|| {
            if matches!(*state, State::Running(_)) {
                eprintln!(
                    "ctxmgrd: {:?} does not count, tokens are estimated",
                    self.argv
                );
                *state = State::Failed(Instant::now());
            }
            estimate(text)
        })
    }
}

/// More tokens than any usual model makes of `text`, so what fits by this fits.
///
/// Models cut words into pieces of about four letters, take up to three digits as one, and
/// nearly every other sign alone. This takes shorter pieces.
pub fn estimate(text: &str) -> u64 {
    let mut tokens = 0;
    let mut letters = 0_u64;
    let mut spaces = 0_u64;
    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            // The first of every three.
            tokens += u64::from(letters % 3 == 0);
            letters += 1;
            spaces = 0;
            continue;
        }
        letters = 0;
        if c == ' ' {
            // One space belongs to the word after it. Longer runs are cut like words.
            tokens += u64::from(spaces % 4 == 1);
            spaces += 1;
            continue;
        }
        spaces = 0;
        tokens += match c.len_utf8() {
            1 | 2 => 1,
            long => long as u64 - 1,
        };
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::estimate;

    #[test]
    fn it_goes_by_the_kind_of_the_signs() {
        assert_eq!(estimate(""), 0);
        // Two pieces for a word of six letters, and nothing for the space before it.
        assert_eq!(estimate("listen listen"), 4);
        assert_eq!(estimate("/etc/hosts"), 5);
        assert_eq!(estimate(&" ".repeat(9)), 2);
        assert_eq!(estimate("日本"), 4);
        assert_eq!(estimate("1234"), 4);
    }
}
