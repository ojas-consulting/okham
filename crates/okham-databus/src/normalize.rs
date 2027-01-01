//! Clean lines out of terminal output (ST-DAT.6).
//!
//! Removes escape sequences, replaces a progress bar by its last state and undoes
//! overstrike. Everything else stays as it was, byte for byte.

/// Longer lines are cut into pieces of this size, so that output without line ends
/// cannot fill the memory.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// One line without its line end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The content.
    pub bytes: Vec<u8>,
    /// Whether escape sequences were removed from it.
    pub ansi_stripped: bool,
    /// `false` if the stream or the size limit cut it off.
    pub complete: bool,
    /// Where it starts in the stream, in bytes.
    pub offset: u64,
}

impl Line {
    /// The content as text. Bytes that are not UTF-8 become U+FFFD.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Text,
    /// After `ESC`.
    Escape,
    /// After `ESC (` and similar: one more byte belongs to it.
    Charset,
    /// After `ESC [`, until a byte from `@` to `~`.
    Csi,
    /// After `ESC ]`, `ESC P`, `ESC _` or `ESC ^`, until `BEL` or `ESC \`.
    String,
    /// After an `ESC` inside of such a string.
    StringEscape,
}

/// Feed it chunks as they come; it gives back the lines that are done.
#[derive(Debug)]
pub struct Normalizer {
    state: State,
    line: Vec<u8>,
    stripped: bool,
    /// A carriage return was seen: the next character starts the line over.
    returned: bool,
    seen: u64,
    line_start: u64,
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Normalizer {
    /// Start a stream.
    pub fn new() -> Self {
        Self {
            state: State::Text,
            line: Vec::new(),
            stripped: false,
            returned: false,
            seen: 0,
            line_start: 0,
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
            self.byte(byte, &mut lines);
        }
        lines
    }

    /// The stream is over. What was left without a line end comes back incomplete.
    pub fn finish(&mut self) -> Option<Line> {
        self.state = State::Text;
        (!self.line.is_empty()).then(|| self.take(false))
    }

    fn take(&mut self, complete: bool) -> Line {
        self.returned = false;
        Line {
            bytes: std::mem::take(&mut self.line),
            ansi_stripped: std::mem::take(&mut self.stripped),
            complete,
            offset: std::mem::replace(&mut self.line_start, self.seen),
        }
    }

    fn byte(&mut self, byte: u8, lines: &mut Vec<Line>) {
        self.state = match (self.state, byte) {
            // No escape sequence goes on after the end of a line. One that seems to was
            // never finished, and must not swallow everything that follows.
            (_, b'\n') => {
                self.text(byte, lines);
                State::Text
            }
            (State::Text, 0x1b) => {
                self.stripped = true;
                State::Escape
            }
            (State::Text, _) => {
                self.text(byte, lines);
                State::Text
            }
            (State::Escape, b'[') => State::Csi,
            (State::Escape, b']' | b'P' | b'_' | b'^') => State::String,
            (State::Escape, b'(' | b')' | b'*' | b'+' | b'#' | b'%') => State::Charset,
            (State::Escape | State::Charset, _) => State::Text,
            (State::Csi, b'@'..=b'~') => State::Text,
            (State::Csi, _) => State::Csi,
            (State::String, 0x07) => State::Text,
            (State::String, 0x1b) => State::StringEscape,
            (State::String, _) => State::String,
            (State::StringEscape, b'\\') => State::Text,
            (State::StringEscape, _) => State::String,
        };
    }

    fn text(&mut self, byte: u8, lines: &mut Vec<Line>) {
        match byte {
            b'\n' => lines.push(self.take(true)),
            b'\r' => self.returned = true,
            0x08 => {
                // One character back, which may be several bytes.
                while self.line.pop().is_some_and(|last| last & 0xc0 == 0x80) {}
            }
            _ => {
                if std::mem::take(&mut self.returned) {
                    self.line.clear();
                }
                self.line.push(byte);
                if self.line.len() == MAX_LINE_BYTES {
                    lines.push(self.take(false));
                }
            }
        }
    }
}
