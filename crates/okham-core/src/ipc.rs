//! NDJSON Unix-Domain-Socket JSON-RPC 2.0 transport with a hard control-frame guard.
//!
//! # Story scope
//!
//! Implements `ST-CORE.5` from `STORIES.md`: one reusable transport shared by every
//! control-plane daemon (`objstored`, `planbusd`, `rollbackd`, `ctxmgrd`, `capsd`,
//! `audit-ingestd`, `audit-queryd`) so no plane re-implements framing.
//!
//! # Frame contract
//!
//! Every message is a single newline-delimited JSON document (NDJSON). A frame is the
//! bytes up to, but not including, the terminating `\n`. The reader enforces
//! [`MAX_FRAME_BYTES`] (1 MiB) *as bytes arrive*: it never accumulates more than the
//! cap, and an oversized frame is rejected immediately with
//! [`TransportError::FrameTooLarge`], whose message points the caller at handle spill
//! (`objstore://q/...`) instead of inlining the payload.
//!
//! # Layout policy
//!
//! There is no TCP helper of any kind and nothing here ever binds a TCP port. The
//! socket layer is Unix-domain only, takes caller-provided paths, and never writes
//! under `/bin` or `/usr/bin`. Production daemons bind `/run/okham/*.sock`; tests
//! bind a private temp directory.
//!
//! # Who may call
//!
//! `IpcServer` identifies every caller through the kernel before it reads a request
//! (see [`crate::auth`]), and hands the result to each handler. There is no way to
//! serve without that. It needs Linux; the client works on any Unix.
//!
//! # Dependencies
//!
//! None of its own. The JSON reader/writer, the frame guard, and the JSON-RPC
//! 2.0 dispatch are hand-rolled on top of `std`, so the workspace keeps building on
//! stock Debian stable with no custom kernel headers.

use crate::auth::{AuthError, Caller};
use std::collections::HashMap;
use std::fmt;
use std::io::{BufRead, Write};
use std::sync::Arc;

#[cfg(unix)]
use std::io::BufReader;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;

#[cfg(target_os = "linux")]
pub use server::{IpcServer, MAX_CONNECTIONS, MAX_CONNECTIONS_PER_CALLER};

/// Hard cap on a single control frame, in bytes: 1 MiB.
///
/// Frames are counted as they arrive, so a peer can never make a daemon buffer more
/// than this. Oversized payloads must be spilled to an `objstore` handle instead.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Read buffer size of the server's and client's socket readers.
///
/// The reader pulls at most this many bytes per syscall, which bounds how far past
/// the cap a hostile peer can push the internal buffer.
#[cfg(any(unix, test))]
const READ_CHUNK_BYTES: usize = 4096;

/// Deepest array/object nesting [`parse_json`] accepts.
///
/// The parser recurses once per level, and a stack overflow aborts the whole daemon.
/// The frame cap alone does not prevent that: a frame far below 1 MiB can hold enough
/// `[` bytes to exhaust a thread's stack.
pub const MAX_JSON_DEPTH: usize = 128;

/// JSON-RPC 2.0 pre-defined error code: invalid JSON was received.
pub const RPC_PARSE_ERROR: i64 = -32700;

/// JSON-RPC 2.0 pre-defined error code: the JSON payload is not a Request object.
pub const RPC_INVALID_REQUEST: i64 = -32600;

/// JSON-RPC 2.0 pre-defined error code: the method does not exist / is unavailable.
pub const RPC_METHOD_NOT_FOUND: i64 = -32601;

/// JSON-RPC 2.0 pre-defined error code: the parameters are not what the method takes.
pub const RPC_INVALID_PARAMS: i64 = -32602;

/// JSON-RPC 2.0 pre-defined error code: an internal JSON-RPC error occurred.
pub const RPC_INTERNAL_ERROR: i64 = -32603;

/// Error code reported when a control frame breaches the 1 MiB guard.
///
/// The accompanying message always mentions handle spill so callers know the fix is
/// to move the payload behind an `objstore://q/...` handle.
pub const RPC_FRAME_TOO_LARGE: i64 = -32000;

/// Error code reported when a caller is not who it must be. See [`AuthError`].
pub const RPC_UNAUTHORIZED: i64 = -32001;

/// Error code reported when a caller, or everybody together, has too many
/// connections open. Closing one, or trying again later, helps.
pub const RPC_BUSY: i64 = -32002;

/// Errors produced by the NDJSON transport layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// A frame exceeded the configured byte cap.
    ///
    /// Carries the limit that was enforced so the caller can report it verbatim.
    FrameTooLarge {
        /// The byte cap that was breached.
        limit: usize,
    },
    /// The peer closed the socket in the middle of a frame.
    IncompleteFrame,
    /// The peer closed the socket cleanly between frames.
    Eof,
    /// A frame was not valid UTF-8.
    InvalidUtf8,
    /// A low-level I/O failure.
    Io {
        /// Which operation failed (`bind`, `accept`, `read`, ...).
        context: &'static str,
        /// The underlying `std::io::Error` rendered as a string.
        source: String,
    },
    /// The remote side answered with a JSON-RPC error object.
    Remote {
        /// The JSON-RPC error code.
        code: i64,
        /// The JSON-RPC error message.
        message: String,
    },
    /// The peer spoke the framing protocol but not valid JSON-RPC 2.0.
    Protocol(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::FrameTooLarge { limit } => write!(
                f,
                "control frame exceeds the {limit}-byte limit; \
                 spill the payload to an objstore handle (objstore://q/...) \
                 and reference the handle instead of inlining it"
            ),
            TransportError::IncompleteFrame => {
                write!(f, "peer closed the socket mid-frame")
            }
            TransportError::Eof => write!(f, "peer closed the socket"),
            TransportError::InvalidUtf8 => write!(f, "frame is not valid UTF-8"),
            TransportError::Io { context, source } => {
                write!(f, "{context} failed: {source}")
            }
            TransportError::Remote { code, message } => {
                write!(f, "remote error {code}: {message}")
            }
            TransportError::Protocol(detail) => {
                write!(f, "protocol violation: {detail}")
            }
        }
    }
}

impl std::error::Error for TransportError {}

/// Map a `std::io::Error` into a [`TransportError::Io`] with an operation label.
fn io_error(context: &'static str, source: std::io::Error) -> TransportError {
    TransportError::Io {
        context,
        source: source.to_string(),
    }
}

/// Errors produced by the hand-rolled JSON reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    /// Human-readable description of the failure.
    pub message: String,
    /// Byte offset, from the start of the input, at which parsing stopped.
    pub offset: usize,
}

impl JsonError {
    fn new(message: impl Into<String>, offset: usize) -> Self {
        Self {
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte offset {}", self.message, self.offset)
    }
}

impl std::error::Error for JsonError {}

/// A minimal JSON value, sufficient for control-plane RPC payloads.
///
/// Objects preserve insertion order so serialisation is deterministic, which matters
/// for the audit plane's canonical hashing story.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// The JSON `null` value.
    Null,
    /// A JSON boolean.
    Bool(bool),
    /// A JSON number written without a fraction or exponent, kept exactly.
    ///
    /// Wide enough for every `i64` and `u64`. An `f64` is not: it starts losing
    /// digits at 2^53, which corrupts request ids and nanosecond counters.
    Integer(i128),
    /// A JSON number written with a fraction or exponent.
    Number(f64),
    /// A JSON string.
    String(String),
    /// A JSON array.
    Array(Vec<Json>),
    /// A JSON object with insertion-ordered keys.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Look up a member of a JSON object.
    ///
    /// Returns `None` for non-object values and for missing keys.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(entries) => entries
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// Borrow this value as a string slice, if it is a JSON string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Read this value as a 64-bit signed integer, if it is a whole number that fits.
    ///
    /// A fractional number is refused, not truncated.
    pub fn as_i64(&self) -> Option<i64> {
        // Up to here every whole f64 is exact, so the cast below cannot round.
        const EXACT: f64 = 9_007_199_254_740_992.0;
        match self {
            Json::Integer(value) => i64::try_from(*value).ok(),
            Json::Number(value) if value.fract() == 0.0 && value.abs() <= EXACT => {
                Some(*value as i64)
            }
            _ => None,
        }
    }

    /// Whether this value is JSON `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

impl From<&str> for Json {
    fn from(text: &str) -> Self {
        Json::String(text.to_string())
    }
}

impl From<String> for Json {
    fn from(text: String) -> Self {
        Json::String(text)
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Json::Bool(value)
    }
}

macro_rules! json_from_integer {
    ($($kind:ty),*) => {$(
        impl From<$kind> for Json {
            fn from(value: $kind) -> Self {
                Json::Integer(value as i128)
            }
        }
    )*};
}
json_from_integer!(i32, u32, i64, u64, usize);

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Self {
        value.map_or(Json::Null, Into::into)
    }
}

impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(items: Vec<T>) -> Self {
        Json::Array(items.into_iter().map(Into::into).collect())
    }
}

/// Build a JSON object with its keys in the order given.
///
/// ```
/// use okham_core::ipc::{json_object, to_json_string};
///
/// let value = json_object([("ok", true.into()), ("rows", 3.into())]);
/// assert_eq!(to_json_string(&value), r#"{"ok":true,"rows":3}"#);
/// ```
pub fn json_object<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// Parse a single JSON document from a string.
///
/// Trailing content after the top-level value is rejected, and so are arrays and
/// objects nested more than [`MAX_JSON_DEPTH`] levels deep.
pub fn parse_json(input: &str) -> Result<Json, JsonError> {
    let mut parser = Parser::new(input.as_bytes());
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::new(
            "trailing characters after JSON value",
            parser.pos,
        ));
    }
    Ok(value)
}

/// Serialise a [`Json`] value into a compact, deterministic JSON string.
pub fn to_json_string(value: &Json) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Integer(number) => out.push_str(&number.to_string()),
        Json::Number(number) => write_number(out, *number),
        Json::String(text) => write_string(out, text),
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Json::Object(entries) => {
            out.push('{');
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, item);
            }
            out.push('}');
        }
    }
}

fn write_number(out: &mut String, value: f64) {
    if !value.is_finite() {
        out.push_str("null");
        return;
    }
    // Debug keeps the `.0` on whole values, so they read back as `Number`.
    out.push_str(&format!("{value:?}"));
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// How many arrays and objects are currently open.
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.pos += 1;
        }
    }

    fn fail<T>(&self, message: &str) -> Result<T, JsonError> {
        Err(JsonError::new(message, self.pos))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), JsonError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            self.fail(&format!("expected `{}`", expected as char))
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), JsonError> {
        let word = word.as_bytes();
        let end = self.pos + word.len();
        if end <= self.bytes.len() && &self.bytes[self.pos..end] == word {
            self.pos = end;
            Ok(())
        } else {
            self.fail("invalid literal")
        }
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        self.skip_whitespace();
        match self.peek() {
            None => self.fail("unexpected end of input"),
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'[') => self.nested(Self::array),
            Some(b'{') => self.nested(Self::object),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => self.fail(&format!("unexpected byte {other:#04x}")),
        }
    }

    /// Parse one array or object, refusing to go past [`MAX_JSON_DEPTH`].
    fn nested(
        &mut self,
        parse: fn(&mut Self) -> Result<Json, JsonError>,
    ) -> Result<Json, JsonError> {
        if self.depth >= MAX_JSON_DEPTH {
            return self.fail(&format!(
                "JSON is nested too deeply (limit {MAX_JSON_DEPTH} levels)"
            ));
        }
        self.depth += 1;
        let value = parse(self);
        self.depth -= 1;
        value
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            let item = self.value()?;
            items.push(item);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                _ => return self.fail("expected `,` or `]` in array"),
            }
        }
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.expect_byte(b'{')?;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect_byte(b':')?;
            let value = self.value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(entries));
                }
                _ => return self.fail("expected `,` or `}` in object"),
            }
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        match &self.bytes[digits..self.pos] {
            [] => return self.fail("invalid number"),
            [b'0', _, ..] => return self.fail("number with a leading zero"),
            _ => {}
        }
        let mut is_integer = true;
        if self.peek() == Some(b'.') {
            is_integer = false;
            self.pos += 1;
            let mut saw_fraction = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                saw_fraction = true;
            }
            if !saw_fraction {
                return self.fail("invalid number fraction");
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_integer = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let mut saw_exponent = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                saw_exponent = true;
            }
            if !saw_exponent {
                return self.fail("invalid number exponent");
            }
        }
        let text = match std::str::from_utf8(&self.bytes[start..self.pos]) {
            Ok(text) => text,
            Err(_) => return self.fail("invalid number encoding"),
        };
        if is_integer {
            return match text.parse::<i128>() {
                Ok(value) => Ok(Json::Integer(value)),
                Err(_) => self.fail("integer out of range"),
            };
        }
        match text.parse::<f64>() {
            Ok(value) if value.is_finite() => Ok(Json::Number(value)),
            Ok(_) => self.fail("number out of range"),
            Err(_) => self.fail("invalid number"),
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        loop {
            match self.peek() {
                None => return self.fail("unterminated string"),
                Some(b'"') => break,
                Some(b'\\') => {
                    if self.pos + 1 >= self.bytes.len() {
                        return self.fail("unterminated escape");
                    }
                    self.pos += 2;
                }
                Some(byte) if byte < 0x20 => return self.fail("control character inside string"),
                Some(_) => self.pos += 1,
            }
        }
        let raw = &self.bytes[start..self.pos];
        self.pos += 1;
        decode_string_body(raw)
    }
}

fn decode_string_body(raw: &[u8]) -> Result<String, JsonError> {
    if !raw.contains(&b'\\') {
        return match std::str::from_utf8(raw) {
            Ok(text) => Ok(text.to_string()),
            Err(_) => Err(JsonError::new("invalid UTF-8 inside string", 0)),
        };
    }
    let mut out = String::new();
    let mut index = 0;
    while index < raw.len() {
        if raw[index] != b'\\' {
            let start = index;
            while index < raw.len() && raw[index] != b'\\' {
                index += 1;
            }
            match std::str::from_utf8(&raw[start..index]) {
                Ok(text) => out.push_str(text),
                Err(_) => return Err(JsonError::new("invalid UTF-8 inside string", start)),
            }
            continue;
        }
        index += 1;
        if index >= raw.len() {
            return Err(JsonError::new("unterminated escape", index));
        }
        match raw[index] {
            b'"' => {
                out.push('"');
                index += 1;
            }
            b'\\' => {
                out.push('\\');
                index += 1;
            }
            b'/' => {
                out.push('/');
                index += 1;
            }
            b'b' => {
                out.push('\u{8}');
                index += 1;
            }
            b'f' => {
                out.push('\u{c}');
                index += 1;
            }
            b'n' => {
                out.push('\n');
                index += 1;
            }
            b'r' => {
                out.push('\r');
                index += 1;
            }
            b't' => {
                out.push('\t');
                index += 1;
            }
            b'u' => {
                index += 1;
                if index + 4 > raw.len() {
                    return Err(JsonError::new("truncated unicode escape", index));
                }
                let code = parse_hex4(&raw[index..index + 4])?;
                index += 4;
                if (0xD800..0xDC00).contains(&code) {
                    if index + 5 < raw.len() && raw[index] == b'\\' && raw[index + 1] == b'u' {
                        index += 2;
                        if index + 4 > raw.len() {
                            return Err(JsonError::new("truncated low surrogate", index));
                        }
                        let low = parse_hex4(&raw[index..index + 4])?;
                        index += 4;
                        if !(0xDC00..0xE000).contains(&low) {
                            return Err(JsonError::new("invalid low surrogate", index));
                        }
                        let combined = 0x1_0000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        match char::from_u32(combined) {
                            Some(character) => out.push(character),
                            None => return Err(JsonError::new("invalid surrogate pair", index)),
                        }
                    } else {
                        return Err(JsonError::new("unpaired high surrogate", index));
                    }
                } else if (0xDC00..0xE000).contains(&code) {
                    return Err(JsonError::new("unpaired low surrogate", index));
                } else {
                    match char::from_u32(code) {
                        Some(character) => out.push(character),
                        None => return Err(JsonError::new("invalid code point", index)),
                    }
                }
            }
            other => {
                return Err(JsonError::new(
                    format!("invalid escape `\\{}`", other as char),
                    index,
                ))
            }
        }
    }
    Ok(out)
}

fn parse_hex4(raw: &[u8]) -> Result<u32, JsonError> {
    let hex = match std::str::from_utf8(raw) {
        Ok(hex) => hex,
        Err(_) => return Err(JsonError::new("invalid unicode escape", 0)),
    };
    match u32::from_str_radix(hex, 16) {
        Ok(code) => Ok(code),
        Err(_) => Err(JsonError::new("invalid unicode escape", 0)),
    }
}

/// The result a registered RPC handler must produce.
pub type HandlerResult = Result<Json, RpcError>;

/// A JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    /// The JSON-RPC error code.
    pub code: i64,
    /// A short, human-readable description.
    pub message: String,
    /// Optional structured detail payload.
    pub data: Option<Json>,
}

impl RpcError {
    /// Build an error with no structured detail payload.
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Attach a structured detail payload to this error.
    pub fn with_data(mut self, data: Json) -> Self {
        self.data = Some(data);
        self
    }
}

/// Build a JSON-RPC 2.0 success response envelope.
pub fn success_response(id: Json, result: Json) -> Json {
    Json::Object(vec![
        ("jsonrpc".to_string(), Json::String("2.0".to_string())),
        ("id".to_string(), id),
        ("result".to_string(), result),
    ])
}

/// Build a JSON-RPC 2.0 error response envelope.
pub fn error_response(id: Json, error: RpcError) -> Json {
    let mut fields = vec![
        ("code".to_string(), Json::Integer(error.code.into())),
        ("message".to_string(), Json::String(error.message.clone())),
    ];
    if let Some(data) = &error.data {
        fields.push(("data".to_string(), data.clone()));
    }
    Json::Object(vec![
        ("jsonrpc".to_string(), Json::String("2.0".to_string())),
        ("id".to_string(), id),
        ("error".to_string(), Json::Object(fields)),
    ])
}

/// Where a streaming method puts its values, one after the other.
///
/// On the wire each is a JSON-RPC notification with the name of the method that was
/// called. The answer to the request itself comes after the last one.
pub trait Stream {
    /// Send one value. This waits while the client does not read.
    ///
    /// # Errors
    ///
    /// Fails when the client is gone or the value is over the frame cap.
    fn send(&mut self, value: &Json) -> Result<(), TransportError>;

    /// Whether the caller is still there. A method that waits for something has to ask from
    /// time to time.
    fn is_open(&mut self) -> bool;
}

/// For callers that want the answer only.
struct NoStream;

impl Stream for NoStream {
    fn send(&mut self, _: &Json) -> Result<(), TransportError> {
        Ok(())
    }

    fn is_open(&mut self) -> bool {
        false
    }
}

type StreamFn = dyn Fn(&Caller, &Json, &mut dyn Stream) -> HandlerResult + Send + Sync;

/// A method table that turns one NDJSON request line into zero or one response line.
///
/// Notifications (requests without an `id`) never produce a response, per the
/// JSON-RPC 2.0 specification.
#[derive(Default)]
pub struct Router {
    methods: HashMap<String, Arc<StreamFn>>,
}

impl fmt::Debug for Router {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.methods.keys()).finish()
    }
}

impl Router {
    /// Create an empty router.
    pub fn new() -> Self {
        Self {
            methods: HashMap::new(),
        }
    }

    /// Register (or replace) the handler for a method name.
    ///
    /// The handler gets the authenticated caller and the request's `params`. When a task
    /// calls with a `task_id` in `params`, that is its own id by the time the handler
    /// runs. Ids anywhere else in `params` are only what the caller claims.
    pub fn register(
        &mut self,
        method: &str,
        handler: impl Fn(&Caller, &Json) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.register_stream(method, move |caller, params, _| handler(caller, params));
    }

    /// Register (or replace) the handler for a method that sends values before its answer.
    ///
    /// It has the thread of its connection to itself. The client can send its next request
    /// when it has the answer.
    pub fn register_stream(
        &mut self,
        method: &str,
        handler: impl Fn(&Caller, &Json, &mut dyn Stream) -> HandlerResult + Send + Sync + 'static,
    ) {
        self.methods.insert(method.to_string(), Arc::new(handler));
    }

    /// Whether a method name is registered.
    pub fn has_method(&self, method: &str) -> bool {
        self.methods.contains_key(method)
    }

    /// Dispatch one NDJSON request line.
    ///
    /// Returns `None` when no response should be written (blank line, or a
    /// notification). Otherwise returns the serialised response envelope. Without a
    /// connection there is nowhere for a stream to go: its values are dropped.
    pub fn dispatch(&self, caller: &Caller, line: &str) -> Option<String> {
        self.respond(caller, line, |_| NoStream)
            .map(|envelope| to_json_string(&envelope))
    }

    /// Dispatch one request line and return the response envelope, if any.
    /// `stream` gets the name of the method.
    fn respond<S: Stream>(
        &self,
        caller: &Caller,
        line: &str,
        stream: impl FnOnce(&str) -> S,
    ) -> Option<Json> {
        // Whitespace-only lines (including bare newlines) are skipped, not
        // treated as parse errors.
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let value = match parse_json(trimmed) {
            Ok(value) => value,
            Err(error) => {
                let rpc = RpcError::new(RPC_PARSE_ERROR, format!("invalid JSON request: {error}"));
                return Some(error_response(Json::Null, rpc));
            }
        };
        let object = match &value {
            Json::Object(entries) => entries,
            _ => {
                let rpc = RpcError::new(RPC_INVALID_REQUEST, "request must be a JSON object");
                return Some(error_response(Json::Null, rpc));
            }
        };
        let id_field = object.iter().find(|(key, _)| key == "id");
        let has_id = id_field.is_some();
        let id = match id_field {
            Some((_, value)) => value.clone(),
            None => Json::Null,
        };
        let method = match object.iter().find(|(key, _)| key == "method") {
            Some((_, Json::String(method))) => method.clone(),
            _ => {
                let rpc =
                    RpcError::new(RPC_INVALID_REQUEST, "request is missing a string `method`");
                return Some(error_response(id, rpc));
            }
        };
        let params = match object.iter().find(|(key, _)| key == "params") {
            Some((_, value)) => value.clone(),
            None => Json::Null,
        };
        let handler = match self.methods.get(&method) {
            Some(handler) => handler,
            None => {
                if !has_id {
                    return None;
                }
                let rpc = RpcError::new(RPC_METHOD_NOT_FOUND, format!("unknown method `{method}`"));
                return Some(error_response(id, rpc));
            }
        };
        if let Err(error) = check_task_id(caller, &params) {
            return has_id.then(|| error_response(id, unauthorized(&error)));
        }
        if !has_id {
            let _ = handler(caller, &params, &mut NoStream);
            return None;
        }
        Some(match handler(caller, &params, &mut stream(&method)) {
            Ok(result) => success_response(id, result),
            Err(rpc) => error_response(id, rpc),
        })
    }
}

fn unauthorized(error: &AuthError) -> RpcError {
    let mut refused = RpcError::new(RPC_UNAUTHORIZED, error.to_string());
    if *error == AuthError::TasksNotAdmitted {
        // As in the answers of daemons that let tasks in and then refuse one.
        refused.data = Some(json_object([("code", "CAP_PERMISSION_DENIED".into())]));
    }
    refused
}

/// Refuse a task's request that names another task (`FR-CORE-001`).
///
/// A host process is in no task itself. A daemon that acts for one says which, and the
/// access policy is what decides whether to believe it.
fn check_task_id(caller: &Caller, params: &Json) -> Result<(), AuthError> {
    let (Some(actual), Json::Object(members)) = (caller.task_id(), params) else {
        return Ok(());
    };
    // All of them, in case the key is there twice.
    let mut claims = members.iter().filter(|(key, _)| key == "task_id");
    if claims.all(|(_, claim)| claim.as_str() == Some(actual.as_str())) {
        Ok(())
    } else {
        Err(AuthError::TaskIdMismatch {
            actual: actual.clone(),
        })
    }
}

/// Read one NDJSON frame from `reader`, enforcing `limit` bytes as they arrive.
///
/// The frame body (everything before the terminating `\n`) is returned without the
/// newline. Only that frame is consumed: a peer may send several frames in one write,
/// and the later ones stay in `reader` for the next call. Use one reader for the whole
/// life of a connection, because bytes it has buffered are lost when it is dropped.
///
/// The body never grows past `limit` bytes: a longer frame fails with
/// [`TransportError::FrameTooLarge`] as soon as the excess arrives.
pub fn read_frame<R>(reader: &mut R, limit: usize) -> Result<Vec<u8>, TransportError>
where
    R: BufRead,
{
    let mut body: Vec<u8> = Vec::with_capacity(256);
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) => return Err(io_error("read", error)),
        };
        if available.is_empty() {
            if body.is_empty() {
                return Err(TransportError::Eof);
            }
            return Err(TransportError::IncompleteFrame);
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let part = &available[..newline.unwrap_or(available.len())];
        if body.len() + part.len() > limit {
            return Err(TransportError::FrameTooLarge { limit });
        }
        body.extend_from_slice(part);
        let consumed = part.len() + usize::from(newline.is_some());
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(body);
        }
    }
}

/// Write one NDJSON frame to `writer`, refusing payloads larger than `limit`.
///
/// The payload is written followed by a single `\n`, then flushed.
pub fn write_frame<W>(writer: &mut W, payload: &[u8], limit: usize) -> Result<(), TransportError>
where
    W: Write,
{
    if payload.len() > limit {
        return Err(TransportError::FrameTooLarge { limit });
    }
    writer
        .write_all(payload)
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|error| io_error("write", error))
}

#[cfg(target_os = "linux")]
mod server {
    use super::{
        error_response, io_error, json_object, read_frame, to_json_string, unauthorized,
        write_frame, Json, Router, RpcError, Stream, TransportError, MAX_FRAME_BYTES,
        READ_CHUNK_BYTES, RPC_BUSY, RPC_FRAME_TOO_LARGE, RPC_INVALID_REQUEST,
    };
    use crate::audit_trail::AuditTrail;
    use crate::auth::{peer_credentials, AuthenticatedPeer, Caller, PeerAuthenticator};
    use crate::ids::TaskId;
    use crate::seams::AuditEvent;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::io::Errno;
    use std::collections::HashMap;
    use std::fs::Permissions;
    use std::io::{BufReader, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    /// Connections one server keeps open at a time.
    ///
    /// Each takes two file descriptors and a thread. `systemd` gives a service 1024
    /// descriptors by default.
    pub const MAX_CONNECTIONS: usize = 256;

    /// Connections one task, or one user outside of tasks, may keep open at a time.
    ///
    /// Low enough that a single caller cannot use up [`MAX_CONNECTIONS`].
    pub const MAX_CONNECTIONS_PER_CALLER: usize = 32;

    /// How long to wait after `accept` failed for lack of resources.
    const ACCEPT_RETRY: Duration = Duration::from_millis(50);

    /// A Unix-domain-socket NDJSON JSON-RPC 2.0 server.
    ///
    /// The socket path is always caller-provided; this type never binds `/run/okham/`
    /// itself and never binds a TCP port.
    #[derive(Debug)]
    pub struct IpcServer {
        path: PathBuf,
        listener: UnixListener,
        router: Arc<Router>,
        authenticator: PeerAuthenticator,
        connections: Arc<Connections>,
        limit: usize,
        audit: Option<Arc<AuditTrail>>,
    }

    impl IpcServer {
        /// Bind the caller-provided socket path with the default 1 MiB frame cap.
        ///
        /// See [`IpcServer::with_limit`] for what happens when `path` already exists.
        ///
        /// # Errors
        ///
        /// Fails when the socket cannot be bound.
        pub fn bind(
            path: &Path,
            router: Arc<Router>,
            authenticator: PeerAuthenticator,
        ) -> Result<Self, TransportError> {
            Self::with_limit(path, router, authenticator, MAX_FRAME_BYTES)
        }

        /// Bind the caller-provided socket path with an explicit frame cap.
        ///
        /// A socket that nothing listens on any more, as a killed daemon leaves behind,
        /// is replaced. Anything else at `path` is left alone and reported as an error: a
        /// regular file, a symlink, or a socket that another server still answers on.
        ///
        /// Two servers that start on the same stale path at the same moment can still
        /// race, so start each daemon from a single `systemd` unit.
        ///
        /// # Errors
        ///
        /// Fails when the socket cannot be bound.
        pub fn with_limit(
            path: &Path,
            router: Arc<Router>,
            authenticator: PeerAuthenticator,
            limit: usize,
        ) -> Result<Self, TransportError> {
            let listener = match UnixListener::bind(path) {
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    remove_stale_socket(path)?;
                    UnixListener::bind(path)
                }
                result => result,
            }
            .map_err(|error| io_error("bind", error))?;
            // Connecting takes write permission. Everybody may knock, whatever the
            // umask says; the authenticator decides who gets in.
            std::fs::set_permissions(path, Permissions::from_mode(0o666))
                .map_err(|error| io_error("chmod", error))?;
            Ok(Self {
                path: path.to_path_buf(),
                listener,
                router,
                authenticator,
                connections: Arc::default(),
                limit,
                audit: None,
            })
        }

        /// Write down who was refused.
        pub fn with_audit(mut self, audit: Arc<AuditTrail>) -> Self {
            self.audit = Some(audit);
            self
        }

        fn note_refusal(&self, stream: &UnixStream, reason: &str) {
            let Some(audit) = &self.audit else {
                return;
            };
            let peer = peer_credentials(stream).ok();
            let uid = peer.map(|peer| i64::from(peer.uid));
            let detail = json_object([
                ("uid", uid.into()),
                ("pid", peer.map(|peer| i64::from(peer.pid)).into()),
                ("reason", reason.into()),
            ]);
            let event = AuditEvent::on_host("caller.refused", detail);
            let caller = format!("refused uid {uid:?}");
            if let Err(error) = audit.record(&caller, &event) {
                eprintln!("the audit log does not work: {error}");
            }
        }

        /// The socket path this server is bound to.
        pub fn path(&self) -> &Path {
            &self.path
        }

        /// The frame cap enforced by this server.
        pub fn limit(&self) -> usize {
            self.limit
        }

        /// Accept and serve connections until the listener itself breaks.
        ///
        /// Each caller is identified first and refused if that fails. An admitted one is
        /// served on its own thread, so a slow or idle client cannot block the others.
        /// Nothing a client does ends the loop.
        ///
        /// # Errors
        ///
        /// Fails when `accept` can no longer work.
        pub fn serve(&self) -> Result<(), TransportError> {
            loop {
                let stream = match self.listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if is_temporary(&error) => {
                        std::thread::sleep(ACCEPT_RETRY);
                        continue;
                    }
                    Err(error) => return Err(io_error("accept", error)),
                };
                // Here and not on the new thread: the sooner the caller's process is
                // pinned, the less can happen to it before.
                let peer = match self.authenticator.authenticate(&stream) {
                    Ok(peer) => peer,
                    Err(error) => {
                        refuse(&stream, unauthorized(&error));
                        self.note_refusal(&stream, &error.to_string());
                        continue;
                    }
                };
                let Some(slot) = Slot::take(&self.connections, peer.caller()) else {
                    let error = RpcError::new(RPC_BUSY, "too many open connections");
                    refuse(&stream, error);
                    self.note_refusal(&stream, "too many open connections");
                    continue;
                };
                let router = Arc::clone(&self.router);
                let limit = self.limit;
                // When no thread can be started, this drops the connection and goes on.
                let _ = std::thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    let _ = serve_connection(&stream, &peer, &router, limit);
                });
            }
        }
    }

    /// Whether `accept` may work again without a new listener.
    fn is_temporary(error: &std::io::Error) -> bool {
        // Out of descriptors, memory or buffers, or the client gave up while waiting.
        [
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOMEM,
            Errno::NOBUFS,
            Errno::CONNABORTED,
            Errno::INTR,
        ]
        .iter()
        .any(|errno| error.raw_os_error() == Some(errno.raw_os_error()))
    }

    /// Tell a client why it is turned away. The connection closes when `stream` drops.
    fn refuse(mut stream: &UnixStream, error: RpcError) {
        let reply = to_json_string(&error_response(Json::Null, error));
        // A client that does not read must not hold up the ones behind it.
        if stream.set_nonblocking(true).is_ok() {
            let _ = write_frame(&mut stream, reply.as_bytes(), MAX_FRAME_BYTES);
        }
    }

    /// Whose connections are counted together.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    enum Payer {
        Task(TaskId),
        Uid(u32),
    }

    /// Open connections per payer.
    #[derive(Debug, Default)]
    struct Connections(Mutex<HashMap<Payer, usize>>);

    impl Connections {
        fn lock(&self) -> MutexGuard<'_, HashMap<Payer, usize>> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    /// One open connection. Dropping it makes room for another.
    struct Slot {
        connections: Arc<Connections>,
        payer: Payer,
    }

    impl Slot {
        fn take(connections: &Arc<Connections>, caller: &Caller) -> Option<Self> {
            let payer = match caller.task_id() {
                Some(task_id) => Payer::Task(task_id.clone()),
                None => Payer::Uid(caller.credentials().uid),
            };
            let mut open = connections.lock();
            let own = open.get(&payer).copied().unwrap_or(0);
            if own >= MAX_CONNECTIONS_PER_CALLER || open.values().sum::<usize>() >= MAX_CONNECTIONS
            {
                return None;
            }
            open.insert(payer.clone(), own + 1);
            Some(Self {
                connections: Arc::clone(connections),
                payer,
            })
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            let mut open = self.connections.lock();
            match open.get_mut(&self.payer) {
                Some(count) if *count > 1 => *count -= 1,
                _ => {
                    open.remove(&self.payer);
                }
            }
        }
    }

    /// Remove the socket at `path` if it is one and nothing listens on it.
    fn remove_stale_socket(path: &Path) -> Result<(), TransportError> {
        let refuse = |reason: &str| TransportError::Io {
            context: "bind",
            source: format!("{} {reason}", path.display()),
        };
        // Not `metadata`: that would follow a symlink to somebody else's socket.
        let found = std::fs::symlink_metadata(path).map_err(|error| io_error("bind", error))?;
        if !found.file_type().is_socket() {
            return Err(refuse("already exists and is not a socket"));
        }
        match UnixStream::connect(path) {
            Ok(_) => Err(refuse("is in use by a running server")),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path).map_err(|error| io_error("bind", error))
            }
            Err(error) => Err(io_error("bind", error)),
        }
    }

    /// The values of one streaming call.
    struct Pushed<'a> {
        stream: &'a UnixStream,
        peer: &'a AuthenticatedPeer,
        method: String,
        limit: usize,
    }

    impl Stream for Pushed<'_> {
        fn send(&mut self, value: &Json) -> Result<(), TransportError> {
            let text = to_json_string(&json_object([
                ("jsonrpc", "2.0".into()),
                ("method", self.method.as_str().into()),
                ("params", value.clone()),
            ]));
            write_frame(&mut self.stream, text.as_bytes(), self.limit)
        }

        fn is_open(&mut self) -> bool {
            // HUP is always reported. It comes when the other end is closed for good, and
            // not when a client only has nothing more to say.
            let mut fds = [PollFd::new(self.stream, PollFlags::empty())];
            poll(&mut fds, Some(&Timespec::default())) == Ok(0) && self.peer.still_there().is_ok()
        }
    }

    fn serve_connection(
        stream: &UnixStream,
        peer: &AuthenticatedPeer,
        router: &Router,
        limit: usize,
    ) -> Result<(), TransportError> {
        let mut reader = BufReader::with_capacity(READ_CHUNK_BYTES, stream);
        let mut writer = stream;
        let mut reply = |envelope: &Json| {
            let mut text = to_json_string(envelope);
            if text.len() > limit {
                // Tell the caller to use a handle instead of hanging up on it.
                let id = envelope.get("id").cloned().unwrap_or(Json::Null);
                let message = TransportError::FrameTooLarge { limit }.to_string();
                let error = RpcError::new(RPC_FRAME_TOO_LARGE, message);
                text = to_json_string(&error_response(id, error));
            }
            write_frame(&mut writer, text.as_bytes(), limit)
        };
        loop {
            let frame = match read_frame(&mut reader, limit) {
                Ok(frame) => frame,
                Err(TransportError::Eof) => return Ok(()),
                Err(error) => {
                    let report = RpcError::new(RPC_FRAME_TOO_LARGE, error.to_string());
                    let _ = reply(&error_response(Json::Null, report));
                    return Err(error);
                }
            };
            if let Err(error) = peer.still_there() {
                return reply(&error_response(Json::Null, unauthorized(&error)));
            }
            let Ok(line) = String::from_utf8(frame) else {
                let error = RpcError::new(RPC_INVALID_REQUEST, "frame is not valid UTF-8");
                reply(&error_response(Json::Null, error))?;
                continue;
            };
            let pushed = |method: &str| Pushed {
                stream,
                peer,
                method: method.to_string(),
                limit,
            };
            if let Some(envelope) = router.respond(peer.caller(), &line, pushed) {
                reply(&envelope)?;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn running_out_of_resources_does_not_end_the_server() {
            let error = |errno: Errno| std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(is_temporary(&error(Errno::MFILE)));
            assert!(is_temporary(&error(Errno::CONNABORTED)));
            // The listener itself is gone. Retrying would spin forever.
            assert!(!is_temporary(&error(Errno::BADF)));
            assert!(!is_temporary(&error(Errno::INVAL)));
        }

        #[test]
        fn slots_are_counted_per_caller_and_in_total() {
            let connections = Arc::new(Connections::default());
            let task = || Caller::Task {
                task_id: TaskId::generate(),
                credentials: crate::auth::PeerCredentials {
                    pid: 1,
                    uid: 1000,
                    gid: 1000,
                },
            };
            let fill = |caller: &Caller| {
                let slots = std::iter::from_fn(|| Slot::take(&connections, caller));
                slots.collect::<Vec<_>>()
            };
            let first = task();
            let mut held = vec![fill(&first)];
            assert_eq!(held[0].len(), MAX_CONNECTIONS_PER_CALLER);
            // Same uid, another task: not affected by the first one's greed.
            for _ in 1..MAX_CONNECTIONS / MAX_CONNECTIONS_PER_CALLER {
                held.push(fill(&task()));
            }
            assert_eq!(held.iter().map(Vec::len).sum::<usize>(), MAX_CONNECTIONS);
            assert!(Slot::take(&connections, &task()).is_none(), "full");
            held.remove(0);
            assert!(Slot::take(&connections, &first).is_some(), "room again");
            drop(held);
            assert!(connections.lock().is_empty(), "nothing left behind");
        }
    }
}

/// A Unix-domain-socket NDJSON JSON-RPC 2.0 client.
///
/// The socket path is always caller-provided; there is no TCP variant anywhere in
/// this module.
#[cfg(unix)]
pub struct IpcClient {
    /// Buffered for reads; writes go straight to the socket underneath.
    stream: BufReader<UnixStream>,
    limit: usize,
    next_id: u64,
}

#[cfg(unix)]
impl IpcClient {
    /// Connect to the caller-provided socket path with the default 1 MiB cap.
    pub fn connect(path: &Path) -> Result<Self, TransportError> {
        Self::with_limit(path, MAX_FRAME_BYTES)
    }

    /// Connect to the caller-provided socket path with an explicit frame cap.
    pub fn with_limit(path: &Path, limit: usize) -> Result<Self, TransportError> {
        let stream = UnixStream::connect(path).map_err(|error| io_error("connect", error))?;
        Ok(Self {
            stream: BufReader::with_capacity(READ_CHUNK_BYTES, stream),
            limit,
            next_id: 0,
        })
    }

    /// Wait at most so long for each read and write.
    ///
    /// # Errors
    ///
    /// Fails for a time of zero.
    pub fn with_timeout(self, time: std::time::Duration) -> Result<Self, TransportError> {
        let stream = self.stream.get_ref();
        let set = stream.set_read_timeout(Some(time));
        set.and_then(|()| stream.set_write_timeout(Some(time)))
            .map_err(|error| io_error("timeout", error))?;
        Ok(self)
    }

    /// The frame cap enforced on reads and writes by this client.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Send one raw NDJSON line.
    pub fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        write_frame(self.stream.get_mut(), line.as_bytes(), self.limit)
    }

    /// Read one raw NDJSON frame.
    pub fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        read_frame(&mut self.stream, self.limit)
    }

    /// Send a notification (a request with no `id`, expecting no response).
    pub fn notify(&mut self, method: &str, params: Option<Json>) -> Result<(), TransportError> {
        let mut fields = vec![
            ("jsonrpc".to_string(), Json::String("2.0".to_string())),
            ("method".to_string(), Json::String(method.to_string())),
        ];
        if let Some(params) = params {
            fields.push(("params".to_string(), params));
        }
        self.send_line(&to_json_string(&Json::Object(fields)))
    }

    /// Issue a request and return the `result` member of the response.
    ///
    /// A JSON-RPC error object from the peer becomes [`TransportError::Remote`].
    pub fn call(&mut self, method: &str, params: Option<Json>) -> Result<Json, TransportError> {
        let answer = self.stream(method, params, &mut |_| true)?;
        answer.ok_or_else(|| TransportError::Protocol("no response".to_string()))
    }

    /// Issue a request and hand on every value that comes before the response.
    ///
    /// `value` says whether to go on. If it does not, the result is `None`, and the
    /// connection is of no more use: drop it, so that the server notices.
    ///
    /// # Errors
    ///
    /// Fails like [`IpcClient::call`].
    pub fn stream(
        &mut self,
        method: &str,
        params: Option<Json>,
        value: &mut dyn FnMut(Json) -> bool,
    ) -> Result<Option<Json>, TransportError> {
        self.next_id += 1;
        let id = Json::Integer(self.next_id.into());
        let mut fields = vec![
            ("jsonrpc".to_string(), Json::String("2.0".to_string())),
            ("id".to_string(), id),
            ("method".to_string(), Json::String(method.to_string())),
        ];
        if let Some(params) = params {
            fields.push(("params".to_string(), params));
        }
        let sent = self.send_line(&to_json_string(&Json::Object(fields)));
        let mut frame = match sent {
            Ok(()) => self.recv_frame()?,
            // The server may have hung up after saying why. Prefer its reason.
            Err(error @ TransportError::Io { .. }) => self.recv_frame().map_err(|_| error)?,
            Err(error) => return Err(error),
        };
        let response = loop {
            let text = String::from_utf8(frame).map_err(|_| TransportError::InvalidUtf8)?;
            let response = parse_json(&text).map_err(|error| {
                TransportError::Protocol(format!("malformed response frame: {error}"))
            })?;
            // Only what the server says by itself has a method.
            if response.get("method").is_none() {
                break response;
            }
            if !value(response.get("params").cloned().unwrap_or(Json::Null)) {
                return Ok(None);
            }
            frame = self.recv_frame()?;
        };
        match response.get("error") {
            Some(error) => {
                let code = error
                    .get("code")
                    .and_then(Json::as_i64)
                    .unwrap_or(RPC_INTERNAL_ERROR);
                let message = error
                    .get("message")
                    .and_then(Json::as_str)
                    .unwrap_or("remote error")
                    .to_string();
                Err(TransportError::Remote { code, message })
            }
            None => match response.get("result") {
                Some(result) => Ok(Some(result.clone())),
                None => Err(TransportError::Protocol(
                    "response carries neither `result` nor `error`".to_string(),
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PeerCredentials;
    use std::io::Cursor;

    const CALLER: Caller = Caller::Host {
        credentials: PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        },
    };

    #[cfg(target_os = "linux")]
    fn bind(path: &Path, router: &Arc<Router>) -> Result<IpcServer, TransportError> {
        use crate::auth::{AccessPolicy, PeerAuthenticator};
        let authenticator = PeerAuthenticator::new(AccessPolicy::same_user());
        IpcServer::bind(path, Arc::clone(router), authenticator)
    }

    fn sample_json() -> Json {
        Json::Object(vec![
            ("jsonrpc".to_string(), Json::String("2.0".to_string())),
            ("id".to_string(), Json::Number(7.0)),
            ("method".to_string(), Json::String("health".to_string())),
            (
                "params".to_string(),
                Json::Array(vec![Json::Bool(true), Json::Null, Json::Number(-1.5)]),
            ),
            (
                "nested".to_string(),
                Json::Object(vec![(
                    "quote".to_string(),
                    Json::String("a\"b\\c\nd\te\u{1f}".to_string()),
                )]),
            ),
        ])
    }

    #[test]
    fn json_round_trip_preserves_value() {
        let value = sample_json();
        let text = to_json_string(&value);
        let parsed = parse_json(&text);
        match parsed {
            Ok(parsed) => assert_eq!(parsed, value),
            Err(error) => panic!("round trip failed: {error}"),
        }
    }

    #[test]
    fn json_parser_rejects_trailing_content() {
        match parse_json("{\"a\":1} trailing") {
            Ok(value) => panic!("expected rejection, got {value:?}"),
            Err(error) => assert!(error.message.contains("trailing")),
        }
    }

    #[test]
    fn json_integers_keep_every_digit() {
        // 2^53 + 1 is the first integer an f64 cannot hold. A u64 nanosecond
        // counter passes that after 104 days.
        for text in [
            "0",
            "-1",
            "9007199254740993",
            "-9223372036854775808",
            "18446744073709551615",
        ] {
            let value = parse_json(text);
            assert_eq!(value.map(|v| to_json_string(&v)), Ok(text.to_string()));
        }
        assert_eq!(
            parse_json("9007199254740993").map(|v| v.as_i64()),
            Ok(Some(9_007_199_254_740_993))
        );
        assert_eq!(
            parse_json("18446744073709551615").map(|v| v.as_i64()),
            Ok(None),
            "out of i64 range"
        );
    }

    #[test]
    fn as_i64_accepts_whole_numbers_only() {
        assert_eq!(Json::Number(2.0).as_i64(), Some(2));
        for value in [1.9, -0.5, 1e300, f64::NAN, f64::INFINITY] {
            assert_eq!(Json::Number(value).as_i64(), None, "{value}");
        }
    }

    #[test]
    fn json_numbers_too_large_to_represent_are_rejected() {
        // Accepting these would turn them into infinity, which serializes as
        // null, or silently drop digits.
        let long_integer = "1".repeat(60);
        for text in ["1e999", "-1e999", &long_integer] {
            match parse_json(text) {
                Ok(value) => panic!("{text} was accepted as {value:?}"),
                Err(error) => assert!(error.message.contains("out of range"), "{error}"),
            }
        }
    }

    #[test]
    fn json_numbers_with_leading_zeros_are_rejected() {
        // Other readers refuse these or take them as octal.
        for text in ["01", "-01", "00", "01.5"] {
            assert!(parse_json(text).is_err(), "{text}");
        }
        for text in ["0", "-0", "0.5", "10"] {
            assert!(parse_json(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn json_fractions_and_exponents_round_trip() {
        for value in [1.5, -0.1, 3.0, 1e300, 1e-7] {
            let text = to_json_string(&Json::Number(value));
            assert_eq!(parse_json(&text), Ok(Json::Number(value)), "{text}");
        }
    }

    #[test]
    fn json_nesting_is_accepted_up_to_128_levels() {
        let arrays = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_json(&arrays).is_ok());
        let objects = format!("{}1{}", "{\"a\":".repeat(128), "}".repeat(128));
        assert!(parse_json(&objects).is_ok());
    }

    #[test]
    fn json_nesting_past_128_levels_is_rejected() {
        let arrays = format!("{}{}", "[".repeat(129), "]".repeat(129));
        let objects = format!("{}1{}", "{\"a\":".repeat(129), "}".repeat(129));
        for text in [arrays, objects] {
            match parse_json(&text) {
                Ok(_) => panic!("expected 129 levels to be rejected"),
                Err(error) => assert!(
                    error.message.contains("nested too deeply"),
                    "unexpected error: {error}"
                ),
            }
        }
    }

    #[test]
    fn json_nesting_limit_counts_depth_not_siblings() {
        let siblings = format!("[{}[]]", "[],".repeat(1000));
        assert!(parse_json(&siblings).is_ok());
    }

    #[test]
    fn frame_exactly_at_limit_is_accepted() {
        let limit = MAX_FRAME_BYTES;
        let mut buffer = vec![b'a'; limit];
        buffer.push(b'\n');
        let mut cursor = Cursor::new(buffer);
        match read_frame(&mut cursor, limit) {
            Ok(frame) => assert_eq!(frame.len(), limit),
            Err(error) => panic!("expected a 1 MiB frame to be accepted: {error}"),
        }
    }

    #[test]
    fn frame_one_byte_over_limit_is_rejected_with_spill_hint() {
        let limit = MAX_FRAME_BYTES;
        let mut buffer = vec![b'a'; limit + 1];
        buffer.push(b'\n');
        let mut cursor = Cursor::new(buffer);
        match read_frame(&mut cursor, limit) {
            Ok(frame) => panic!("expected rejection, got {} bytes", frame.len()),
            Err(TransportError::FrameTooLarge { limit: reported }) => {
                assert_eq!(reported, limit);
                let message = TransportError::FrameTooLarge { limit: reported }.to_string();
                assert!(
                    message.contains("spill"),
                    "error must mention handle spill, got: {message}"
                );
                assert!(
                    message.contains("objstore://q/"),
                    "error must point at the handle URI, got: {message}"
                );
            }
            Err(other) => panic!("unexpected error variant: {other}"),
        }
    }

    #[test]
    fn reader_never_buffers_past_the_cap() {
        let limit = 64;
        let mut buffer = vec![b'x'; limit + 32];
        buffer.push(b'\n');
        let mut cursor = Cursor::new(buffer);
        match read_frame(&mut cursor, limit) {
            Ok(frame) => panic!("expected rejection, got {} bytes", frame.len()),
            Err(TransportError::FrameTooLarge { .. }) => {}
            Err(other) => panic!("unexpected error variant: {other}"),
        }
        let ceiling = u64::try_from(limit + READ_CHUNK_BYTES).unwrap_or(u64::MAX);
        assert!(
            cursor.position() <= ceiling,
            "reader buffered past the cap: {}",
            cursor.position()
        );
    }

    #[test]
    fn read_frame_leaves_later_frames_in_the_reader() {
        let mut cursor = Cursor::new(b"a\nbb\n\nccc\n".to_vec());
        for expected in ["a", "bb", "", "ccc"] {
            assert_eq!(read_frame(&mut cursor, 64), Ok(expected.into()));
        }
        assert_eq!(read_frame(&mut cursor, 64), Err(TransportError::Eof));
    }

    #[test]
    fn write_frame_refuses_oversized_payloads() {
        let mut sink: Vec<u8> = Vec::new();
        let payload = vec![b'y'; 65];
        match write_frame(&mut sink, &payload, 64) {
            Ok(()) => panic!("expected the 1 MiB guard to reject 65 bytes"),
            Err(TransportError::FrameTooLarge { limit }) => assert_eq!(limit, 64),
            Err(other) => panic!("unexpected error variant: {other}"),
        }
        assert!(sink.is_empty());
    }

    #[test]
    fn write_frame_appends_newline_and_flushes() {
        let mut sink: Vec<u8> = Vec::new();
        match write_frame(&mut sink, b"{\"a\":1}", 64) {
            Ok(()) => {}
            Err(error) => panic!("write failed: {error}"),
        }
        assert_eq!(sink, b"{\"a\":1}\n");
    }

    #[test]
    fn json_rpc_basics_cover_success_not_found_and_parse_error() {
        let mut router = Router::new();
        router.register("echo", |_, params| Ok(params.clone()));
        router.register("boom", |_, _| {
            Err(RpcError::new(RPC_INTERNAL_ERROR, "boom"))
        });

        let response = router.dispatch(
            &CALLER,
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"echo\",\"params\":{\"a\":1}}",
        );
        let response = match response {
            Some(response) => response,
            None => panic!("expected a response for a request with an id"),
        };
        let parsed = match parse_json(&response) {
            Ok(parsed) => parsed,
            Err(error) => panic!("response is not valid JSON: {error}"),
        };
        assert_eq!(parsed.get("jsonrpc").and_then(Json::as_str), Some("2.0"));
        assert_eq!(parsed.get("id"), Some(&Json::Integer(3)));
        assert_eq!(
            parsed.get("result"),
            Some(&Json::Object(vec![("a".to_string(), Json::Integer(1))]))
        );

        let response = router.dispatch(
            &CALLER,
            "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"nope\"}",
        );
        let response = match response {
            Some(response) => response,
            None => panic!("expected a method-not-found response"),
        };
        let parsed = match parse_json(&response) {
            Ok(parsed) => parsed,
            Err(error) => panic!("response is not valid JSON: {error}"),
        };
        assert_eq!(parsed.get("id"), Some(&Json::String("abc".to_string())));
        assert_eq!(
            parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Json::as_i64),
            Some(RPC_METHOD_NOT_FOUND)
        );

        let response = router.dispatch(&CALLER, "{not json at all");
        let response = match response {
            Some(response) => response,
            None => panic!("expected a parse-error response"),
        };
        let parsed = match parse_json(&response) {
            Ok(parsed) => parsed,
            Err(error) => panic!("response is not valid JSON: {error}"),
        };
        assert_eq!(
            parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Json::as_i64),
            Some(RPC_PARSE_ERROR)
        );

        let response = router.dispatch(
            &CALLER,
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"boom\"}",
        );
        let response = match response {
            Some(response) => response,
            None => panic!("expected a handler error response"),
        };
        let parsed = match parse_json(&response) {
            Ok(parsed) => parsed,
            Err(error) => panic!("response is not valid JSON: {error}"),
        };
        assert_eq!(
            parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Json::as_i64),
            Some(RPC_INTERNAL_ERROR)
        );

        assert!(
            router
                .dispatch(
                    &CALLER,
                    "{\"jsonrpc\":\"2.0\",\"method\":\"echo\",\"params\":1}"
                )
                .is_none(),
            "notifications must not produce a response"
        );
        assert!(router.dispatch(&CALLER, "   \n").is_none());
    }

    #[cfg(target_os = "linux")]
    fn temp_socket_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let serial = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("okham-ipc-{tag}-{}-{serial}", std::process::id()));
        match std::fs::create_dir_all(&dir) {
            Ok(()) => {}
            Err(error) => panic!("cannot create temp dir {dir:?}: {error}"),
        }
        dir
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uds_round_trip_over_temp_socket() {
        let dir = temp_socket_dir("roundtrip");
        let path = dir.join("core.sock");

        let mut router = Router::new();
        router.register("health", |_, _| {
            Ok(Json::Object(vec![
                ("degraded".to_string(), Json::Bool(false)),
                (
                    "schema".to_string(),
                    Json::String("core.health.v1".to_string()),
                ),
            ]))
        });
        let router = Arc::new(router);

        let server = match bind(&path, &router) {
            Ok(server) => server,
            Err(error) => panic!("bind failed: {error}"),
        };
        assert_eq!(server.limit(), MAX_FRAME_BYTES);

        let worker = std::thread::spawn(move || {
            let _ = server.serve();
        });

        let mut client = match IpcClient::connect(&path) {
            Ok(client) => client,
            Err(error) => panic!("connect failed: {error}"),
        };
        let result = match client.call("health", None) {
            Ok(result) => result,
            Err(error) => panic!("call failed: {error}"),
        };
        assert_eq!(
            result.get("degraded"),
            Some(&Json::Bool(false)),
            "unexpected health payload: {result:?}"
        );

        let missing = client.call("does-not-exist", None);
        match missing {
            Err(TransportError::Remote { code, .. }) => {
                assert_eq!(code, RPC_METHOD_NOT_FOUND)
            }
            other => panic!("expected a remote method-not-found error: {other:?}"),
        }

        drop(client);
        // `serve()` never returns, so the worker is left to end with the process.
        drop(worker);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(target_os = "linux")]
    /// The daemons say it with this code when they refuse a task themselves.
    #[test]
    fn a_task_at_a_closed_door_gets_the_code_of_a_denial() {
        let closed = unauthorized(&AuthError::TasksNotAdmitted);
        let code = closed.data.as_ref().and_then(|data| data.get("code"));
        assert_eq!(code, Some(&"CAP_PERMISSION_DENIED".into()));
        assert_eq!(unauthorized(&AuthError::UidNotAdmitted(7)).data, None);
    }

    #[test]
    fn uds_serves_concurrent_clients() {
        let dir = temp_socket_dir("concurrent");
        let path = dir.join("core.sock");

        let mut router = Router::new();
        router.register("echo", |_, params| Ok(params.clone()));
        let router = Arc::new(router);

        let server = match bind(&path, &router) {
            Ok(server) => server,
            Err(error) => panic!("bind failed: {error}"),
        };

        let worker = std::thread::spawn(move || {
            let _ = server.serve();
        });

        // Every client connects, makes its call, reports the result, and then
        // keeps its connection open until all eight have their replies. A server
        // that serves one connection at a time can never answer the second
        // client while the first is still connected, so it fails the timeout
        // below instead of passing.
        const CLIENTS: u64 = 8;
        let all_answered = Arc::new(std::sync::Barrier::new(CLIENTS as usize));
        let (report, results) = std::sync::mpsc::channel::<Result<(), String>>();
        for index in 0..CLIENTS {
            let path = path.clone();
            let all_answered = Arc::clone(&all_answered);
            let report = report.clone();
            std::thread::spawn(move || {
                let mut client = match IpcClient::connect(&path) {
                    Ok(client) => client,
                    Err(error) => {
                        let _ = report.send(Err(format!("client {index} connect: {error}")));
                        return;
                    }
                };
                let params = Json::Object(vec![("index".to_string(), Json::Number(index as f64))]);
                let outcome = match client.call("echo", Some(params)) {
                    Ok(Json::Object(entries)) => match entries
                        .iter()
                        .find(|(key, _)| key == "index")
                        .map(|(_, value)| value.clone())
                    {
                        Some(Json::Number(value)) if (value as u64) == index => Ok(()),
                        other => Err(format!("client {index} echoed {other:?}")),
                    },
                    Ok(other) => Err(format!("client {index} got {other:?}")),
                    Err(error) => Err(format!("client {index} call: {error}")),
                };
                let _ = report.send(outcome);
                all_answered.wait();
                drop(client);
            });
        }
        drop(report);

        for _ in 0..CLIENTS {
            match results.recv_timeout(std::time::Duration::from_secs(10)) {
                Ok(Ok(())) => {}
                Ok(Err(message)) => panic!("{message}"),
                Err(_) => panic!(
                    "clients did not all get replies within 10s while connected at the same time; \
                     the server is not serving connections concurrently"
                ),
            }
        }

        // `serve()` loops until the listener fails, so the worker is left
        // detached; it ends with the test process.
        drop(worker);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }
}
