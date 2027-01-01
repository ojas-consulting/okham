//! One way to write a record down, so that the same record always has the same hash
//! (ST-AUD.1).
//!
//! The fields are in order, there are no blanks, and what could control or fool a terminal is
//! escaped. A line of the log is exactly this form, so a change of any byte of it shows.

use okham_core::ipc::{to_json_string, Json};
use sha2::{Digest, Sha256};

/// What a hash does not cover: itself, and the signature of it.
const NOT_HASHED: [&str; 2] = ["record_hash", "sig_ed25519"];

/// What a signature is for. A key that signs something else for somebody makes no record.
const SIGNED: &[u8] = b"okham.audit.record.v1\0";

/// Whether a character can control a terminal, or turn or hide text.
pub(crate) fn is_unsafe(character: char) -> bool {
    character.is_control()
        || matches!(character,
            '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}')
}

/// The canonical form of `json`: fields in the order of their bytes, no blanks, UTF-8.
pub fn canonical(json: &Json) -> String {
    let mut out = String::new();
    write(&mut out, json);
    out
}

fn write(out: &mut String, json: &Json) {
    match json {
        Json::Object(fields) => {
            let mut fields: Vec<_> = fields.iter().collect();
            fields.sort_by(|one, other| one.0.cmp(&other.0));
            out.push('{');
            for (index, (key, value)) in fields.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_text(out, key);
                out.push(':');
                write(out, value);
            }
            out.push('}');
        }
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write(out, item);
            }
            out.push(']');
        }
        Json::String(text) => write_text(out, text),
        plain => out.push_str(&to_json_string(plain)),
    }
}

fn write_text(out: &mut String, text: &str) {
    // The short escapes (\n, \") are those of everybody else.
    for character in to_json_string(&text.into()).chars() {
        if is_unsafe(character) {
            for unit in character.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(character);
        }
    }
}

/// The SHA-256 of a record without its hash and its signature, in hexadecimal.
pub fn record_hash(record: &Json) -> String {
    let text = match record {
        Json::Object(fields) => {
            let hashed = |field: &&(String, Json)| !NOT_HASHED.contains(&field.0.as_str());
            canonical(&Json::Object(
                fields.iter().filter(hashed).cloned().collect(),
            ))
        }
        other => canonical(other),
    };
    hex(&Sha256::digest(text))
}

/// What is signed for a record with this hash.
pub fn signed_bytes(record_hash: &str) -> Vec<u8> {
    [SIGNED, record_hash.as_bytes()].concat()
}

/// Bytes in hexadecimal, in small letters.
pub fn hex(bytes: &[u8]) -> String {
    let digit = |digit: u8| char::from(b"0123456789abcdef"[usize::from(digit)]);
    let digits = bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    digits.map(digit).collect()
}

/// The bytes that `text` stands for, if it is `N` bytes in small hexadecimal letters.
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let text = text.as_bytes();
    if text.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(text.chunks_exact(2)) {
        *byte = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Some(bytes)
}
