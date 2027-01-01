//! The signed `cap_token` of a task (ST-CAP.1, `DESIGN.md` ADR-16).
//!
//! ```text
//! v1.<caps.token.v1 as JSON, in hex>.<Ed25519 signature, in hex>
//! ```
//!
//! It says which task may do what until when, and it is bound to the control group of
//! that task. So it is worth nothing in the hands of another task. It is no secret that
//! opens something on its own: [`crate::broker`] also asks the kernel who holds it.
//!
//! The signature is over the exact bytes that were sent, and nothing in them is looked at
//! before it was checked. Hex has one spelling only, so a token cannot be written in two
//! ways.

use ed25519_dalek::{Signature, Signer, SigningKey, SECRET_KEY_LENGTH};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::fs::OFlags;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The value of `schema` in a token.
pub const SCHEMA: &str = "caps.token.v1";

/// The longest token. Linux takes at most 128 KiB for one environment variable.
pub const MAX_TOKEN: usize = 64 * 1024;

const VERSION: &str = "v1";

/// In front of what is signed, so that a signature of this key cannot be used for
/// anything but a token.
const CONTEXT: &[u8] = b"okham caps.token.v1\n";

/// What a token says.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    /// The task it belongs to.
    pub task_id: TaskId,
    /// The inode of the slice of the task. A later slice of the same name has another one.
    pub cgroup_inode: u64,
    /// When it was made, in seconds since 1970.
    pub issued_at: u64,
    /// From then on it is worth nothing.
    pub expires_at: u64,
    /// What the task may do, see [`crate::manifest::Manifest::capabilities`].
    pub capabilities: Json,
}

fn invalid() -> ErrorEnvelope {
    // Not what is wrong with it. Whoever made it up need not know.
    ErrorEnvelope::new(
        "CAP_TOKEN_INVALID",
        Category::Security,
        "This is not a token of this capsd.",
        "A task finds its token in OKHAM_CAP_TOKEN.",
    )
    .exit(126)
}

impl Grant {
    fn to_json(&self) -> Json {
        json_object([
            ("schema", SCHEMA.into()),
            ("task_id", self.task_id.as_str().into()),
            ("cgroup_inode", self.cgroup_inode.into()),
            ("issued_at", self.issued_at.into()),
            ("expires_at", self.expires_at.into()),
            ("capabilities", self.capabilities.clone()),
        ])
    }

    fn from_json(json: &Json) -> Option<Self> {
        let number = |key: &str| match json.get(key)? {
            Json::Integer(number) => u64::try_from(*number).ok(),
            _ => None,
        };
        if json.get("schema")?.as_str()? != SCHEMA {
            return None;
        }
        Some(Self {
            task_id: TaskId::parse_canonical(json.get("task_id")?.as_str()?).ok()?,
            cgroup_inode: number("cgroup_inode")?,
            issued_at: number("issued_at")?,
            expires_at: number("expires_at")?,
            capabilities: json.get("capabilities")?.clone(),
        })
    }
}

/// What signs the tokens and checks them. It is cleared from memory in the end.
pub struct Key(SigningKey);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    /// A new one.
    ///
    /// # Errors
    ///
    /// Fails when the system gives no random numbers. There is nothing to use instead.
    pub fn generate() -> io::Result<Self> {
        let mut secret = [0; SECRET_KEY_LENGTH];
        File::open("/dev/urandom")?.read_exact(&mut secret)?;
        Ok(Self(SigningKey::from_bytes(&secret)))
    }

    /// The one in `file`, or a new one that is put there.
    ///
    /// # Errors
    ///
    /// Fails when the file is anything but a key that only this user can read or change.
    pub fn open(file: &Path) -> io::Result<Self> {
        match read(file) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let key = Self::generate()?;
                // Under another name first: half a key would be one that is not accepted.
                let new = file.with_extension("new");
                match std::fs::remove_file(&new) {
                    Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
                    _ => {}
                }
                let mut options = OpenOptions::new();
                let mut to = options
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&new)?;
                to.write_all(key.0.as_bytes())?;
                std::fs::rename(&new, file)?;
                Ok(key)
            }
            read => read,
        }
    }

    /// Make a token.
    ///
    /// # Errors
    ///
    /// Fails when the permissions are too many to fit in.
    pub fn sign(&self, grant: &Grant) -> Result<String, ErrorEnvelope> {
        let body = to_json_string(&grant.to_json());
        let signature = self.0.sign(&message(body.as_bytes())).to_bytes();
        let token = format!("{VERSION}.{}.{}", hex(body.as_bytes()), hex(&signature));
        if token.len() > MAX_TOKEN {
            return Err(ErrorEnvelope::new(
                "CAP_MANIFEST_INVALID",
                Category::Validation,
                "The manifest names too many files, hosts and programs for a token.",
                "Name a directory instead of many files in it.",
            )
            .exit(2));
        }
        Ok(token)
    }

    /// What a token says, if it is from this key and still good at `now`.
    ///
    /// # Errors
    ///
    /// Fails for everything else.
    pub fn verify(&self, token: &str, now: u64) -> Result<Grant, ErrorEnvelope> {
        let grant = self.read(token).ok_or_else(invalid)?;
        if now >= grant.expires_at {
            return Err(ErrorEnvelope::new(
                "CAP_TOKEN_EXPIRED",
                Category::Permission,
                "The time of this token is over.",
                "Start a new task. More time comes from wall_time_s and expires_at in its \
                 manifest.",
            )
            .exit(126));
        }
        Ok(grant)
    }

    fn read(&self, token: &str) -> Option<Grant> {
        if token.len() > MAX_TOKEN {
            return None;
        }
        let (body, signature) = token
            .strip_prefix(VERSION)?
            .strip_prefix('.')?
            .split_once('.')?;
        let (body, signature) = (unhex(body)?, unhex(signature)?);
        let signature = Signature::from_slice(&signature).ok()?;
        let key = self.0.verifying_key();
        key.verify_strict(&message(&body), &signature).ok()?;
        let body = String::from_utf8(body).ok()?;
        Grant::from_json(&parse_json(&body).ok()?)
    }
}

/// A file of this user that nobody else has any right to in `forbidden`.
fn private(file: &Path, forbidden: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    // Neither through a link nor waiting for the other end of a pipe.
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let flags = i32::try_from(flags.bits()).unwrap_or_default();
    let from = options.read(true).custom_flags(flags).open(file)?;
    let about = from.metadata()?;
    let own = about.uid() == rustix::process::geteuid().as_raw();
    if !about.is_file() || !own || about.mode() & forbidden != 0 {
        let what = if forbidden == 0o077 { "read" } else { "change" };
        let why = format!("not a file that only its owner can {what}");
        return Err(io::Error::new(ErrorKind::InvalidData, why));
    }
    Ok(from)
}

/// The text of a short file like that.
pub(crate) fn private_text(file: &Path, forbidden: u32) -> io::Result<String> {
    let mut text = String::new();
    private(file, forbidden)?
        .take(4096)
        .read_to_string(&mut text)?;
    Ok(text)
}

fn read(file: &Path) -> io::Result<Key> {
    let mut from = private(file, 0o077)?;
    if from.metadata()?.len() != SECRET_KEY_LENGTH as u64 {
        return Err(io::Error::new(ErrorKind::InvalidData, "not a key"));
    }
    let mut secret = [0; SECRET_KEY_LENGTH];
    from.read_exact(&mut secret)?;
    Ok(Key(SigningKey::from_bytes(&secret)))
}

fn message(body: &[u8]) -> Vec<u8> {
    [CONTEXT, body].concat()
}

const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    digits
        .map(|digit| DIGITS[usize::from(digit)] as char)
        .collect()
}

/// The inverse of [`hex`]. Accepts exactly what that produces.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    if text.len() % 2 != 0 {
        return None;
    }
    let pairs = text.as_bytes().chunks_exact(2);
    pairs
        .map(|pair| Some((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}
