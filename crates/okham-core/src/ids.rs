//! Canonical prefixed identifier generators, parsers, and serializers.
//!
//! Story: **ST-CORE.2** — "Implement canonical prefixed ID generators and
//! parsers" (`TRD.md`: `FR-CORE-002`).
//!
//! # What this module provides
//!
//! * One [`IdKind`] table covering all twelve canonical entity prefixes from
//!   DESIGN.md §2.4.2 (`t-`, `p-`, `s-`, `objstore://q/`, `snap-`, `clone-`,
//!   `ctx-`, `kvl-`, `gr-`, `ev-`, `au-`).
//! * A typed [`EntityId`] wrapper plus one marker type and one alias per
//!   entity (`TaskId`, `PlanId`, `StepId`, `ObjectHandleId`, `SnapshotId`,
//!   `CloneId`, `ContextBundleId`, `KvLeaseId`, `GrantId`, `EventId`,
//!   `AuditRecordId`), so a `PlanId` can never be passed where a `TaskId` is
//!   expected.
//! * Constructors: [`EntityId::generate`] (ULID-backed), [`EntityId::from_body`],
//!   and [`EntityId::from_slug`] (slug compatibility for `p-`/`s-`).
//! * Parsers: [`EntityId::parse`] and [`EntityId::parse_canonical`], both
//!   returning typed [`IdError`] values for empty, wrong-prefix, missing-prefix,
//!   and malformed-body input.
//! * Serializers: [`fmt::Display`] and [`FromStr`] for the canonical text form,
//!   and [`JsonEncodable`] / [`JsonDecodable`] for the JSON form.
//! * Bridging traits: `TryFrom<String>`, `TryFrom<&str>`, `AsRef<str>`, and
//!   `Borrow<str>`, so canonical text can be parsed fallibly, borrowed as a
//!   `&str`, and used as a `HashMap`/`BTreeMap` key that is looked up by `&str`.
//!
//! # Why there is no `serde` dependency
//!
//! ST-CORE.1 deliberately keeps this workspace dependency-free so a clean
//! `cargo build` / `cargo test` works on stock Debian stable. Neither DESIGN.md
//! nor TRD.md mandates a particular serde version, so this module hand-rolls
//! the two pieces serde would otherwise provide:
//!
//! * ULID minting is implemented inline on top of `std` (Crockford base32,
//!   48-bit millisecond timestamp, 80-bit monotonic randomness).
//! * JSON (de)serialization is exposed through [`JsonEncodable`] and
//!   [`JsonDecodable`], which emit and accept exactly the JSON string literal
//!   that `serde_json` would produce for the same value.
//!
//! # Bridging into serde
//!
//! Plane crates that already depend on serde should annotate the field with
//! `#[serde(try_from = "String", into = "String")]`. That compiles today because
//! `EntityId<K>` implements `TryFrom<String>` (fallible, typed [`IdError`]),
//! `TryFrom<&str>`, and `From<EntityId<K>> for String`.
//!
//! Two patterns that look equivalent do **not** work and must not be used:
//!
//! * `#[serde(transparent)]` requires `serde::Serialize` and
//!   `serde::Deserialize` on `EntityId<K>` itself, which this dependency-free
//!   crate deliberately does not provide.
//! * `#[serde(from = "String")]` requires an *infallible* `From<String>`, which
//!   would silently accept malformed identifiers instead of reporting
//!   [`IdError`]. Use `try_from` so bad input stays a typed error.
//!
//! # Ordering guarantee
//!
//! ULID-backed identifiers are minted from a process-wide generator that keeps
//! the timestamp monotonic and increments the 80-bit random component within a
//! millisecond. Consequently, identifiers generated sequentially compare
//! lexicographically in generation order (see the `ulid_*` unit tests).
//!
//! # Case normalization
//!
//! Crockford base32 is case-insensitive, so a ULID body may arrive in any case.
//! Every ULID-backed identifier is therefore stored in its canonical uppercase
//! form, which keeps `Eq`, `Hash`, and lexicographic `Ord` consistent no matter
//! how the identifier was spelled on input. Hexadecimal handle bodies are
//! normalized to lowercase for the same reason. Slug bodies (`p-`, `s-`) are
//! always lowercase and are stored verbatim.
//!
//! # Layout policy
//!
//! Nothing here touches `/bin` or `/usr/bin`. This module is pure in-memory
//! string and ULID logic; the only filesystem access is a read of
//! `/dev/urandom` for entropy, with a `std`-only fallback.

use std::borrow::Borrow;
use std::collections::hash_map::DefaultHasher;
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Crockford base32 alphabet used by ULID.
///
/// `I`, `L`, `O`, and `U` are deliberately excluded so that visually ambiguous
/// characters can never appear in a canonical identifier.
const CROCKFORD: [u8; 32] = *b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Lowercase hex digits used when minting `objstore://q/` handle bodies.
const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

/// Length of the textual (base32) form of a ULID.
pub const ULID_LEN: usize = 26;

/// Number of base32 characters reserved for the 48-bit timestamp component.
const ULID_TS_CHARS: usize = 10;

/// Number of base32 characters reserved for the 80-bit randomness component.
const ULID_RAND_CHARS: usize = 16;

/// Largest representable 48-bit Unix millisecond timestamp (year 10889).
///
/// A ULID timestamp is 48 bits wide, so the generator must never let the
/// millisecond counter grow past this ceiling.
const MAX_TIMESTAMP_MS: u64 = (1 << 48) - 1;

/// Largest Crockford base32 value that fits the 48-bit ULID timestamp.
///
/// The timestamp occupies ten base32 characters (50 bits) but only 48 bits are
/// meaningful, so the leading character must decode to `0..=7`.
const MAX_TIMESTAMP_LEADING_VALUE: u8 = 0b111;

/// Canonical minimum length of an `objstore://q/` handle body.
///
/// DESIGN.md and SPEC.md §8 describe handles as `objstore://q/<hex8+>`; every
/// handle minted by [`EntityId::generate`] therefore uses
/// [`GENERATED_HEX_LEN`] characters, and [`EntityId::parse_canonical`] refuses
/// anything shorter than this floor.
pub const CANONICAL_MIN_HEX_LEN: usize = 8;

/// Maximum length of an `objstore://q/` handle body.
///
/// Handles travel inside `1 MiB` NDJSON control frames (ST-CORE.5), so an
/// unbounded hex body would let a single frame carry an arbitrarily large
/// allocation. [`EntityId::parse`], [`EntityId::parse_canonical`], and
/// [`EntityId::from_body`] all reject longer bodies with
/// [`BodyError::TooLong`].
pub const MAX_HEX_LEN: usize = 128;

/// Length of the hex body minted by [`EntityId::generate`] for
/// [`IdKind::ObjectHandle`].
pub const GENERATED_HEX_LEN: usize = 16;

/// Maximum length of a slug body accepted for `p-` and `s-` identifiers.
pub const SLUG_MAX_LEN: usize = 64;

/// Maximum number of characters echoed back inside [`IdError::MissingPrefix`].
const ERROR_ECHO_MAX: usize = 64;

// ---------------------------------------------------------------------------
// Kind table
// ---------------------------------------------------------------------------

/// The twelve canonical entity kinds from DESIGN.md §2.4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKind {
    /// Agent task — `t-<ULID>`.
    Task,
    /// Plan — `p-<slug|ULID>`.
    Plan,
    /// Plan step — `s-<idx|slug>`.
    Step,
    /// Object-store handle — `objstore://q/<hex8+>`.
    ObjectHandle,
    /// Snapshot — `snap-<ULID>`.
    Snapshot,
    /// Disposable clone — `clone-<ULID>`.
    Clone,
    /// Context bundle — `ctx-<ULID>`.
    ContextBundle,
    /// KV-cache lease — `kvl-<ULID>`.
    KvLease,
    /// Something that is remembered — `mem-<ULID>`.
    Memory,
    /// Human grant — `gr-<ULID>`.
    Grant,
    /// Event — `ev-<ULID>`.
    Event,
    /// Audit record — `au-<ULID>`.
    AuditRecord,
}

impl IdKind {
    /// Every kind, in DESIGN.md §2.4.2 table order.
    pub const ALL: [IdKind; 12] = [
        IdKind::Task,
        IdKind::Plan,
        IdKind::Step,
        IdKind::ObjectHandle,
        IdKind::Snapshot,
        IdKind::Clone,
        IdKind::ContextBundle,
        IdKind::KvLease,
        IdKind::Memory,
        IdKind::Grant,
        IdKind::Event,
        IdKind::AuditRecord,
    ];

    /// The canonical prefix that must start every identifier of this kind.
    pub const fn prefix(self) -> &'static str {
        match self {
            IdKind::Task => "t-",
            IdKind::Plan => "p-",
            IdKind::Step => "s-",
            IdKind::ObjectHandle => "objstore://q/",
            IdKind::Snapshot => "snap-",
            IdKind::Clone => "clone-",
            IdKind::ContextBundle => "ctx-",
            IdKind::KvLease => "kvl-",
            IdKind::Memory => "mem-",
            IdKind::Grant => "gr-",
            IdKind::Event => "ev-",
            IdKind::AuditRecord => "au-",
        }
    }

    /// Stable snake_case name used in errors, logs, and JSON payloads.
    pub const fn name(self) -> &'static str {
        match self {
            IdKind::Task => "task",
            IdKind::Plan => "plan",
            IdKind::Step => "step",
            IdKind::ObjectHandle => "object_handle",
            IdKind::Snapshot => "snapshot",
            IdKind::Clone => "clone",
            IdKind::ContextBundle => "context_bundle",
            IdKind::KvLease => "kv_lease",
            IdKind::Memory => "memory",
            IdKind::Grant => "grant",
            IdKind::Event => "event",
            IdKind::AuditRecord => "audit_record",
        }
    }

    /// Whether slug bodies are accepted (`p-` and `s-` only).
    pub const fn slug_accepted(self) -> bool {
        matches!(self, IdKind::Plan | IdKind::Step)
    }

    /// Whether a 26-character Crockford base32 ULID body is accepted.
    pub const fn ulid_accepted(self) -> bool {
        !matches!(self, IdKind::ObjectHandle)
    }

    /// Whether hexadecimal is the *only* accepted body shape.
    pub const fn hex_only(self) -> bool {
        matches!(self, IdKind::ObjectHandle)
    }

    /// Minimum accepted hex body length for the lenient parser.
    ///
    /// SPEC.md §8 sketches handles such as `objstore://q/9f3a` (four hex
    /// characters), so the lenient parser accepts four characters while
    /// [`CANONICAL_MIN_HEX_LEN`] remains the floor for canonical minting and
    /// for [`EntityId::parse_canonical`].
    pub const fn min_hex_len(self) -> usize {
        if self.hex_only() {
            4
        } else {
            0
        }
    }
}

impl fmt::Display for IdKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (`{}`)", self.name(), self.prefix())
    }
}

// ---------------------------------------------------------------------------
// Typed markers and aliases
// ---------------------------------------------------------------------------

/// Marker trait binding a zero-sized type to one [`IdKind`].
///
/// Implementors are the twelve marker structs in this module; users normally
/// work with the [`EntityId`] aliases instead.
pub trait IdKindMarker {
    /// The kind this marker represents.
    const KIND: IdKind;
}

/// Marker for [`IdKind::Task`] (`t-`).
pub struct Task;

/// Marker for [`IdKind::Plan`] (`p-`).
pub struct Plan;

/// Marker for [`IdKind::Step`] (`s-`).
pub struct Step;

/// Marker for [`IdKind::ObjectHandle`] (`objstore://q/`).
pub struct ObjectHandle;

/// Marker for [`IdKind::Snapshot`] (`snap-`).
pub struct Snapshot;

/// Marker for [`IdKind::Clone`] (`clone-`).
///
/// Named `CloneEntity` rather than `Clone` so that it can never shadow
/// `core::clone::Clone` inside this module.
pub struct CloneEntity;

/// Marker for [`IdKind::ContextBundle`] (`ctx-`).
pub struct ContextBundle;

/// Marker for [`IdKind::KvLease`] (`kvl-`).
pub struct KvLease;

/// Marker for [`IdKind::Memory`] (`mem-`).
pub struct Memory;

/// Marker for [`IdKind::Grant`] (`gr-`).
pub struct Grant;

/// Marker for [`IdKind::Event`] (`ev-`).
pub struct Event;

/// Marker for [`IdKind::AuditRecord`] (`au-`).
pub struct AuditRecord;

impl IdKindMarker for Task {
    const KIND: IdKind = IdKind::Task;
}

impl IdKindMarker for Plan {
    const KIND: IdKind = IdKind::Plan;
}

impl IdKindMarker for Step {
    const KIND: IdKind = IdKind::Step;
}

impl IdKindMarker for ObjectHandle {
    const KIND: IdKind = IdKind::ObjectHandle;
}

impl IdKindMarker for Snapshot {
    const KIND: IdKind = IdKind::Snapshot;
}

impl IdKindMarker for CloneEntity {
    const KIND: IdKind = IdKind::Clone;
}

impl IdKindMarker for ContextBundle {
    const KIND: IdKind = IdKind::ContextBundle;
}

impl IdKindMarker for KvLease {
    const KIND: IdKind = IdKind::KvLease;
}

impl IdKindMarker for Memory {
    const KIND: IdKind = IdKind::Memory;
}

impl IdKindMarker for Grant {
    const KIND: IdKind = IdKind::Grant;
}

impl IdKindMarker for Event {
    const KIND: IdKind = IdKind::Event;
}

impl IdKindMarker for AuditRecord {
    const KIND: IdKind = IdKind::AuditRecord;
}

/// Task identifier — `t-<ULID>`.
pub type TaskId = EntityId<Task>;

/// Plan identifier — `p-<slug|ULID>`.
pub type PlanId = EntityId<Plan>;

/// Plan step identifier — `s-<idx|slug>`.
pub type StepId = EntityId<Step>;

/// Object-store handle — `objstore://q/<hex8+>`.
pub type ObjectHandleId = EntityId<ObjectHandle>;

/// Snapshot identifier — `snap-<ULID>`.
pub type SnapshotId = EntityId<Snapshot>;

/// Disposable clone identifier — `clone-<ULID>`.
pub type CloneId = EntityId<CloneEntity>;

/// Context bundle identifier — `ctx-<ULID>`.
pub type ContextBundleId = EntityId<ContextBundle>;

/// KV-cache lease identifier — `kvl-<ULID>`.
pub type KvLeaseId = EntityId<KvLease>;

/// Identifier of something that is remembered — `mem-<ULID>`.
pub type MemoryId = EntityId<Memory>;

/// Human grant identifier — `gr-<ULID>`.
pub type GrantId = EntityId<Grant>;

/// Event identifier — `ev-<ULID>`.
pub type EventId = EntityId<Event>;

/// Audit record identifier — `au-<ULID>`.
pub type AuditRecordId = EntityId<AuditRecord>;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a canonical identifier *body* was rejected.
///
/// Every length and position reported here is counted in **characters**, not
/// UTF-8 bytes, so multi-byte input never produces a misleading offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// The body was empty.
    Empty,
    /// The body is shorter than the minimum accepted length.
    TooShort {
        /// Minimum accepted length in characters.
        min: usize,
        /// Actual length in characters.
        got: usize,
    },
    /// The body is longer than the maximum accepted length.
    TooLong {
        /// Maximum accepted length in characters.
        max: usize,
        /// Actual length in characters.
        got: usize,
    },
    /// The body contains a character outside the allowed set.
    InvalidCharacter {
        /// Zero-based character position inside the body.
        index: usize,
        /// The offending character.
        ch: char,
    },
    /// The leading base32 character overflows the 48-bit ULID timestamp.
    TimestampOverflow {
        /// The offending leading character.
        ch: char,
        /// Its decoded five-bit Crockford value (must be `<= 7`).
        value: u8,
    },
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyError::Empty => write!(f, "body is empty"),
            BodyError::TooShort { min, got } => {
                write!(
                    f,
                    "body is too short: expected at least {min} characters, got {got}"
                )
            }
            BodyError::TooLong { max, got } => {
                write!(
                    f,
                    "body is too long: expected at most {max} characters, got {got}"
                )
            }
            BodyError::InvalidCharacter { index, ch } => {
                write!(f, "invalid character `{ch}` at body position {index}")
            }
            BodyError::TimestampOverflow { ch, value } => write!(
                f,
                "ULID timestamp overflow: leading character `{ch}` decodes to {value}, \
                 which exceeds the 48-bit timestamp range (maximum 7)"
            ),
        }
    }
}

/// Why a canonical identifier string was rejected.
///
/// Every failure mode required by ST-CORE.2 has a dedicated variant: empty
/// input, a missing prefix, a *wrong* (but known) prefix, slug bodies requested
/// for a kind that does not support them, malformed bodies, malformed bare
/// ULIDs, and input that is not a JSON string literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// The input was empty or whitespace-only.
    Empty,
    /// The input did not carry the required canonical prefix.
    MissingPrefix {
        /// Kind that was expected.
        expected: IdKind,
        /// The supplied input, truncated for readability.
        got: String,
    },
    /// The input carried a *different* known canonical prefix.
    WrongPrefix {
        /// Kind that was expected.
        expected: IdKind,
        /// Kind that the input actually carried.
        found: IdKind,
    },
    /// A slug body was requested for a kind that only accepts ULID or hex bodies.
    SlugNotSupported {
        /// Kind that was asked for.
        kind: IdKind,
    },
    /// The prefix matched but the body was malformed.
    InvalidBody {
        /// Kind whose body was validated.
        kind: IdKind,
        /// Why the body was rejected.
        reason: BodyError,
    },
    /// A bare ULID (without any entity prefix) was malformed.
    InvalidUlid {
        /// Why the ULID was rejected.
        reason: BodyError,
    },
    /// The input was not a JSON string literal.
    NotAJsonString,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::Empty => write!(f, "identifier is empty"),
            IdError::MissingPrefix { expected, got } => {
                write!(f, "expected a {expected} identifier, got `{got}`")
            }
            IdError::WrongPrefix { expected, found } => {
                write!(
                    f,
                    "expected a {expected} identifier but found a {found} identifier"
                )
            }
            IdError::SlugNotSupported { kind } => {
                write!(f, "slug bodies are not supported for {kind} identifiers")
            }
            IdError::InvalidBody { kind, reason } => {
                write!(f, "invalid {kind} identifier body: {reason}")
            }
            IdError::InvalidUlid { reason } => write!(f, "invalid ULID: {reason}"),
            IdError::NotAJsonString => write!(f, "expected a JSON string literal"),
        }
    }
}

impl Error for IdError {}

fn invalid_body(kind: IdKind, reason: BodyError) -> IdError {
    IdError::InvalidBody { kind, reason }
}

fn echo(input: &str) -> String {
    if input.chars().count() <= ERROR_ECHO_MAX {
        return input.to_string();
    }
    let head: String = input.chars().take(ERROR_ECHO_MAX).collect();
    format!("{head}…")
}

// ---------------------------------------------------------------------------
// EntityId
// ---------------------------------------------------------------------------

/// A canonical prefixed identifier.
///
/// `EntityId` is generic over a zero-sized [`IdKindMarker`] so that each of the
/// twelve entity kinds is a distinct Rust type. The canonical text form is
/// stored verbatim, which guarantees that `parse(x).to_string() == x` for every
/// accepted input.
///
/// # Examples
///
/// ```
/// use okham_core::ids::{IdError, IdKind, PlanId, TaskId};
///
/// let task = TaskId::generate();
/// assert!(task.to_string().starts_with("t-"));
///
/// let plan = PlanId::from_slug("123").expect("slug is valid");
/// assert_eq!(plan.to_string(), "p-123");
///
/// let err = TaskId::parse("p-123").expect_err("wrong prefix must fail");
/// assert_eq!(
///     err,
///     IdError::WrongPrefix {
///         expected: IdKind::Task,
///         found: IdKind::Plan,
///     }
/// );
/// ```
pub struct EntityId<K: IdKindMarker> {
    kind: PhantomData<K>,
    text: String,
}

impl<K: IdKindMarker> EntityId<K> {
    /// The kind this identifier belongs to.
    pub fn kind(&self) -> IdKind {
        K::KIND
    }

    /// The canonical prefix, e.g. `t-` or `objstore://q/`.
    pub fn prefix(&self) -> &'static str {
        K::KIND.prefix()
    }

    /// Render the canonical text form of `body`.
    ///
    /// Hex bodies (`objstore://q/`) are lowercased and ULID bodies are
    /// uppercased so that `Eq`, `Hash`, and `Ord` agree across input cases.
    /// Slug bodies (`p-`, `s-`) are always lowercase and are kept verbatim.
    fn canonical_text(body: &str) -> String {
        let kind = K::KIND;
        if kind.hex_only() {
            format!("{}{}", kind.prefix(), body.to_ascii_lowercase())
        } else if kind.slug_accepted() {
            // `p-`/`s-` bodies may be slugs, which are always lowercase; only
            // canonical uppercase ULID bodies reach this branch, and they are
            // already in canonical form.
            format!("{}{}", kind.prefix(), body)
        } else {
            // Every remaining kind is ULID-backed, so normalize to the
            // canonical uppercase form regardless of the input case.
            format!("{}{}", kind.prefix(), body.to_ascii_uppercase())
        }
    }

    /// Mint a brand-new identifier.
    ///
    /// ULID-backed kinds receive a fresh 26-character Crockford base32 ULID;
    /// [`IdKind::ObjectHandle`] receives a [`GENERATED_HEX_LEN`]-character
    /// lowercase hex body.
    pub fn generate() -> Self {
        let body = if K::KIND.hex_only() {
            generate_hex_body()
        } else {
            Ulid::generate().to_base32()
        };
        Self {
            kind: PhantomData,
            text: Self::canonical_text(&body),
        }
    }

    /// Build an identifier from an already-known body (without the prefix).
    ///
    /// The body is validated against the kind's rules using the lenient floor.
    pub fn from_body(body: &str) -> Result<Self, IdError> {
        validate_body(K::KIND, body, false)?;
        Ok(Self {
            kind: PhantomData,
            text: Self::canonical_text(body),
        })
    }

    /// Build an identifier from a slug body.
    ///
    /// Only [`IdKind::Plan`] and [`IdKind::Step`] accept slugs; every other kind
    /// returns [`IdError::SlugNotSupported`].
    pub fn from_slug(slug: &str) -> Result<Self, IdError> {
        if !K::KIND.slug_accepted() {
            return Err(IdError::SlugNotSupported { kind: K::KIND });
        }
        validate_slug(slug).map_err(|reason| invalid_body(K::KIND, reason))?;
        Ok(Self {
            kind: PhantomData,
            text: format!("{}{}", K::KIND.prefix(), slug),
        })
    }

    /// Parse a canonical identifier string.
    ///
    /// Accepts the SPEC.md §8 sketch forms (for example `objstore://q/9f3a`)
    /// in addition to fully canonical ones. Hex bodies are normalized to
    /// lowercase and ULID bodies to uppercase, so `objstore://q/9F3A1B2C` and
    /// `objstore://q/9f3a1b2c` — as well as `t-01arz…` and `t-01ARZ…` —
    /// compare, hash, and sort equal.
    pub fn parse(canonical: &str) -> Result<Self, IdError> {
        Self::parse_with(canonical, false)
    }

    /// Parse a canonical identifier string, enforcing canonical floors.
    ///
    /// Identical to [`EntityId::parse`] except that hex bodies must be at least
    /// [`CANONICAL_MIN_HEX_LEN`] characters long.
    pub fn parse_canonical(canonical: &str) -> Result<Self, IdError> {
        Self::parse_with(canonical, true)
    }

    fn parse_with(canonical: &str, strict: bool) -> Result<Self, IdError> {
        if canonical.trim().is_empty() {
            return Err(IdError::Empty);
        }

        let prefix = K::KIND.prefix();
        if let Some(body) = canonical.strip_prefix(prefix) {
            validate_body(K::KIND, body, strict)?;
            return Ok(Self {
                kind: PhantomData,
                text: Self::canonical_text(body),
            });
        }

        for kind in IdKind::ALL {
            if canonical.starts_with(kind.prefix()) {
                return Err(IdError::WrongPrefix {
                    expected: K::KIND,
                    found: kind,
                });
            }
        }

        Err(IdError::MissingPrefix {
            expected: K::KIND,
            got: echo(canonical),
        })
    }

    /// The full canonical text, including the prefix.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The body without the canonical prefix.
    pub fn body(&self) -> &str {
        self.text
            .strip_prefix(K::KIND.prefix())
            .unwrap_or(&self.text)
    }

    /// Whether the body is a canonical 26-character Crockford base32 ULID.
    pub fn is_ulid(&self) -> bool {
        looks_like_ulid(self.body())
    }

    /// Whether the body is a slug (only possible for `p-` and `s-`).
    pub fn is_slug(&self) -> bool {
        K::KIND.slug_accepted() && !self.is_ulid() && validate_slug(self.body()).is_ok()
    }

    /// Whether the body is hexadecimal (only possible for `objstore://q/`).
    pub fn is_hex(&self) -> bool {
        K::KIND.hex_only() && self.body().chars().all(|ch| ch.is_ascii_hexdigit())
    }
}

impl<K: IdKindMarker> fmt::Display for EntityId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl<K: IdKindMarker> FromStr for EntityId<K> {
    type Err = IdError;

    fn from_str(canonical: &str) -> Result<Self, Self::Err> {
        Self::parse(canonical)
    }
}

impl<K: IdKindMarker> From<EntityId<K>> for String {
    fn from(value: EntityId<K>) -> Self {
        value.text
    }
}

impl<K: IdKindMarker> TryFrom<String> for EntityId<K> {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl<K: IdKindMarker> TryFrom<&str> for EntityId<K> {
    type Error = IdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<K: IdKindMarker> AsRef<str> for EntityId<K> {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// Borrowing the canonical text as a `&str`.
///
/// This keeps `HashMap<TaskId, V>::get("t-…")` and
/// `BTreeMap<TaskId, V>::get("t-…")` working, because the [`Hash`] and [`Eq`]
/// impls above hash and compare exactly the same bytes as `str`.
impl<K: IdKindMarker> Borrow<str> for EntityId<K> {
    fn borrow(&self) -> &str {
        &self.text
    }
}

impl<K: IdKindMarker> fmt::Debug for EntityId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntityId")
            .field("kind", &self.kind)
            .field("text", &self.text)
            .finish()
    }
}

impl<K: IdKindMarker> Clone for EntityId<K> {
    fn clone(&self) -> Self {
        Self {
            kind: PhantomData,
            text: self.text.clone(),
        }
    }
}

impl<K: IdKindMarker> PartialEq for EntityId<K> {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl<K: IdKindMarker> Eq for EntityId<K> {}

impl<K: IdKindMarker> Hash for EntityId<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}

impl<K: IdKindMarker> PartialOrd for EntityId<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: IdKindMarker> Ord for EntityId<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.text.cmp(&other.text)
    }
}

// ---------------------------------------------------------------------------
// JSON (de)serialization — dependency-free serde analogue
// ---------------------------------------------------------------------------

/// Dependency-free analogue of `serde::Serialize` for canonical identifiers.
///
/// Implementations emit exactly the JSON string literal that `serde_json`
/// would produce for the same value, so no encoding decision is lost when a
/// plane crate later bridges these types into a serde-derived struct.
pub trait JsonEncodable {
    /// Render this value as a JSON string literal.
    fn to_json(&self) -> String;
}

/// Dependency-free analogue of `serde::Deserialize` for canonical identifiers.
///
/// Accepts exactly one JSON string literal, tolerating surrounding JSON
/// whitespace and resolving `\/` and `\uXXXX` escapes (including surrogate
/// pairs). Anything else — `null`, bare numbers, unquoted text, trailing
/// garbage after the closing quote, raw control characters, unsupported
/// escapes, or unpaired surrogates — is rejected with
/// [`IdError::NotAJsonString`].
pub trait JsonDecodable: Sized {
    /// Parse a JSON string literal into this value.
    fn from_json(input: &str) -> Result<Self, IdError>;
}

/// JSON whitespace: space, tab, line feed, carriage return.
fn is_json_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Decode four hexadecimal digits of a `\uXXXX` escape.
fn decode_hex4(rest: &[u8]) -> Option<u32> {
    if rest.len() < 4 {
        return None;
    }
    let mut value = 0u32;
    for &byte in &rest[..4] {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

/// Decode one `\uXXXX` escape, resolving surrogate pairs.
///
/// `rest` is the byte slice immediately after the `u`. Returns the decoded
/// character and the number of bytes consumed from `rest` (`4` for a BMP escape,
/// `10` for a surrogate pair). A lone surrogate, a malformed hex group, or a
/// high surrogate not followed by a low surrogate returns `None`.
fn decode_unicode_escape(rest: &[u8]) -> Option<(char, usize)> {
    let first = decode_hex4(rest)?;
    if !(0xD800..=0xDBFF).contains(&first) {
        return Some((char::from_u32(first)?, 4));
    }
    if rest.len() < 6 || rest[4] != b'\\' || rest[5] != b'u' {
        return None;
    }
    let low = decode_hex4(&rest[6..])?;
    if !(0xDC00..=0xDFFF).contains(&low) {
        return None;
    }
    let combined = 0x1_0000 + ((first - 0xD800) << 10) + (low - 0xDC00);
    Some((char::from_u32(combined)?, 10))
}

/// Decode exactly one JSON string literal, resolving `\/` and `\uXXXX` escapes.
///
/// Returns `None` — which callers surface as [`IdError::NotAJsonString`] — for
/// input that is not a single JSON string literal: leading or trailing
/// garbage, an unterminated literal, a raw control character, an unsupported
/// escape, or an unpaired surrogate. Surrounding JSON whitespace is tolerated.
fn decode_json_string(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut cursor = 0usize;

    while cursor < bytes.len() && is_json_whitespace(bytes[cursor]) {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;

    let mut out = String::with_capacity(bytes.len());
    let mut closed = false;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => {
                cursor += 1;
                closed = true;
                break;
            }
            b'\\' => {
                cursor += 1;
                match bytes.get(cursor).copied() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{0008}'),
                    Some(b'f') => out.push('\u{000C}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let (ch, consumed) = decode_unicode_escape(&bytes[cursor + 1..])?;
                        out.push(ch);
                        cursor += consumed;
                    }
                    _ => return None,
                }
                cursor += 1;
            }
            0x00..=0x1F => return None,
            _ => {
                // Raw UTF-8: copy whole characters so multi-byte sequences stay
                // intact and `cursor` never lands mid-character.
                let ch = input[cursor..].chars().next()?;
                out.push(ch);
                cursor += ch.len_utf8();
            }
        }
    }

    // Anything after the closing quote (other than JSON whitespace) means the
    // input carried more than one token.
    if !closed
        || input[cursor..]
            .bytes()
            .any(|byte| !is_json_whitespace(byte))
    {
        return None;
    }
    Some(out)
}

impl<K: IdKindMarker> JsonEncodable for EntityId<K> {
    fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.text.len() + 2);
        out.push('"');
        for ch in self.text.chars() {
            match ch {
                '"' => {
                    out.push('\\');
                    out.push('"');
                }
                '\\' => {
                    out.push('\\');
                    out.push('\\');
                }
                other => out.push(other),
            }
        }
        out.push('"');
        out
    }
}

impl<K: IdKindMarker> JsonDecodable for EntityId<K> {
    fn from_json(input: &str) -> Result<Self, IdError> {
        match decode_json_string(input) {
            None => Err(IdError::NotAJsonString),
            Some(text) => Self::parse(&text),
        }
    }
}

impl JsonEncodable for Ulid {
    fn to_json(&self) -> String {
        let text = self.to_base32();
        format!("\"{text}\"")
    }
}

impl JsonDecodable for Ulid {
    fn from_json(input: &str) -> Result<Self, IdError> {
        match decode_json_string(input) {
            None => Err(IdError::NotAJsonString),
            Some(text) => Ulid::parse(&text).map_err(|reason| IdError::InvalidUlid { reason }),
        }
    }
}

// ---------------------------------------------------------------------------
// Body validation
// ---------------------------------------------------------------------------

fn validate_body(kind: IdKind, body: &str, strict: bool) -> Result<(), IdError> {
    if body.is_empty() {
        return Err(invalid_body(kind, BodyError::Empty));
    }

    if kind.hex_only() {
        return validate_hex(body, strict).map_err(|reason| invalid_body(kind, reason));
    }

    if kind.slug_accepted() && !looks_like_ulid(body) {
        return validate_slug(body).map_err(|reason| invalid_body(kind, reason));
    }

    Ulid::parse(body)
        .map(|_| ())
        .map_err(|reason| invalid_body(kind, reason))
}

fn validate_hex(body: &str, strict: bool) -> Result<(), BodyError> {
    let min = if strict {
        CANONICAL_MIN_HEX_LEN
    } else {
        IdKind::ObjectHandle.min_hex_len()
    };
    let char_len = body.chars().count();
    if char_len < min {
        return Err(BodyError::TooShort { min, got: char_len });
    }
    if char_len > MAX_HEX_LEN {
        return Err(BodyError::TooLong {
            max: MAX_HEX_LEN,
            got: char_len,
        });
    }
    for (index, ch) in body.chars().enumerate() {
        if !ch.is_ascii_hexdigit() {
            return Err(BodyError::InvalidCharacter { index, ch });
        }
    }
    Ok(())
}

fn validate_slug(slug: &str) -> Result<(), BodyError> {
    if slug.is_empty() {
        return Err(BodyError::Empty);
    }

    let char_len = slug.chars().count();
    if char_len > SLUG_MAX_LEN {
        return Err(BodyError::TooLong {
            max: SLUG_MAX_LEN,
            got: char_len,
        });
    }

    // Slugs are strictly ASCII, so the character check runs byte-wise with no
    // intermediate `Vec<char>` allocation. The first non-ASCII byte is always a
    // UTF-8 lead byte (a continuation byte can only follow a lead byte, which
    // would already have been rejected), so it is a valid `char` boundary.
    let bytes = slug.as_bytes();
    let last = bytes.len() - 1;
    for (byte_index, &byte) in bytes.iter().enumerate() {
        let edge_ok = byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let middle_ok = edge_ok || matches!(byte, b'.' | b'_' | b'-');
        let ok = if byte_index == 0 || byte_index == last {
            edge_ok
        } else {
            middle_ok
        };
        if !ok {
            return Err(BodyError::InvalidCharacter {
                index: char_offset(slug, byte_index),
                ch: char_at(slug, byte_index),
            });
        }
    }
    Ok(())
}

/// Zero-based *character* index of the byte at `byte_index`.
fn char_offset(text: &str, byte_index: usize) -> usize {
    text[..byte_index].chars().count()
}

/// The character starting at the UTF-8 lead byte `byte_index`.
fn char_at(text: &str, byte_index: usize) -> char {
    text[byte_index..]
        .chars()
        .next()
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// Whether `body` is a canonical ULID: exactly 26 Crockford base32 characters,
/// fully uppercase, with a leading character inside the 48-bit timestamp range.
///
/// Two restrictions matter for `p-`/`s-` disambiguation:
///
/// * The leading-character bound (`'0'..='7'`) rejects 26-character strings
///   whose top two timestamp bits would be lost (`'8'..='Z'`).
/// * The uppercase bound keeps 26-character lowercase slugs (for example
///   `0123456789abcdefghjkmnpqrs`) classified as slugs, because slugs are
///   always lowercase while canonical ULIDs are always uppercase.
fn looks_like_ulid(body: &str) -> bool {
    let bytes = body.as_bytes();
    if bytes.len() != ULID_LEN {
        return false;
    }
    if !matches!(bytes[0], b'0'..=b'7') {
        return false;
    }
    bytes.iter().all(|&byte| {
        (byte.is_ascii_uppercase() || byte.is_ascii_digit()) && decode_char(byte as char).is_some()
    })
}

fn generate_hex_body() -> String {
    // `UlidState::advance()` pins the timestamp and increments the *low* bytes
    // of the 80-bit randomness component within a millisecond, so slicing the
    // top 64 bits of `random_bytes()` rendered the same handle for every call
    // inside one millisecond. Mix the full 80-bit value instead: `splitmix64`
    // is a bijection, so distinct randomness always yields a distinct body.
    let rand = Ulid::generate().random_u128();
    let mixed = splitmix64((rand >> 64) as u64) ^ splitmix64(rand as u64);
    let mut out = String::with_capacity(GENERATED_HEX_LEN);
    for index in 0..GENERATED_HEX_LEN / 2 {
        let byte = ((mixed >> (56 - 8 * index)) & 0xff) as u8;
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// ULID
// ---------------------------------------------------------------------------

/// A 128-bit Universally Unique Lexicographically Sortable Identifier.
///
/// Layout: 48-bit big-endian Unix millisecond timestamp followed by 80 bits of
/// randomness, rendered as 26 Crockford base32 characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ulid([u8; 16]);

impl Ulid {
    /// Mint a new ULID from the process-wide generator.
    pub fn generate() -> Ulid {
        generate_ulid()
    }

    /// Wrap an existing 16-byte big-endian ULID value.
    pub fn from_bytes(bytes: [u8; 16]) -> Ulid {
        Ulid(bytes)
    }

    /// The underlying 16-byte big-endian value.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The 48-bit Unix millisecond timestamp component.
    pub fn timestamp_ms(&self) -> u64 {
        let mut buf = [0u8; 8];
        buf[2..].copy_from_slice(&self.0[..6]);
        u64::from_be_bytes(buf)
    }

    /// The 80-bit randomness component, right-aligned in a 10-byte buffer.
    pub fn random_bytes(&self) -> [u8; 10] {
        let mut buf = [0u8; 10];
        buf.copy_from_slice(&self.0[6..]);
        buf
    }

    /// Render as 26 Crockford base32 characters.
    pub fn to_base32(&self) -> String {
        let ms = self.timestamp_ms();
        let rand = self.random_u128();
        let mut out = String::with_capacity(ULID_LEN);
        for i in (0..ULID_TS_CHARS).rev() {
            let value = ((ms >> (5 * i)) & 0x1f) as usize;
            out.push(CROCKFORD[value] as char);
        }
        for i in (0..ULID_RAND_CHARS).rev() {
            let value = ((rand >> (5 * i)) & 0x1f) as usize;
            out.push(CROCKFORD[value] as char);
        }
        out
    }

    /// Parse a 26-character Crockford base32 ULID.
    ///
    /// Crockford base32 is case-insensitive, so lowercase input is accepted;
    /// the canonical rendering is always uppercase. A leading character that
    /// would overflow the 48-bit timestamp (`'8'..='Z'`) is rejected with
    /// [`BodyError::TimestampOverflow`] rather than silently truncated.
    pub fn parse(input: &str) -> Result<Ulid, BodyError> {
        if input.is_empty() {
            return Err(BodyError::Empty);
        }

        let char_len = input.chars().count();
        if char_len < ULID_LEN {
            return Err(BodyError::TooShort {
                min: ULID_LEN,
                got: char_len,
            });
        }
        if char_len > ULID_LEN {
            return Err(BodyError::TooLong {
                max: ULID_LEN,
                got: char_len,
            });
        }

        let mut ms: u64 = 0;
        let mut rand: u128 = 0;
        for (index, ch) in input.chars().enumerate() {
            let value = match decode_char(ch) {
                Some(value) => value,
                None => return Err(BodyError::InvalidCharacter { index, ch }),
            };
            if index == 0 && value > MAX_TIMESTAMP_LEADING_VALUE {
                // Ten base32 characters carry 50 bits, but a ULID timestamp is
                // only 48 bits wide. Accepting this character would drop the
                // top two bits and break the round-trip invariant.
                return Err(BodyError::TimestampOverflow { ch, value });
            }
            if index < ULID_TS_CHARS {
                ms = (ms << 5) | u64::from(value);
            } else {
                rand = (rand << 5) | u128::from(value);
            }
        }

        Ok(Ulid::from_parts(ms, rand))
    }

    fn from_parts(ms: u64, rand: u128) -> Ulid {
        // Mask explicitly so no caller can ever push bits past the 48-bit
        // timestamp or the 80-bit randomness field.
        let ms = ms & MAX_TIMESTAMP_MS;
        let rand = rand & MAX_RAND;
        let mut bytes = [0u8; 16];
        let ms_bytes = ms.to_be_bytes();
        bytes[..6].copy_from_slice(&ms_bytes[2..]);
        let rand_bytes = rand.to_be_bytes();
        bytes[6..].copy_from_slice(&rand_bytes[6..]);
        Ulid(bytes)
    }

    fn random_u128(&self) -> u128 {
        let mut buf = [0u8; 16];
        buf[6..].copy_from_slice(&self.0[6..]);
        u128::from_be_bytes(buf)
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base32())
    }
}

impl FromStr for Ulid {
    type Err = BodyError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Ulid::parse(input)
    }
}

/// Decode one Crockford base32 character (case-insensitive).
fn decode_char(ch: char) -> Option<u8> {
    let upper = ch.to_ascii_uppercase();
    CROCKFORD
        .iter()
        .position(|&candidate| candidate == upper as u8)
        .map(|position| position as u8)
}

// ---------------------------------------------------------------------------
// ULID generator
// ---------------------------------------------------------------------------

/// Largest representable 80-bit randomness value.
const MAX_RAND: u128 = (1u128 << 80) - 1;

#[derive(Debug)]
struct UlidState {
    seed_a: u64,
    seed_b: u64,
    counter: u64,
    last_ms: u64,
    last_rand: u128,
}

impl UlidState {
    fn advance(&mut self) {
        let now = now_ms();
        if now <= self.last_ms {
            // Same millisecond (or the clock stepped backwards): keep the
            // timestamp pinned and bump the randomness so ordering survives.
            if self.last_rand >= MAX_RAND {
                // The 80-bit randomness field is exhausted. Advance the
                // timestamp instead of wrapping the randomness back to zero,
                // which would silently re-issue identifiers.
                if self.last_ms < MAX_TIMESTAMP_MS {
                    self.last_ms += 1;
                    self.last_rand = 0;
                }
                // At the 48-bit ceiling the generator stays pinned rather than
                // letting the increment overflow into the timestamp bits.
            } else {
                self.last_rand += 1;
            }
        } else {
            self.last_ms = now;
            self.counter = self.counter.wrapping_add(1);
            self.last_rand = self.mix_random();
        }
    }

    fn mix_random(&mut self) -> u128 {
        let a = splitmix64(self.counter ^ self.seed_a);
        let b = splitmix64(self.counter.wrapping_add(self.seed_b));
        let mut value = ((a as u128) << 64) | (b as u128);
        value &= MAX_RAND;
        value
    }
}

/// A thread-safe, monotonic ULID generator.
///
/// The default generator seeds itself from `/dev/urandom` and falls back to a
/// `std`-only hash of the current time and process id when that file is
/// unavailable.
#[derive(Debug)]
pub struct UlidGenerator {
    state: Mutex<UlidState>,
}

impl UlidGenerator {
    /// Create a generator seeded from system entropy.
    pub fn new() -> Self {
        Self::with_entropy(system_entropy())
    }

    /// Create a generator seeded from explicit entropy.
    ///
    /// Useful for deterministic tests and for hosts without `/dev/urandom`.
    pub fn with_entropy(entropy: [u8; 16]) -> Self {
        Self {
            state: Mutex::new(UlidState {
                seed_a: bytes_to_u64(&entropy[..8]),
                seed_b: bytes_to_u64(&entropy[8..]),
                counter: 0,
                last_ms: 0,
                last_rand: 0,
            }),
        }
    }

    /// Mint the next ULID.
    ///
    /// Successive calls always return strictly increasing values, even when
    /// several identifiers are minted inside the same millisecond.
    pub fn next_id(&self) -> Ulid {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.advance();
        Ulid::from_parts(state.last_ms, state.last_rand)
    }
}

impl Default for UlidGenerator {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_GENERATOR: OnceLock<UlidGenerator> = OnceLock::new();

fn global_generator() -> &'static UlidGenerator {
    GLOBAL_GENERATOR.get_or_init(UlidGenerator::new)
}

/// Mint a ULID from the process-wide generator.
pub fn generate_ulid() -> Ulid {
    global_generator().next_id()
}

fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let len = bytes.len().min(8);
    buf[..len].copy_from_slice(&bytes[..len]);
    u64::from_le_bytes(buf)
}

fn system_entropy() -> [u8; 16] {
    let mut buf = [0u8; 16];
    match File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut buf)) {
        Ok(()) => buf,
        Err(_) => fallback_entropy(),
    }
}

fn fallback_entropy() -> [u8; 16] {
    let nanos = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos(),
        Err(_) => 0,
    };

    let mut first = DefaultHasher::new();
    first.write_u128(nanos);
    first.write_u64(u64::from(std::process::id()));
    let a = first.finish();

    let mut second = DefaultHasher::new();
    second.write_u64(a);
    second.write_u128(nanos ^ u128::from(a));
    let b = second.finish();

    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::thread;
    use std::time::Duration;

    fn ok<T: fmt::Debug>(result: Result<T, IdError>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected Ok, got error: {error}"),
        }
    }

    fn err<T: fmt::Debug>(result: Result<T, IdError>) -> IdError {
        match result {
            Ok(value) => panic!("expected Err, got value: {value:?}"),
            Err(error) => error,
        }
    }

    fn body_err<T: fmt::Debug>(result: Result<T, BodyError>) -> BodyError {
        match result {
            Ok(value) => panic!("expected Err, got value: {value:?}"),
            Err(error) => error,
        }
    }

    fn ulid_error(result: Result<Ulid, BodyError>) -> Result<Ulid, IdError> {
        result.map_err(|reason| IdError::InvalidUlid { reason })
    }

    fn assert_round_trip<K: IdKindMarker>() {
        let id = EntityId::<K>::generate();
        let text = id.to_string();

        assert!(
            text.starts_with(K::KIND.prefix()),
            "{text} must start with {}",
            K::KIND.prefix()
        );

        let parsed = ok(EntityId::<K>::parse(&text));
        assert_eq!(parsed, id);
        assert_eq!(parsed.as_str(), text);
        assert_eq!(parsed.body(), &text[K::KIND.prefix().len()..]);

        let json = id.to_json();
        assert_eq!(json, format!("\"{text}\""));
        let from_json = ok(EntityId::<K>::from_json(&json));
        assert_eq!(from_json, id);
    }

    #[test]
    fn kind_table_covers_all_twelve_prefixes() {
        assert_eq!(IdKind::ALL.len(), 12);
        let prefixes: Vec<&str> = IdKind::ALL.iter().map(|kind| kind.prefix()).collect();
        assert_eq!(
            prefixes,
            vec![
                "t-",
                "p-",
                "s-",
                "objstore://q/",
                "snap-",
                "clone-",
                "ctx-",
                "kvl-",
                "mem-",
                "gr-",
                "ev-",
                "au-",
            ]
        );
        assert_eq!(Task::KIND, IdKind::Task);
        assert_eq!(Plan::KIND, IdKind::Plan);
        assert_eq!(Step::KIND, IdKind::Step);
        assert_eq!(ObjectHandle::KIND, IdKind::ObjectHandle);
        assert_eq!(Snapshot::KIND, IdKind::Snapshot);
        assert_eq!(CloneEntity::KIND, IdKind::Clone);
        assert_eq!(ContextBundle::KIND, IdKind::ContextBundle);
        assert_eq!(KvLease::KIND, IdKind::KvLease);
        assert_eq!(Grant::KIND, IdKind::Grant);
        assert_eq!(Event::KIND, IdKind::Event);
        assert_eq!(AuditRecord::KIND, IdKind::AuditRecord);
    }

    #[test]
    fn round_trip_every_prefix() {
        assert_round_trip::<Task>();
        assert_round_trip::<Plan>();
        assert_round_trip::<Step>();
        assert_round_trip::<ObjectHandle>();
        assert_round_trip::<Snapshot>();
        assert_round_trip::<CloneEntity>();
        assert_round_trip::<ContextBundle>();
        assert_round_trip::<KvLease>();
        assert_round_trip::<Grant>();
        assert_round_trip::<Event>();
        assert_round_trip::<AuditRecord>();
    }

    #[test]
    fn generated_ids_carry_their_canonical_prefix() {
        assert!(TaskId::generate().to_string().starts_with("t-"));
        assert!(PlanId::generate().to_string().starts_with("p-"));
        assert!(StepId::generate().to_string().starts_with("s-"));
        assert!(ObjectHandleId::generate()
            .to_string()
            .starts_with("objstore://q/"));
        assert!(SnapshotId::generate().to_string().starts_with("snap-"));
        assert!(CloneId::generate().to_string().starts_with("clone-"));
        assert!(ContextBundleId::generate().to_string().starts_with("ctx-"));
        assert!(KvLeaseId::generate().to_string().starts_with("kvl-"));
        assert!(GrantId::generate().to_string().starts_with("gr-"));
        assert!(EventId::generate().to_string().starts_with("ev-"));
        assert!(AuditRecordId::generate().to_string().starts_with("au-"));
    }

    #[test]
    fn slug_ids_round_trip() {
        let plan = ok(PlanId::from_slug("123"));
        assert_eq!(plan.to_string(), "p-123");
        assert_eq!(ok(PlanId::parse("p-123")), plan);
        assert!(plan.is_slug());
        assert!(!plan.is_ulid());

        let step = ok(StepId::from_slug("01-install-nginx"));
        assert_eq!(step.to_string(), "s-01-install-nginx");
        assert_eq!(ok(StepId::parse("s-01-install-nginx")), step);

        let dotted = ok(PlanId::from_slug("nginx.conf_v2"));
        assert_eq!(dotted.to_string(), "p-nginx.conf_v2");
    }

    #[test]
    fn slug_rejects_malformed_input() {
        assert_eq!(
            err(PlanId::from_slug("")),
            invalid_body(IdKind::Plan, BodyError::Empty)
        );
        assert_eq!(
            err(PlanId::from_slug("-lead")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 0, ch: '-' }
            )
        );
        assert_eq!(
            err(PlanId::from_slug("trail-")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 5, ch: '-' }
            )
        );
        assert_eq!(
            err(PlanId::from_slug("UPPER")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 0, ch: 'U' }
            )
        );
        assert_eq!(
            err(PlanId::from_slug("has space")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 3, ch: ' ' }
            )
        );
        assert_eq!(
            err(PlanId::from_slug(&"a".repeat(SLUG_MAX_LEN + 1))),
            invalid_body(
                IdKind::Plan,
                BodyError::TooLong {
                    max: SLUG_MAX_LEN,
                    got: SLUG_MAX_LEN + 1
                }
            )
        );
    }

    #[test]
    fn slug_is_only_supported_for_plan_and_step() {
        assert_eq!(
            err(TaskId::from_slug("abc")),
            IdError::SlugNotSupported { kind: IdKind::Task }
        );
        assert_eq!(
            err(SnapshotId::from_slug("abc")),
            IdError::SlugNotSupported {
                kind: IdKind::Snapshot
            }
        );
        assert_eq!(
            err(ObjectHandleId::from_slug("abc")),
            IdError::SlugNotSupported {
                kind: IdKind::ObjectHandle
            }
        );
    }

    #[test]
    fn object_handle_spec_sketch_round_trips() {
        let handle = ok(ObjectHandleId::parse("objstore://q/9f3a"));
        assert_eq!(handle.to_string(), "objstore://q/9f3a");
        assert_eq!(handle.body(), "9f3a");
        assert!(handle.is_hex());
        assert!(!handle.is_ulid());
    }

    #[test]
    fn object_handle_canonical_floor_is_eight_hex_chars() {
        assert_eq!(CANONICAL_MIN_HEX_LEN, 8);
        assert_eq!(
            err(ObjectHandleId::parse_canonical("objstore://q/9f3a")),
            invalid_body(
                IdKind::ObjectHandle,
                BodyError::TooShort {
                    min: CANONICAL_MIN_HEX_LEN,
                    got: 4
                }
            )
        );
        let canonical = ok(ObjectHandleId::parse_canonical("objstore://q/9f3a1b2c"));
        assert_eq!(canonical.to_string(), "objstore://q/9f3a1b2c");
    }

    #[test]
    fn generated_object_handles_are_long_enough_hex() {
        for _ in 0..32 {
            let handle = ObjectHandleId::generate();
            let body = handle.body();
            assert!(body.len() >= CANONICAL_MIN_HEX_LEN);
            assert_eq!(body.len(), GENERATED_HEX_LEN);
            assert!(body.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));
            assert_eq!(ok(ObjectHandleId::parse_canonical(handle.as_ref())), handle);
        }
    }

    #[test]
    fn generated_object_handles_never_collide_within_a_millisecond() {
        let mut bodies: Vec<String> = Vec::with_capacity(64);
        for _ in 0..64 {
            let handle = ObjectHandleId::generate();
            let body = handle.body().to_string();
            assert_eq!(body.len(), GENERATED_HEX_LEN);
            assert!(body.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));
            assert_eq!(ok(ObjectHandleId::parse_canonical(handle.as_ref())), handle);
            bodies.push(body);
        }

        let mut deduped = bodies.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(
            deduped.len(),
            bodies.len(),
            "sequential same-millisecond handles must never collide"
        );
    }

    #[test]
    fn object_handle_hex_case_normalizes_to_lowercase() {
        let upper = ok(ObjectHandleId::parse("objstore://q/9F3A1B2C"));
        let lower = ok(ObjectHandleId::parse("objstore://q/9f3a1b2c"));
        assert_eq!(upper, lower);
        assert_eq!(upper.to_string(), "objstore://q/9f3a1b2c");
        assert_eq!(upper.to_json(), lower.to_json());
        assert!(upper.is_hex());
    }

    #[test]
    fn empty_input_is_rejected() {
        assert_eq!(err(TaskId::parse("")), IdError::Empty);
        assert_eq!(err(TaskId::parse("   ")), IdError::Empty);
        assert_eq!(err(PlanId::parse("")), IdError::Empty);
        assert_eq!(err(ObjectHandleId::parse("")), IdError::Empty);
        assert_eq!(
            err(ObjectHandleId::parse("objstore://q/")),
            invalid_body(IdKind::ObjectHandle, BodyError::Empty),
            "the bare prefix alone is not a valid handle"
        );
        assert_eq!(
            err(TaskId::from_body("")),
            invalid_body(IdKind::Task, BodyError::Empty)
        );
    }

    #[test]
    fn wrong_prefix_is_reported_typed() {
        assert_eq!(
            err(TaskId::parse("p-123")),
            IdError::WrongPrefix {
                expected: IdKind::Task,
                found: IdKind::Plan
            }
        );
        assert_eq!(
            err(PlanId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            IdError::WrongPrefix {
                expected: IdKind::Plan,
                found: IdKind::Task
            }
        );
        assert_eq!(
            err(SnapshotId::parse("clone-01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            IdError::WrongPrefix {
                expected: IdKind::Snapshot,
                found: IdKind::Clone
            }
        );
        assert_eq!(
            err(AuditRecordId::parse("ev-01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            IdError::WrongPrefix {
                expected: IdKind::AuditRecord,
                found: IdKind::Event
            }
        );

        // A correctly prefixed value of the *same* kind must parse, not error.
        let grant = ok(GrantId::parse("gr-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert_eq!(grant.kind(), IdKind::Grant);
    }

    #[test]
    fn missing_prefix_is_reported() {
        assert_eq!(
            err(TaskId::parse("hello")),
            IdError::MissingPrefix {
                expected: IdKind::Task,
                got: "hello".to_string()
            }
        );
        assert_eq!(
            err(SnapshotId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            IdError::MissingPrefix {
                expected: IdKind::Snapshot,
                got: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string()
            }
        );
    }

    #[test]
    fn malformed_bodies_are_rejected() {
        assert_eq!(
            err(TaskId::parse("t-")),
            invalid_body(IdKind::Task, BodyError::Empty)
        );
        assert_eq!(
            err(TaskId::parse("t-01ARZ")),
            invalid_body(
                IdKind::Task,
                BodyError::TooShort {
                    min: ULID_LEN,
                    got: 5
                }
            )
        );
        assert_eq!(
            err(TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAVV")),
            invalid_body(
                IdKind::Task,
                BodyError::TooLong {
                    max: ULID_LEN,
                    got: ULID_LEN + 1
                }
            )
        );
        assert_eq!(
            err(TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAI")),
            invalid_body(
                IdKind::Task,
                BodyError::InvalidCharacter { index: 25, ch: 'I' }
            ),
            "Crockford base32 excludes I, L, O, and U"
        );
        assert_eq!(
            err(ObjectHandleId::parse("objstore://q/xyzw")),
            invalid_body(
                IdKind::ObjectHandle,
                BodyError::InvalidCharacter { index: 0, ch: 'x' }
            )
        );
        assert_eq!(
            err(ObjectHandleId::parse("objstore://q/12")),
            invalid_body(IdKind::ObjectHandle, BodyError::TooShort { min: 4, got: 2 })
        );
        assert_eq!(
            err(PlanId::parse("p-hello World")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 5, ch: ' ' }
            )
        );
        assert_eq!(
            err(SnapshotId::parse("snap-clone-01ARZ3NDEKTSV4RRFFQ69G5FAV")),
            invalid_body(
                IdKind::Snapshot,
                BodyError::TooLong {
                    max: ULID_LEN,
                    got: 32
                }
            ),
            "the snap- prefix matches, so the failure is a body failure"
        );
    }

    #[test]
    fn ulid_backed_ids_sort_lexicographically() {
        let ids: Vec<SnapshotId> = (0..500).map(|_| SnapshotId::generate()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted, "sequential ULIDs must already be sorted");

        let texts: Vec<String> = ids.iter().map(ToString::to_string).collect();
        let mut sorted_texts = texts.clone();
        sorted_texts.sort();
        assert_eq!(texts, sorted_texts);

        for window in texts.windows(2) {
            assert!(window[0] < window[1]);
        }
    }

    #[test]
    fn ulid_order_survives_millisecond_boundary() {
        let generator = UlidGenerator::with_entropy([0xA5u8; 16]);
        let mut ids = Vec::new();
        for _ in 0..8 {
            ids.push(generator.next_id());
        }
        thread::sleep(Duration::from_millis(3));
        for _ in 0..8 {
            ids.push(generator.next_id());
        }
        for window in ids.windows(2) {
            assert!(
                window[0] < window[1],
                "{:?} must sort before {:?}",
                window[0],
                window[1]
            );
        }
    }

    #[test]
    fn ulid_base32_round_trip() {
        let ulid = Ulid::generate();
        let text = ulid.to_base32();
        assert_eq!(text.len(), ULID_LEN);

        let upper = ulid_error(Ulid::parse(&text));
        assert_eq!(ok(upper), ulid);

        let lower_text = text.to_ascii_lowercase();
        let lower = ulid_error(Ulid::parse(&lower_text));
        assert_eq!(ok(lower), ulid);

        assert_eq!(Ulid::from_bytes(*ulid.as_bytes()), ulid);
    }

    #[test]
    fn ulid_timestamp_is_recent() {
        let before = now_ms();
        let ulid = Ulid::generate();
        let after = now_ms();
        assert!(ulid.timestamp_ms() >= before);
        assert!(ulid.timestamp_ms() <= after);
    }

    #[test]
    fn ulid_rejects_malformed_input() {
        assert_eq!(body_err(Ulid::parse("")), BodyError::Empty);
        assert_eq!(
            body_err(Ulid::parse("01ARZ")),
            BodyError::TooShort {
                min: ULID_LEN,
                got: 5
            }
        );
        assert_eq!(
            body_err(Ulid::parse("01ARZ3NDEKTSV4RRFFQ69G5FAVV")),
            BodyError::TooLong {
                max: ULID_LEN,
                got: ULID_LEN + 1
            }
        );
        assert_eq!(
            body_err(Ulid::parse("01ARZ3NDEKTSV4RRFFQ69G5FAO")),
            BodyError::InvalidCharacter { index: 25, ch: 'O' }
        );
    }

    #[test]
    fn json_round_trip_and_rejection() {
        let task = TaskId::generate();
        let json = task.to_json();
        assert!(json.starts_with('"') && json.ends_with('"'));
        assert_eq!(ok(TaskId::from_json(&json)), task);
        assert_eq!(ok(TaskId::from_json(&format!("  {json}  "))), task);

        assert_eq!(err(TaskId::from_json("not-json")), IdError::NotAJsonString);
        assert_eq!(err(TaskId::from_json("42")), IdError::NotAJsonString);
        assert_eq!(
            err(TaskId::from_json("\"t-bad\"")),
            invalid_body(
                IdKind::Task,
                BodyError::TooShort {
                    min: ULID_LEN,
                    got: 3
                }
            )
        );

        let ulid = Ulid::generate();
        let ulid_json = ulid.to_json();
        assert_eq!(ok(Ulid::from_json(&ulid_json)), ulid);
        assert_eq!(
            err(Ulid::from_json("\"nope\"")),
            IdError::InvalidUlid {
                reason: BodyError::TooShort {
                    min: ULID_LEN,
                    got: 4
                }
            }
        );
    }

    #[test]
    fn display_and_from_str_agree() {
        let id = GrantId::generate();
        let text = id.to_string();
        assert_eq!(ok(text.parse::<GrantId>()), id);
        assert_eq!(String::from(id.clone()), text);
    }

    #[test]
    fn ordering_matches_canonical_string_order() {
        let a = ok(PlanId::from_slug("100"));
        let b = ok(PlanId::from_slug("200"));
        assert!(a < b);
        assert_eq!(a.to_string().cmp(&b.to_string()), std::cmp::Ordering::Less);
    }

    #[test]
    fn body_shape_predicates_are_kind_accurate() {
        let task = TaskId::generate();
        assert!(task.is_ulid());
        assert!(!task.is_slug());
        assert!(!task.is_hex());

        let plan = ok(PlanId::from_slug("123"));
        assert!(plan.is_slug());
        assert!(!plan.is_ulid());

        let handle = ObjectHandleId::generate();
        assert!(handle.is_hex());
        assert!(!handle.is_ulid());
        assert!(!handle.is_slug());
    }

    // -----------------------------------------------------------------------
    // ST-CORE.2c — ULID robustness, case normalization, and slug disambiguation
    // -----------------------------------------------------------------------

    /// Build a 26-character ULID-shaped body with the given leading character.
    fn ulid_body_with_leading(leading: char) -> String {
        let mut text = String::with_capacity(ULID_LEN);
        text.push(leading);
        for _ in 1..ULID_LEN {
            text.push('0');
        }
        text
    }

    #[test]
    fn ulid_parse_rejects_48_bit_timestamp_overflow() {
        let overflow = ulid_body_with_leading('8');
        assert_eq!(overflow.chars().count(), ULID_LEN);

        assert_eq!(
            body_err(Ulid::parse(&overflow)),
            BodyError::TimestampOverflow { ch: '8', value: 8 }
        );
        assert_eq!(
            body_err(Ulid::parse(&ulid_body_with_leading('Z'))),
            BodyError::TimestampOverflow { ch: 'Z', value: 31 }
        );
        assert_eq!(
            err(TaskId::parse(&format!("t-{overflow}"))),
            invalid_body(
                IdKind::Task,
                BodyError::TimestampOverflow { ch: '8', value: 8 }
            )
        );

        // `'7'` is the largest leading character that still fits 48 bits.
        assert!(Ulid::parse(&ulid_body_with_leading('7')).is_ok());
        assert!(Ulid::parse(&ulid_body_with_leading('0')).is_ok());
    }

    #[test]
    fn ulid_parse_normalizes_case_and_preserves_ordering() {
        let upper = ok(TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        let lower = ok(TaskId::parse("t-01arz3ndektsv4rrffq69g5fav"));
        let mixed = ok(TaskId::parse("t-01ArZ3NdEkTsV4RrFfQ69G5FaV"));

        assert_eq!(lower, upper);
        assert_eq!(mixed, upper);
        assert_eq!(upper.to_string(), "t-01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(lower.to_json(), upper.to_json());
        assert!(upper.is_ulid());

        // Canonical uppercase keeps parsed IDs ordered with generated ones.
        let generated = TaskId::generate();
        assert!(upper < generated);
        assert!(lower < generated);
    }

    #[test]
    fn twenty_six_char_lowercase_slugs_are_not_mistaken_for_ulids() {
        // 26 lowercase Crockford-compatible characters whose leading `'0'` is
        // inside the 48-bit timestamp range, so only the uppercase rule can
        // keep this body out of the ULID path.
        let body = "0123456789abcdefghjkmnpqrs";
        assert_eq!(body.chars().count(), ULID_LEN);

        let slug = ok(PlanId::from_slug(body));
        assert_eq!(slug.to_string(), format!("p-{body}"));
        assert!(slug.is_slug());
        assert!(!slug.is_ulid());
        assert_eq!(ok(PlanId::parse(&format!("p-{body}"))), slug);

        // A leading character beyond `'7'` is never a ULID either.
        let zed = "z".repeat(ULID_LEN);
        let zed_slug = ok(PlanId::from_slug(&zed));
        assert_eq!(zed_slug.to_string(), format!("p-{zed}"));
        assert!(zed_slug.is_slug());

        // The uppercase form of a valid ULID body is still a ULID.
        let ulid = ok(PlanId::parse("p-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(ulid.is_ulid());
        assert!(!ulid.is_slug());
    }

    #[test]
    fn body_errors_report_character_counts_and_indices() {
        // 13 two-byte characters: 26 UTF-8 bytes but only 13 characters.
        let body = "é".repeat(13);
        assert_eq!(body.len(), 26);
        assert_eq!(body.chars().count(), 13);
        assert_eq!(
            body_err(Ulid::parse(&body)),
            BodyError::TooShort {
                min: ULID_LEN,
                got: 13
            }
        );

        // `TooLong` counts characters, not bytes.
        let long = "é".repeat(SLUG_MAX_LEN + 1);
        assert_eq!(
            err(PlanId::from_slug(&long)),
            invalid_body(
                IdKind::Plan,
                BodyError::TooLong {
                    max: SLUG_MAX_LEN,
                    got: SLUG_MAX_LEN + 1
                }
            )
        );

        // `InvalidCharacter` reports the character index, not the byte offset.
        let slug = "abcé!".to_string();
        assert_eq!(slug.len(), 6);
        assert_eq!(
            err(PlanId::from_slug(&slug)),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 3, ch: 'é' }
            )
        );
    }

    #[test]
    fn ulid_state_guards_rollover_and_clock_regression() {
        // Randomness exhaustion bumps the timestamp instead of wrapping.
        let base = now_ms() + 5_000;
        let mut state = UlidState {
            seed_a: 0x0A,
            seed_b: 0x0B,
            counter: 0,
            last_ms: base,
            last_rand: MAX_RAND,
        };
        state.advance();
        assert_eq!(state.last_ms, base + 1);
        assert_eq!(state.last_rand, 0);

        // The 48-bit timestamp ceiling is a hard stop: no silent wrap.
        let mut ceiling = UlidState {
            seed_a: 0x0A,
            seed_b: 0x0B,
            counter: 0,
            last_ms: MAX_TIMESTAMP_MS,
            last_rand: MAX_RAND,
        };
        ceiling.advance();
        assert_eq!(ceiling.last_ms, MAX_TIMESTAMP_MS);
        assert_eq!(ceiling.last_rand, MAX_RAND);

        // A backwards wall clock must not produce an earlier identifier.
        let mut regressed = UlidState {
            seed_a: 0x0A,
            seed_b: 0x0B,
            counter: 0,
            last_ms: 0,
            last_rand: 0,
        };
        regressed.advance();
        let first = Ulid::from_parts(regressed.last_ms, regressed.last_rand);
        regressed.last_ms = now_ms() + 60_000;
        regressed.advance();
        let second = Ulid::from_parts(regressed.last_ms, regressed.last_rand);
        assert!(second > first);
    }

    // -----------------------------------------------------------------------
    // ST-CORE.2d — serde-bridging traits, JSON hardening, and hex length bounds
    // -----------------------------------------------------------------------

    #[test]
    fn try_from_as_ref_and_borrow_bridge_canonical_strings() {
        let task = TaskId::generate();
        let text = task.to_string();

        assert_eq!(ok(TaskId::try_from(text.clone())), task);
        assert_eq!(ok(TaskId::try_from(text.as_str())), task);
        assert_eq!(task.as_ref(), text.as_str());
        assert_eq!(Borrow::<str>::borrow(&task), text.as_str());

        assert_eq!(
            err(TaskId::try_from("p-123".to_string())),
            IdError::WrongPrefix {
                expected: IdKind::Task,
                found: IdKind::Plan,
            }
        );
        assert_eq!(err(TaskId::try_from(String::new())), IdError::Empty);

        // `Borrow<str>` keeps `&str` lookups working on both map flavours.
        let mut hashed: HashMap<TaskId, u32> = HashMap::new();
        hashed.insert(task.clone(), 7);
        assert_eq!(hashed.get(text.as_str()), Some(&7));

        let mut ordered: BTreeMap<TaskId, u32> = BTreeMap::new();
        ordered.insert(task.clone(), 1);
        assert_eq!(ordered.get(text.as_str()), Some(&1));
    }

    #[test]
    fn json_decoding_resolves_escapes_and_rejects_trailing_garbage() {
        let task = TaskId::generate();

        // `\uXXXX` escapes decode to the canonical text.
        let unicode = format!("\"\\u0074-{}\"", task.body());
        assert_eq!(ok(TaskId::from_json(&unicode)), task);

        // Escaped forward slashes are valid JSON and decode to `/`.
        let handle = ok(ObjectHandleId::parse("objstore://q/9f3a1b2c"));
        assert_eq!(
            ok(ObjectHandleId::from_json("\"objstore:\\/\\/q\\/9f3a1b2c\"")),
            handle
        );

        // Surrogate pairs decode completely and pass the resolved character to
        // the identifier parser (failing with typed body error, not JSON error).
        assert_eq!(
            decode_json_string("\"\\uD83D\\uDE00\""),
            Some("😀".to_string())
        );
        assert_eq!(
            err(PlanId::from_json("\"p-a\\uD83D\\uDE00b\"")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter {
                    index: 1, ch: '😀'
                }
            )
        );

        // Surrounding JSON whitespace is tolerated.
        assert_eq!(
            ok(TaskId::from_json(&format!(" \t\n{}\r ", task.to_json()))),
            task
        );

        // Anything that is not exactly one JSON string literal fails closed.
        for bad in [
            String::new(),
            "null".to_string(),
            "not-json".to_string(),
            "\"t-01".to_string(),
            "\"t-\n\"".to_string(),
            format!("{} {}", task.to_json(), task.to_json()),
            format!("{} junk", task.to_json()),
            format!("{}\"", task.to_json()),
            "\"\\x\"".to_string(),
            "\"\\ud800\"".to_string(),
            "\"\\udc00\"".to_string(),
            "\"\\ud83d\\u0041\"".to_string(),
            "\"\\u00\"".to_string(),
        ] {
            assert_eq!(
                err(TaskId::from_json(&bad)),
                IdError::NotAJsonString,
                "{bad:?} is not a single JSON string literal"
            );
        }

        // `Ulid::from_json` shares the same hardening.
        let ulid = Ulid::generate();
        let escaped = ulid
            .to_base32()
            .chars()
            .map(|ch| format!("\\u{:04x}", ch as u32))
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(ok(Ulid::from_json(&format!("\"{escaped}\""))), ulid);
        assert_eq!(
            err(Ulid::from_json(&format!("\"{escaped}\" \"x\""))),
            IdError::NotAJsonString
        );
        assert_eq!(err(Ulid::from_json("null")), IdError::NotAJsonString);
    }

    #[test]
    fn hex_body_length_is_bounded_above() {
        let max_handle = format!("objstore://q/{}", "a".repeat(MAX_HEX_LEN));
        assert_eq!(
            ok(ObjectHandleId::parse(&max_handle)).body().len(),
            MAX_HEX_LEN
        );
        assert_eq!(
            ok(ObjectHandleId::parse_canonical(&max_handle))
                .body()
                .len(),
            MAX_HEX_LEN
        );

        let too_long = format!("objstore://q/{}", "a".repeat(MAX_HEX_LEN + 1));
        let expected = invalid_body(
            IdKind::ObjectHandle,
            BodyError::TooLong {
                max: MAX_HEX_LEN,
                got: MAX_HEX_LEN + 1,
            },
        );
        assert_eq!(err(ObjectHandleId::parse(&too_long)), expected);
        assert_eq!(err(ObjectHandleId::parse_canonical(&too_long)), expected);
        assert_eq!(
            err(ObjectHandleId::from_body(&"a".repeat(MAX_HEX_LEN + 1))),
            expected
        );
    }

    // -----------------------------------------------------------------------
    // ST-CORE.2e — comprehensive edge-case, concurrency, and invariant suite
    // -----------------------------------------------------------------------

    /// Mint `count` object handles and return their bare hex bodies.
    fn mint_handle_bodies(count: usize) -> Vec<String> {
        (0..count)
            .map(|_| ObjectHandleId::generate().body().to_string())
            .collect()
    }

    /// Deduplicate a sorted copy of `values` and return the surviving length.
    fn dedup_len(values: &[String]) -> usize {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        sorted.len()
    }

    #[test]
    fn same_millisecond_object_handles_stay_unique_at_scale() {
        const COUNT: usize = 256;

        let bodies = mint_handle_bodies(COUNT);
        assert_eq!(bodies.len(), COUNT);
        assert_eq!(
            dedup_len(&bodies),
            COUNT,
            "every same-millisecond handle body must be distinct"
        );

        for body in &bodies {
            assert_eq!(body.len(), GENERATED_HEX_LEN);
            assert!(body.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));
            let handle = ok(ObjectHandleId::parse_canonical(&format!(
                "objstore://q/{body}"
            )));
            assert_eq!(handle.body(), body.as_str());
            assert!(handle.is_hex());
        }
    }

    #[test]
    fn concurrent_ulid_generation_is_monotonic_and_unique() {
        const THREADS: usize = 4;
        const PER_THREAD: usize = 1_000;

        let batches: Vec<Vec<Ulid>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(THREADS);
            for _ in 0..THREADS {
                handles.push(scope.spawn(|| {
                    (0..PER_THREAD)
                        .map(|_| Ulid::generate())
                        .collect::<Vec<Ulid>>()
                }));
            }
            handles
                .into_iter()
                .map(|handle| match handle.join() {
                    Ok(ids) => ids,
                    Err(_) => panic!("worker thread panicked while minting ULIDs"),
                })
                .collect()
        });

        assert_eq!(batches.len(), THREADS);
        for batch in &batches {
            assert_eq!(batch.len(), PER_THREAD);
            for window in batch.windows(2) {
                assert!(
                    window[0] < window[1],
                    "per-thread ULIDs must stay strictly monotonic"
                );
            }
        }

        let all: Vec<Ulid> = batches.concat();
        assert_eq!(all.len(), THREADS * PER_THREAD);

        let mut deduped = all.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(
            deduped.len(),
            all.len(),
            "concurrently minted ULIDs must never collide"
        );
    }

    #[test]
    fn concurrent_object_handle_generation_never_collides() {
        const THREADS: usize = 4;
        const PER_THREAD: usize = 128;

        let batches: Vec<Vec<String>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(THREADS);
            for _ in 0..THREADS {
                handles.push(scope.spawn(|| mint_handle_bodies(PER_THREAD)));
            }
            handles
                .into_iter()
                .map(|handle| match handle.join() {
                    Ok(bodies) => bodies,
                    Err(_) => panic!("worker thread panicked while minting handles"),
                })
                .collect()
        });

        let all: Vec<String> = batches.concat();
        assert_eq!(all.len(), THREADS * PER_THREAD);
        assert_eq!(
            dedup_len(&all),
            all.len(),
            "concurrently minted handle bodies must never collide"
        );
    }

    #[test]
    fn generator_rollover_produces_parseable_ordered_ulids() {
        // Exhausting the 80-bit randomness field bumps the timestamp instead of
        // wrapping the randomness back to zero.
        let base = now_ms() + 5_000;
        let mut state = UlidState {
            seed_a: 0xC0_1D,
            seed_b: 0xF0_0D,
            counter: 3,
            last_ms: base,
            last_rand: MAX_RAND,
        };
        state.advance();
        assert_eq!(state.last_ms, base + 1);
        assert_eq!(state.last_rand, 0);

        let rolled = Ulid::from_parts(state.last_ms, state.last_rand);
        assert_eq!(rolled.timestamp_ms(), base + 1);
        assert_eq!(ok(ulid_error(Ulid::parse(&rolled.to_base32()))), rolled);

        // The 48-bit timestamp ceiling is a hard stop: no silent wrap into the
        // timestamp bits.
        let mut ceiling = UlidState {
            seed_a: 0xC0_1D,
            seed_b: 0xF0_0D,
            counter: 0,
            last_ms: MAX_TIMESTAMP_MS,
            last_rand: MAX_RAND,
        };
        ceiling.advance();
        assert_eq!(ceiling.last_ms, MAX_TIMESTAMP_MS);
        assert_eq!(ceiling.last_rand, MAX_RAND);

        let pinned = Ulid::from_parts(ceiling.last_ms, ceiling.last_rand);
        assert_eq!(pinned.timestamp_ms(), MAX_TIMESTAMP_MS);
        assert_eq!(ok(ulid_error(Ulid::parse(&pinned.to_base32()))), pinned);

        // A wall clock that steps backwards must never yield an earlier ID.
        let mut regressed = UlidState {
            seed_a: 0xC0_1D,
            seed_b: 0xF0_0D,
            counter: 0,
            last_ms: 0,
            last_rand: 0,
        };
        regressed.advance();
        let first = Ulid::from_parts(regressed.last_ms, regressed.last_rand);
        regressed.last_ms = now_ms() + 60_000;
        regressed.advance();
        let second = Ulid::from_parts(regressed.last_ms, regressed.last_rand);
        assert!(second > first);
        assert_eq!(ok(ulid_error(Ulid::parse(&second.to_base32()))), second);
    }

    #[test]
    fn every_overflowing_leading_character_is_rejected() {
        // Every Crockford character above `'7'` overflows the 48-bit timestamp,
        // in both the uppercase and the case-insensitive lowercase spelling.
        for leading in '8'..='Z' {
            let value = match decode_char(leading) {
                Some(value) => value,
                None => continue,
            };
            let body = ulid_body_with_leading(leading);
            assert_eq!(
                body_err(Ulid::parse(&body)),
                BodyError::TimestampOverflow { ch: leading, value }
            );

            let lower = ulid_body_with_leading(leading.to_ascii_lowercase());
            assert_eq!(
                body_err(Ulid::parse(&lower)),
                BodyError::TimestampOverflow {
                    ch: leading.to_ascii_lowercase(),
                    value
                }
            );
        }

        // `'7'` is the boundary: it still fits and must be accepted.
        assert!(Ulid::parse(&ulid_body_with_leading('7')).is_ok());
        assert_eq!(
            ok(TaskId::parse(&format!("t-{}", ulid_body_with_leading('7'))))
                .body()
                .chars()
                .next(),
            Some('7')
        );
    }

    #[test]
    fn mixed_case_forms_of_one_ulid_compare_hash_and_sort_identically() {
        const CANONICAL: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

        let upper = ok(TaskId::parse(&format!("t-{CANONICAL}")));
        let lower = ok(TaskId::parse(&format!(
            "t-{}",
            CANONICAL.to_ascii_lowercase()
        )));
        let mixed: String = CANONICAL
            .chars()
            .enumerate()
            .map(|(index, ch)| {
                if index % 2 == 0 {
                    ch.to_ascii_lowercase()
                } else {
                    ch.to_ascii_uppercase()
                }
            })
            .collect();
        let mixed = ok(TaskId::parse(&format!("t-{mixed}")));

        assert_eq!(lower, upper);
        assert_eq!(mixed, upper);
        assert_eq!(upper.to_string(), format!("t-{CANONICAL}"));
        assert_eq!(lower.to_json(), upper.to_json());
        assert_eq!(mixed.to_json(), upper.to_json());

        // `Eq`, `Hash`, and `Ord` all agree on the canonical uppercase form.
        let mut ordered = BTreeSet::new();
        ordered.insert(upper.clone());
        ordered.insert(lower.clone());
        ordered.insert(mixed.clone());
        assert_eq!(ordered.len(), 1);

        let mut hashed = HashSet::new();
        hashed.insert(upper.clone());
        hashed.insert(lower.clone());
        hashed.insert(mixed.clone());
        assert_eq!(hashed.len(), 1);

        // Canonical uppercase keeps parsed IDs ordered ahead of generated ones.
        let generated = TaskId::generate();
        assert!(upper < generated);
        assert!(lower < generated);
        assert!(mixed < generated);
    }

    #[test]
    fn slug_and_ulid_boundaries_are_disambiguated_for_plan_and_step() {
        // Exactly 26 Crockford-compatible lowercase characters whose leading
        // `'0'` sits inside the 48-bit timestamp range.
        let crockford_like = "0123456789abcdefghjkmnpqrs";
        assert_eq!(crockford_like.chars().count(), ULID_LEN);

        for kind in IdKind::ALL {
            assert_eq!(
                kind.slug_accepted(),
                matches!(kind, IdKind::Plan | IdKind::Step)
            );
        }

        let plan = ok(PlanId::parse(&format!("p-{crockford_like}")));
        assert!(plan.is_slug());
        assert!(!plan.is_ulid());
        assert_eq!(
            ok(PlanId::parse_canonical(&format!("p-{crockford_like}"))),
            plan
        );

        let step = ok(StepId::parse(&format!("s-{crockford_like}")));
        assert!(step.is_slug());
        assert!(!step.is_ulid());
        assert_eq!(
            ok(StepId::parse_canonical(&format!("s-{crockford_like}"))),
            step
        );

        // 25 and 27 characters are never ULIDs, but stay valid slugs.
        let short = &crockford_like[..ULID_LEN - 1];
        let long = format!("{crockford_like}0");
        assert!(ok(PlanId::parse(&format!("p-{short}"))).is_slug());
        assert!(ok(PlanId::parse(&format!("p-{long}"))).is_slug());

        // The uppercase spelling of the same body is a ULID, not a slug.
        let upper_body = crockford_like.to_ascii_uppercase();
        let ulid = ok(PlanId::parse(&format!("p-{upper_body}")));
        assert!(ulid.is_ulid());
        assert!(!ulid.is_slug());
        assert_eq!(ulid.to_string(), format!("p-{upper_body}"));

        // A leading character beyond `'7'` is never a ULID either.
        let zed = "z".repeat(ULID_LEN);
        let zed_slug = ok(StepId::parse(&format!("s-{zed}")));
        assert!(zed_slug.is_slug());
        assert!(!zed_slug.is_ulid());
    }

    #[test]
    fn parse_canonical_round_trips_every_entity_prefix() {
        fn assert_canonical<K: IdKindMarker>() {
            let id = EntityId::<K>::generate();
            let text = id.to_string();
            assert_eq!(ok(EntityId::<K>::parse_canonical(&text)), id);
            assert_eq!(ok(EntityId::<K>::parse(&text)), id);
            assert_eq!(EntityId::<K>::parse_canonical(&text).ok(), Some(id.clone()));
            assert_eq!(EntityId::<K>::parse_canonical(id.as_ref()).ok(), Some(id));
        }

        assert_canonical::<Task>();
        assert_canonical::<Plan>();
        assert_canonical::<Step>();
        assert_canonical::<ObjectHandle>();
        assert_canonical::<Snapshot>();
        assert_canonical::<CloneEntity>();
        assert_canonical::<ContextBundle>();
        assert_canonical::<KvLease>();
        assert_canonical::<Grant>();
        assert_canonical::<Event>();
        assert_canonical::<AuditRecord>();
    }

    #[test]
    fn parse_canonical_floors_apply_only_to_hex_bodies() {
        // Slugs are unaffected by the canonical hex floor.
        assert_eq!(
            ok(PlanId::parse_canonical("p-123")),
            ok(PlanId::parse("p-123"))
        );
        assert_eq!(
            ok(StepId::parse_canonical("s-01-install-nginx")),
            ok(StepId::parse("s-01-install-nginx"))
        );

        // ULID bodies are unaffected too.
        let ulid = ok(TaskId::parse_canonical("t-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert_eq!(ulid, ok(TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAV")));

        // Only hex bodies gain the eight-character canonical floor.
        assert!(ObjectHandleId::parse("objstore://q/9f3a").is_ok());
        assert!(ObjectHandleId::parse_canonical("objstore://q/9f3a").is_err());
        assert!(ObjectHandleId::parse_canonical("objstore://q/9f3a1b2c").is_ok());
    }

    #[test]
    fn from_body_applies_lenient_floors_per_kind() {
        assert_eq!(
            err(ObjectHandleId::from_body("9f")),
            invalid_body(IdKind::ObjectHandle, BodyError::TooShort { min: 4, got: 2 })
        );
        assert_eq!(
            ok(ObjectHandleId::from_body("9F3A")).to_string(),
            "objstore://q/9f3a"
        );
        assert_eq!(
            ok(TaskId::from_body("01arz3ndektsv4rrffq69g5fav")).to_string(),
            "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"
        );
        assert_eq!(
            ok(PlanId::from_body("01-install-nginx")).to_string(),
            "p-01-install-nginx"
        );
        assert_eq!(
            err(ObjectHandleId::from_body(&"a".repeat(MAX_HEX_LEN + 1))),
            invalid_body(
                IdKind::ObjectHandle,
                BodyError::TooLong {
                    max: MAX_HEX_LEN,
                    got: MAX_HEX_LEN + 1
                }
            )
        );
    }

    #[test]
    fn utf8_offsets_whitespace_and_echo_truncation_are_reported_correctly() {
        // `InvalidCharacter` reports a character index, never a byte offset.
        let slug = "abcé!".to_string();
        assert_eq!(slug.len(), 6);
        assert_eq!(
            err(PlanId::from_slug(&slug)),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 3, ch: 'é' }
            )
        );

        // `TooLong` counts characters, not UTF-8 bytes.
        let multibyte = "é".repeat(ULID_LEN + 1);
        assert_eq!(multibyte.len(), (ULID_LEN + 1) * 2);
        assert_eq!(
            body_err(Ulid::parse(&multibyte)),
            BodyError::TooLong {
                max: ULID_LEN,
                got: ULID_LEN + 1
            }
        );

        // Whitespace-only input is empty; padded input never matches a prefix.
        let task = ok(TaskId::parse("t-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert_eq!(err(TaskId::parse("   ")), IdError::Empty);
        assert_eq!(err(TaskId::parse("\t\n")), IdError::Empty);
        assert!(matches!(
            TaskId::parse(&format!(" {}", task)),
            Err(IdError::MissingPrefix { .. })
        ));
        assert!(matches!(
            TaskId::parse(&format!("{} ", task)),
            Err(IdError::InvalidBody { .. })
        ));

        // `MissingPrefix` echoes at most `ERROR_ECHO_MAX` characters plus an
        // ellipsis, for both ASCII and multi-byte input.
        let long_ascii = "x".repeat(ERROR_ECHO_MAX + 40);
        assert_eq!(
            err(TaskId::parse(&long_ascii)),
            IdError::MissingPrefix {
                expected: IdKind::Task,
                got: format!("{}…", "x".repeat(ERROR_ECHO_MAX))
            }
        );

        let long_multibyte = "é".repeat(ERROR_ECHO_MAX + 5);
        assert_eq!(
            err(TaskId::parse(&long_multibyte)),
            IdError::MissingPrefix {
                expected: IdKind::Task,
                got: format!("{}…", "é".repeat(ERROR_ECHO_MAX))
            }
        );

        // Exactly `ERROR_ECHO_MAX` characters is echoed in full, untruncated.
        let exact = "y".repeat(ERROR_ECHO_MAX);
        assert_eq!(
            err(TaskId::parse(&exact)),
            IdError::MissingPrefix {
                expected: IdKind::Task,
                got: exact
            }
        );
    }

    #[test]
    fn bridging_traits_agree_with_hash_and_eq_across_kinds() {
        let task = TaskId::generate();
        let plan = ok(PlanId::from_slug("01-install-nginx"));
        let handle = ObjectHandleId::generate();

        // `AsRef<str>` and `Borrow<str>` yield byte-identical canonical text.
        assert_eq!(task.as_ref(), task.as_str());
        assert_eq!(Borrow::<str>::borrow(&task), task.as_str());
        assert_eq!(plan.as_ref(), plan.as_str());
        assert_eq!(handle.as_ref(), handle.as_str());

        // `&str` lookups work on both map flavours for every kind exercised.
        let mut hashed: HashMap<TaskId, &'static str> = HashMap::new();
        hashed.insert(task.clone(), "task");
        assert_eq!(hashed.get(task.as_ref()), Some(&"task"));
        assert_eq!(hashed.get(Borrow::<str>::borrow(&task)), Some(&"task"));

        let mut ordered: BTreeMap<PlanId, &'static str> = BTreeMap::new();
        ordered.insert(plan.clone(), "plan");
        assert_eq!(ordered.get(plan.as_ref()), Some(&"plan"));

        let mut handles: HashMap<ObjectHandleId, u64> = HashMap::new();
        handles.insert(handle.clone(), 1);
        assert_eq!(handles.get(handle.as_ref()), Some(&1));

        // `TryFrom` accepts both owned and borrowed canonical text.
        assert_eq!(ok(TaskId::try_from(task.to_string())), task);
        assert_eq!(ok(TaskId::try_from(task.as_ref())), task);
        assert_eq!(ok(PlanId::try_from(plan.to_string())), plan);
        assert_eq!(ok(PlanId::try_from(plan.as_ref())), plan);
        assert_eq!(ok(ObjectHandleId::try_from(handle.to_string())), handle);
        assert_eq!(ok(ObjectHandleId::try_from(handle.as_ref())), handle);

        // Round-tripping through `String` never changes the canonical text.
        let task_text = task.to_string();
        assert_eq!(String::from(task.clone()), task_text);
        assert_eq!(ok(TaskId::try_from(task_text)), task);
        let plan_text = plan.to_string();
        assert_eq!(String::from(plan.clone()), plan_text);
        assert_eq!(ok(PlanId::try_from(plan_text)), plan);
        let handle_text = handle.to_string();
        assert_eq!(String::from(handle.clone()), handle_text);
        assert_eq!(ok(ObjectHandleId::try_from(handle_text)), handle);
    }

    #[test]
    fn json_edge_cases_fail_closed_without_losing_escapes() {
        // Escaped quotes and backslashes decode correctly and then fail as
        // identifier body errors, not as JSON errors.
        assert_eq!(
            err(PlanId::from_json("\"p-a\\\"b\"")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 1, ch: '"' }
            )
        );
        assert_eq!(
            err(PlanId::from_json("\"p-a\\\\b\"")),
            invalid_body(
                IdKind::Plan,
                BodyError::InvalidCharacter { index: 1, ch: '\\' }
            )
        );

        // Raw control characters are never valid inside a JSON string.
        for control in ['\u{0000}', '\u{001F}', '\n', '\t', '\r'] {
            assert_eq!(
                err(TaskId::from_json(&format!("\"t-{control}\""))),
                IdError::NotAJsonString
            );
        }

        // Unpaired surrogates in either direction are rejected.
        for lone in [
            "\"\\ud800\"",
            "\"\\udfff\"",
            "\"\\udc00\"",
            "\"\\ud83da\"",
            "\"a\\ud83d\"",
            "\"\\ud800\\ud800\"",
        ] {
            assert_eq!(err(TaskId::from_json(lone)), IdError::NotAJsonString);
        }

        // A valid surrogate pair decodes to exactly one character.
        assert_eq!(
            decode_json_string("\"\\ud83d\\ude00\""),
            Some("😀".to_string())
        );
        assert_eq!(
            decode_json_string("\"\\ud83d\\ude00\\ud83d\\ude01\""),
            Some("\u{1F600}\u{1F601}".to_string())
        );

        // Trailing garbage after the closing quote is never tolerated.
        let task = TaskId::generate();
        // Surrounding JSON whitespace is tolerated (RFC 8259); anything else
        // after the closing quote is rejected.
        assert_eq!(
            ok(TaskId::from_json(&format!("  {}  ", task.to_json()))),
            task
        );
        for trailing in [
            format!("{}{}", task.to_json(), task.to_json()),
            format!("{}]", task.to_json()),
            format!("{}\"x\"", task.to_json()),
        ] {
            assert_eq!(err(TaskId::from_json(&trailing)), IdError::NotAJsonString);
        }

        // `Ulid::from_json` shares the hardening and resolves escapes.
        let ulid = Ulid::generate();
        let escaped = ulid
            .to_base32()
            .chars()
            .map(|ch| format!("\\u{:04x}", ch as u32))
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(ok(Ulid::from_json(&format!("\"{escaped}\""))), ulid);
        assert_eq!(
            err(Ulid::from_json("\"\"")),
            IdError::InvalidUlid {
                reason: BodyError::Empty
            }
        );
        assert_eq!(err(Ulid::from_json("[]")), IdError::NotAJsonString);
        assert_eq!(err(Ulid::from_json("\"x\" \"y\"")), IdError::NotAJsonString);
        assert_eq!(err(Ulid::from_json("\"\\q\"")), IdError::NotAJsonString);
    }
}
