//! Paired wall-clock/monotonic timestamps and schema-version tags.
//!
//! Story: **ST-CORE.3** — "Implement timestamp and schema-version tag helpers"
//! (`TRD.md`: `FR-CORE-002`).
//!
//! # What this module provides
//!
//! * [`Timestamp`] — a paired snapshot of the wall clock and a monotonic
//!   counter, rendered as an RFC 3339 UTC string (nanosecond precision, always
//!   ending in `Z`) alongside an integer `mono_ns`.
//! * [`mono_ns`] — the monotonic nanosecond counter on its own.
//! * [`SchemaTag`] — a `<plane>.<entity>.v<major>` tag with a strict parser.
//! * [`SchemaError`] and [`Compatibility`] — typed failures for both halves.
//!
//! # Which clock
//!
//! [`mono_ns`] is Linux's `CLOCK_MONOTONIC`. It is the same for every process of a
//! machine and starts again at each boot, so it orders events from different daemons
//! within one boot (`DESIGN.md` §2.4.2). It stands still while the machine sleeps, and
//! never steps when the wall clock is corrected, as [`SystemTime`] can.
//!
//! Other systems are only good for developing on. There it counts from the first call
//! in each process, and two processes cannot be compared.
//!
//! # Leap seconds
//!
//! The wall clock is read through [`SystemTime`], which on Linux is POSIX
//! time: a Unix timestamp that **skips** leap seconds. Formatting is therefore
//! plain integer arithmetic on `wall_ns`, the seconds field is always
//! `00..=59`, and `23:59:60` can never be emitted. No leap-second table is
//! consulted or required.
//!
//! # Layout policy
//!
//! Nothing here touches `/bin` or `/usr/bin`. This module is pure in-memory
//! string and integer logic with no filesystem, socket, or root access.

use std::error::Error;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Nanoseconds in one second.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Seconds in one civil day.
const SECS_PER_DAY: u64 = 86_400;

/// Seconds in one civil hour.
const SECS_PER_HOUR: u64 = 3_600;

/// Seconds in one civil minute.
const SECS_PER_MINUTE: u64 = 60;

/// Days in a 400-year Gregorian cycle.
const DAYS_PER_CYCLE: i64 = 146_097;

/// Days from 0000-03-01 (the proleptic Gregorian cycle epoch) to 1970-01-01.
const DAYS_TO_UNIX_EPOCH: i64 = 719_468;

/// Number of dot-separated segments in a canonical schema tag.
const SCHEMA_SEGMENT_COUNT: usize = 3;

/// Zero-based index of the `<plane>` segment.
const PLANE_SEGMENT_INDEX: usize = 0;

/// Zero-based index of the `<entity>` segment.
const ENTITY_SEGMENT_INDEX: usize = 1;

/// Zero-based index of the `v<major>` segment.
const VERSION_SEGMENT_INDEX: usize = 2;

// ---------------------------------------------------------------------------
// Monotonic clock
// ---------------------------------------------------------------------------

/// Nanoseconds on the machine's monotonic clock.
///
/// Never decreases. Comparable between processes, but not across a reboot; see the
/// module documentation.
#[cfg(target_os = "linux")]
pub fn mono_ns() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let seconds = u64::try_from(now.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(now.tv_nsec).unwrap_or(0);
    // 584 years of uptime fit.
    seconds.saturating_mul(NANOS_PER_SEC).saturating_add(nanos)
}

/// Nanoseconds since the first call in this process.
///
/// Only a stand-in on development machines; see the module documentation.
#[cfg(not(target_os = "linux"))]
pub fn mono_ns() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static FIRST_CALL: OnceLock<Instant> = OnceLock::new();
    let elapsed = FIRST_CALL.get_or_init(Instant::now).elapsed().as_nanos();
    u64::try_from(elapsed).unwrap_or(u64::MAX)
}

/// Nanoseconds since the Unix epoch, clamped to `0` for a pre-1970 clock.
fn wall_ns_now() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

// ---------------------------------------------------------------------------
// Timestamp
// ---------------------------------------------------------------------------

/// A paired wall-clock and monotonic timestamp.
///
/// Every plane envelope that carries a `ts` field should carry the matching
/// `mono_ns` so that latency can be measured without trusting the wall clock.
///
/// # Examples
///
/// ```
/// use okham_core::schema::Timestamp;
///
/// let first = Timestamp::now();
/// let second = Timestamp::now();
///
/// assert!(first.to_rfc3339().ends_with('Z'));
/// assert!(second.mono_ns() >= first.mono_ns());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    wall_ns: u64,
    mono_ns: u64,
}

impl Timestamp {
    /// Snapshot the wall clock and the monotonic counter together.
    pub fn now() -> Self {
        Self {
            wall_ns: wall_ns_now(),
            mono_ns: mono_ns(),
        }
    }

    /// Build a timestamp from explicit components.
    ///
    /// Useful for replaying recorded events and for deterministic tests.
    pub fn from_parts(wall_ns: u64, mono_ns: u64) -> Self {
        Self { wall_ns, mono_ns }
    }

    /// Nanoseconds since the Unix epoch.
    pub fn wall_ns(&self) -> u64 {
        self.wall_ns
    }

    /// Monotonic nanoseconds since this process' first observation.
    pub fn mono_ns(&self) -> u64 {
        self.mono_ns
    }

    /// Render the wall clock as an RFC 3339 UTC string.
    ///
    /// The result is always exactly 30 characters, always carries nine
    /// fractional digits, and always ends in `Z` (never a numeric offset).
    pub fn to_rfc3339(&self) -> String {
        format_rfc3339_utc(self.wall_ns)
    }

    /// Render the pair as one JSON object: `{"ts":"…Z","mono_ns":N}`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ts\":{},\"mono_ns\":{}}}",
            json_quote(&self.to_rfc3339()),
            self.mono_ns
        )
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

/// Render `wall_ns` as `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`.
///
/// POSIX time counts no leap seconds, so `second` is a plain modulo-60
/// remainder and can never be `60`.
fn format_rfc3339_utc(wall_ns: u64) -> String {
    let total_secs = wall_ns / NANOS_PER_SEC;
    let nanos = wall_ns % NANOS_PER_SEC;
    let days = (total_secs / SECS_PER_DAY) as i64;
    let second_of_day = total_secs % SECS_PER_DAY;

    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / SECS_PER_HOUR;
    let minute = (second_of_day % SECS_PER_HOUR) / SECS_PER_MINUTE;
    let second = second_of_day % SECS_PER_MINUTE;

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

/// Convert a day count relative to 1970-01-01 into a proleptic Gregorian
/// `(year, month, day)` triple using Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + DAYS_TO_UNIX_EPOCH;
    let era = if z >= 0 { z } else { z - DAYS_PER_CYCLE + 1 } / DAYS_PER_CYCLE;
    let doe = (z - era * DAYS_PER_CYCLE) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

/// Render `text` as a JSON string literal.
fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => {
                out.push('\\');
                out.push('"');
            }
            '\\' => {
                out.push('\\');
                out.push('\\');
            }
            '\n' => {
                out.push('\\');
                out.push('n');
            }
            '\r' => {
                out.push('\\');
                out.push('r');
            }
            '\t' => {
                out.push('\\');
                out.push('t');
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Schema errors
// ---------------------------------------------------------------------------

/// Why a `<plane>.<entity>.v<major>` tag was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The input was empty or whitespace-only.
    Empty,
    /// Fewer than three dot-separated segments, so `.v<major>` is absent.
    MissingVersion {
        /// Number of segments that were present.
        got: usize,
    },
    /// More than three dot-separated segments (extra dots).
    TooManySegments {
        /// Number of segments that were present.
        got: usize,
    },
    /// A segment was empty, e.g. `planbus..v1` or `planbus.plan.`.
    EmptySegment {
        /// Zero-based index of the empty segment.
        index: usize,
    },
    /// A character outside `[a-z0-9_]` appeared in a plane, entity, or
    /// version segment. Uppercase input always lands here.
    InvalidCharacter {
        /// Zero-based index of the offending segment.
        segment: usize,
        /// Zero-based *character* position inside that segment.
        index: usize,
        /// The offending character.
        ch: char,
    },
    /// The version segment did not start with a lowercase `v`.
    MissingVersionPrefix {
        /// The offending version segment, verbatim.
        segment: String,
    },
    /// The version segment carried no digits, or a non-digit after the `v`.
    NonNumericMajor {
        /// The offending version segment, verbatim.
        segment: String,
    },
    /// The major version did not fit a `u32`.
    MajorOverflow {
        /// The offending version segment, verbatim.
        segment: String,
    },
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaError::Empty => write!(f, "schema tag is empty"),
            SchemaError::MissingVersion { got } => write!(
                f,
                "schema tag is missing the `.v<major>` segment: \
                 expected {SCHEMA_SEGMENT_COUNT} dot-separated segments, got {got}"
            ),
            SchemaError::TooManySegments { got } => write!(
                f,
                "schema tag has too many dot-separated segments: \
                 expected {SCHEMA_SEGMENT_COUNT}, got {got} (extra dots are not allowed)"
            ),
            SchemaError::EmptySegment { index } => write!(
                f,
                "schema tag segment {index} is empty \
                 (expected `<plane>.<entity>.v<major>`)"
            ),
            SchemaError::InvalidCharacter { segment, index, ch } => write!(
                f,
                "invalid character `{ch}` at segment {segment} position {index}: \
                 plane and entity segments accept only lowercase ASCII letters, \
                 digits, and `_`"
            ),
            SchemaError::MissingVersionPrefix { segment } => {
                write!(f, "version segment `{segment}` does not start with `v`")
            }
            SchemaError::NonNumericMajor { segment } => write!(
                f,
                "version segment `{segment}` does not carry a numeric major version"
            ),
            SchemaError::MajorOverflow { segment } => write!(
                f,
                "version segment `{segment}` overflows the 32-bit major version range"
            ),
        }
    }
}

impl Error for SchemaError {}

// ---------------------------------------------------------------------------
// Compatibility
// ---------------------------------------------------------------------------

/// Why two [`SchemaTag`] values are (or are not) interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compatibility {
    /// Same plane, same entity, same major version.
    Compatible,
    /// The `<plane>` segments differ.
    PlaneMismatch,
    /// The `<entity>` segments differ.
    EntityMismatch,
    /// The major versions differ; additive evolution never crosses a major.
    MajorMismatch {
        /// Major version of the receiver.
        ours: u32,
        /// Major version of the argument.
        theirs: u32,
    },
}

impl Compatibility {
    /// Whether the two tags may be exchanged without a schema negotiation.
    pub fn is_compatible(self) -> bool {
        matches!(self, Compatibility::Compatible)
    }
}

impl fmt::Display for Compatibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Compatibility::Compatible => f.write_str("compatible"),
            Compatibility::PlaneMismatch => write!(f, "plane mismatch"),
            Compatibility::EntityMismatch => write!(f, "entity mismatch"),
            Compatibility::MajorMismatch { ours, theirs } => {
                write!(f, "major version mismatch: {ours} vs {theirs}")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SchemaTag
// ---------------------------------------------------------------------------

/// A canonical `<plane>.<entity>.v<major>` schema tag.
///
/// Plane and entity segments accept only lowercase ASCII letters, digits, and
/// `_`. The major version is a non-negative decimal integer; `v0` is valid and
/// means "pre-release". The canonical text is stored verbatim, so
/// `parse(tag.as_str()) == tag` for every accepted input.
///
/// # Examples
///
/// ```
/// use okham_core::schema::{SchemaError, SchemaTag};
///
/// let tag = SchemaTag::parse("planbus.plan.v1").unwrap();
/// assert_eq!(tag.major(), 1);
///
/// // Same major: additive evolution is compatible.
/// assert!(tag.is_compatible_with(&SchemaTag::parse("planbus.plan.v1").unwrap()));
///
/// // A new major is not.
/// let next = SchemaTag::parse("planbus.plan.v2").unwrap();
/// assert!(!tag.is_compatible_with(&next));
///
/// // Uppercase anywhere is rejected.
/// assert!(matches!(
///     SchemaTag::parse("Planbus.plan.v1"),
///     Err(SchemaError::InvalidCharacter { .. })
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaTag {
    plane: String,
    entity: String,
    major: u32,
    text: String,
}

impl SchemaTag {
    /// Parse a canonical `<plane>.<entity>.v<major>` tag.
    pub fn parse(tag: &str) -> Result<Self, SchemaError> {
        if tag.trim().is_empty() {
            return Err(SchemaError::Empty);
        }

        let segments: Vec<&str> = tag.split('.').collect();
        if segments.len() < SCHEMA_SEGMENT_COUNT {
            return Err(SchemaError::MissingVersion {
                got: segments.len(),
            });
        }
        if segments.len() > SCHEMA_SEGMENT_COUNT {
            return Err(SchemaError::TooManySegments {
                got: segments.len(),
            });
        }

        let plane = validate_name_segment(segments[PLANE_SEGMENT_INDEX], PLANE_SEGMENT_INDEX)?;
        let entity = validate_name_segment(segments[ENTITY_SEGMENT_INDEX], ENTITY_SEGMENT_INDEX)?;
        let major = parse_version_segment(segments[VERSION_SEGMENT_INDEX])?;

        Ok(Self {
            plane,
            entity,
            major,
            text: tag.to_string(),
        })
    }

    /// Build a tag from validated parts, rendering the canonical text.
    pub fn new(plane: &str, entity: &str, major: u32) -> Result<Self, SchemaError> {
        let plane = validate_name_segment(plane, PLANE_SEGMENT_INDEX)?;
        let entity = validate_name_segment(entity, ENTITY_SEGMENT_INDEX)?;
        Ok(Self {
            text: format!("{plane}.{entity}.v{major}"),
            plane,
            entity,
            major,
        })
    }

    /// The `<plane>` segment, e.g. `planbus`.
    pub fn plane(&self) -> &str {
        &self.plane
    }

    /// The `<entity>` segment, e.g. `plan`.
    pub fn entity(&self) -> &str {
        &self.entity
    }

    /// The major version, e.g. `1` for `planbus.plan.v1`.
    pub fn major(&self) -> u32 {
        self.major
    }

    /// The full canonical text, including the version segment.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether `other` describes the same schema at the same major version.
    ///
    /// Additive evolution inside one major version stays compatible; crossing
    /// a major boundary — in either direction — never does.
    pub fn is_compatible_with(&self, other: &SchemaTag) -> bool {
        self.compatibility_with(other).is_compatible()
    }

    /// The reason two tags are or are not interchangeable.
    pub fn compatibility_with(&self, other: &SchemaTag) -> Compatibility {
        if self.plane != other.plane {
            return Compatibility::PlaneMismatch;
        }
        if self.entity != other.entity {
            return Compatibility::EntityMismatch;
        }
        if self.major != other.major {
            return Compatibility::MajorMismatch {
                ours: self.major,
                theirs: other.major,
            };
        }
        Compatibility::Compatible
    }
}

impl fmt::Display for SchemaTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for SchemaTag {
    type Err = SchemaError;

    fn from_str(tag: &str) -> Result<Self, Self::Err> {
        Self::parse(tag)
    }
}

impl AsRef<str> for SchemaTag {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// Validate one `<plane>` or `<entity>` segment.
fn validate_name_segment(segment: &str, index: usize) -> Result<String, SchemaError> {
    if segment.is_empty() {
        return Err(SchemaError::EmptySegment { index });
    }
    for (position, ch) in segment.chars().enumerate() {
        if !is_name_char(ch) {
            return Err(SchemaError::InvalidCharacter {
                segment: index,
                index: position,
                ch,
            });
        }
    }
    Ok(segment.to_string())
}

/// Whether `ch` may appear in a plane or entity segment.
fn is_name_char(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'
}

/// Validate the `v<major>` segment and return the major version.
fn parse_version_segment(segment: &str) -> Result<u32, SchemaError> {
    if segment.is_empty() {
        return Err(SchemaError::EmptySegment {
            index: VERSION_SEGMENT_INDEX,
        });
    }

    let mut chars = segment.chars();
    // `segment` is non-empty here, so `next()` always yields `Some`.
    let first = match chars.next() {
        Some(ch) => ch,
        None => {
            return Err(SchemaError::EmptySegment {
                index: VERSION_SEGMENT_INDEX,
            })
        }
    };

    if first != 'v' {
        if is_name_char(first) {
            return Err(SchemaError::MissingVersionPrefix {
                segment: segment.to_string(),
            });
        }
        return Err(SchemaError::InvalidCharacter {
            segment: VERSION_SEGMENT_INDEX,
            index: 0,
            ch: first,
        });
    }

    let digits = chars.as_str();
    if digits.is_empty() {
        return Err(SchemaError::NonNumericMajor {
            segment: segment.to_string(),
        });
    }
    for (position, ch) in digits.chars().enumerate() {
        if ch.is_ascii_digit() {
            continue;
        }
        if ch.is_ascii_uppercase() {
            return Err(SchemaError::InvalidCharacter {
                segment: VERSION_SEGMENT_INDEX,
                index: position + 1,
                ch,
            });
        }
        return Err(SchemaError::NonNumericMajor {
            segment: segment.to_string(),
        });
    }

    digits
        .parse::<u32>()
        .map_err(|_| SchemaError::MajorOverflow {
            segment: segment.to_string(),
        })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    fn ok<T: fmt::Debug, E: fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected Ok, got error: {error:?}"),
        }
    }

    fn err<T: fmt::Debug, E: fmt::Debug>(result: Result<T, E>) -> E {
        match result {
            Ok(value) => panic!("expected Err, got value: {value:?}"),
            Err(error) => error,
        }
    }

    /// Nanoseconds since the Unix epoch, read straight from `SystemTime`.
    fn wall_ns() -> u64 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX),
            Err(_) => 0,
        }
    }

    macro_rules! field {
        ($text:expr, $ty:ty, $what:expr) => {
            match $text.parse::<$ty>() {
                Ok(value) => value,
                Err(_) => panic!("{} is not numeric: `{}`", $what, $text),
            }
        };
    }

    /// Split the fixed-width RFC 3339 UTC form produced by [`Timestamp`].
    fn split_rfc3339_utc(text: &str) -> (i64, u32, u32, u32, u32, u32, u64) {
        assert_eq!(text.chars().count(), 30, "{text} is not 30 characters wide");
        assert!(text.ends_with('Z'), "{text} must end in `Z`");

        let body = &text[..text.len() - 1];
        let (date, clock) = match body.split_once('T') {
            Some(parts) => parts,
            None => panic!("{text} is missing the `T` date/time separator"),
        };

        let date_parts: Vec<&str> = date.split('-').collect();
        assert_eq!(date_parts.len(), 3, "{date} is not `YYYY-MM-DD`");
        let year = field!(date_parts[0], i64, "year");
        let month = field!(date_parts[1], u32, "month");
        let day = field!(date_parts[2], u32, "day");

        let (time, nanos) = match clock.split_once('.') {
            Some(parts) => parts,
            None => panic!("{text} is missing the fractional-second separator"),
        };
        let time_parts: Vec<&str> = time.split(':').collect();
        assert_eq!(time_parts.len(), 3, "{time} is not `HH:MM:SS`");
        let hour = field!(time_parts[0], u32, "hour");
        let minute = field!(time_parts[1], u32, "minute");
        let second = field!(time_parts[2], u32, "second");
        assert_eq!(
            nanos.len(),
            9,
            "{text} must carry exactly 9 fractional digits"
        );
        let nanos = field!(nanos, u64, "fractional seconds");

        (year, month, day, hour, minute, second, nanos)
    }

    // -----------------------------------------------------------------------
    // Acceptance criterion 1 — RFC 3339 UTC paired with integer mono_ns
    // -----------------------------------------------------------------------

    #[test]
    fn now_pairs_a_recent_wall_clock_with_a_monotonic_counter() {
        let before = wall_ns();
        let stamp = Timestamp::now();
        let after = wall_ns();

        assert!(stamp.wall_ns() >= before, "wall clock went backwards");
        assert!(stamp.wall_ns() <= after, "wall clock overshot");

        let text = stamp.to_rfc3339();
        assert!(text.ends_with('Z'), "{text} must end in `Z`");
        assert_eq!(text.chars().count(), 30);
        let (_, _, _, hour, minute, second, _) = split_rfc3339_utc(&text);
        assert!(hour <= 23 && minute <= 59 && second <= 59);
    }

    #[test]
    fn rfc3339_formatting_is_exact_for_known_instants() {
        let cases = [
            (0_u64, "1970-01-01T00:00:00.000000000Z"),
            (1_000_000_000, "2001-09-09T01:46:40.000000000Z"),
            (951_782_400, "2000-02-29T00:00:00.000000000Z"),
            (951_868_800, "2000-03-01T00:00:00.000000000Z"),
            (1_483_228_800, "2017-01-01T00:00:00.000000000Z"),
            (1_700_000_000, "2023-11-14T22:13:20.000000000Z"),
            (1_704_067_200, "2024-01-01T00:00:00.000000000Z"),
            (4_102_444_800, "2100-01-01T00:00:00.000000000Z"),
        ];
        for (wall_secs, expected) in cases {
            let stamp = Timestamp::from_parts(wall_secs * NANOS_PER_SEC, 0);
            assert_eq!(stamp.to_rfc3339(), expected);
            assert_eq!(stamp.to_string(), expected);
        }

        // Nanosecond precision survives the round trip through the formatter.
        let stamp = Timestamp::from_parts(1_700_000_000_123_456_789, 0);
        assert_eq!(stamp.to_rfc3339(), "2023-11-14T22:13:20.123456789Z");
    }

    #[test]
    fn rfc3339_output_never_encodes_a_leap_second() {
        // POSIX time skips leap seconds, so the seconds field is plain
        // modulo-60 arithmetic and `23:59:60` is unreachable.
        let boundaries = [
            1_483_228_799_u64, // 2016-12-31T23:59:59Z
            1_483_228_800,     // 2017-01-01T00:00:00Z (skipped leap second)
            1_483_228_801,
            1_577_836_799, // 2019-12-31T23:59:59Z
            1_577_836_800, // 2020-01-01T00:00:00Z
        ];
        for base in boundaries {
            for offset in 0..3_u64 {
                let stamp = Timestamp::from_parts((base + offset) * NANOS_PER_SEC, 0);
                let text = stamp.to_rfc3339();
                let (_, _, _, hour, minute, second, _) = split_rfc3339_utc(&text);
                assert!(second <= 59, "{text} encoded a leap second");
                assert!(hour <= 23 && minute <= 59, "{text} is out of range");
            }
        }

        // The instant immediately after the 2016-12-31 leap second is
        // 00:00:00 of the next day, never 23:59:60.
        assert_eq!(
            Timestamp::from_parts(1_483_228_800 * NANOS_PER_SEC, 0).to_rfc3339(),
            "2017-01-01T00:00:00.000000000Z"
        );

        // A dense sweep across one full civil day keeps the invariant honest.
        for second in 0..SECS_PER_DAY {
            let text = Timestamp::from_parts(second * NANOS_PER_SEC, 0).to_rfc3339();
            assert!(!text.contains(":60"), "{text} encoded a leap second");
        }
    }

    #[test]
    fn mono_ns_advances_and_never_goes_backwards() {
        let first = mono_ns();
        thread::sleep(Duration::from_millis(2));
        let second = mono_ns();
        assert!(second > first, "mono_ns must advance with elapsed time");

        let mut previous = mono_ns();
        for _ in 0..256 {
            let current = mono_ns();
            assert!(current >= previous, "mono_ns must never step backwards");
            previous = current;
        }
    }

    #[test]
    fn timestamp_now_never_regresses_on_the_monotonic_axis() {
        let mut previous = Timestamp::now();
        for _ in 0..64 {
            let current = Timestamp::now();
            assert!(
                current.mono_ns() >= previous.mono_ns(),
                "mono_ns must never step backwards"
            );
            previous = current;
        }
    }

    #[test]
    fn timestamp_serializes_as_ts_plus_mono_ns() {
        let stamp = Timestamp::from_parts(1_700_000_000_123_456_789, 42);
        assert_eq!(
            stamp.to_json(),
            "{\"ts\":\"2023-11-14T22:13:20.123456789Z\",\"mono_ns\":42}"
        );

        let zero = Timestamp::from_parts(0, 0);
        assert_eq!(
            zero.to_json(),
            "{\"ts\":\"1970-01-01T00:00:00.000000000Z\",\"mono_ns\":0}"
        );
    }

    #[test]
    fn timestamp_orders_by_wall_clock_then_monotonic() {
        let a = Timestamp::from_parts(10, 5);
        let b = Timestamp::from_parts(10, 9);
        let c = Timestamp::from_parts(11, 0);
        assert!(a < b);
        assert!(b < c);
        assert_eq!(a.wall_ns(), 10);
        assert_eq!(a.mono_ns(), 5);
    }

    // -----------------------------------------------------------------------
    // Acceptance criterion 2 — SchemaTag syntax enforcement
    // -----------------------------------------------------------------------

    #[test]
    fn schema_tag_parse_accepts_canonical_tags() {
        let cases = [
            ("planbus.plan.v1", "planbus", "plan", 1_u32),
            ("databus.record.v1", "databus", "record", 1),
            ("databus.summary.v1", "databus", "summary", 1),
            ("objstore.query_result.v1", "objstore", "query_result", 1),
            ("caps.taint.v1", "caps", "taint", 1),
            ("raw.lines.v1", "raw", "lines", 1),
            ("apt.package_action.v1", "apt", "package_action", 1),
            ("ctxmgr.kv_lease.v1", "ctxmgr", "kv_lease", 1),
            ("rollback.gc_policy.v1", "rollback", "gc_policy", 1),
            ("audit.record.v1", "audit", "record", 1),
            ("planbus.plan.v10", "planbus", "plan", 10),
        ];
        for (text, plane, entity, major) in cases {
            let tag = ok(SchemaTag::parse(text));
            assert_eq!(tag.as_str(), text);
            assert_eq!(tag.plane(), plane);
            assert_eq!(tag.entity(), entity);
            assert_eq!(tag.major(), major);
        }
    }

    #[test]
    fn schema_tag_accepts_v0_major() {
        let tag = ok(SchemaTag::parse("planbus.plan.v0"));
        assert_eq!(tag.major(), 0);
        assert_eq!(tag.as_str(), "planbus.plan.v0");
        assert!(tag.is_compatible_with(&ok(SchemaTag::parse("planbus.plan.v0"))));
        assert!(!tag.is_compatible_with(&ok(SchemaTag::parse("planbus.plan.v1"))));

        let built = ok(SchemaTag::new("raw", "lines", 0));
        assert_eq!(built.as_str(), "raw.lines.v0");
    }

    #[test]
    fn schema_tag_rejects_missing_version_part() {
        assert_eq!(err(SchemaTag::parse("")), SchemaError::Empty);
        assert_eq!(err(SchemaTag::parse("   ")), SchemaError::Empty);
        assert_eq!(
            err(SchemaTag::parse("planbus")),
            SchemaError::MissingVersion { got: 1 }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan")),
            SchemaError::MissingVersion { got: 2 }
        );
        assert_eq!(
            err(SchemaTag::parse(".")),
            SchemaError::MissingVersion { got: 2 }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.1")),
            SchemaError::MissingVersionPrefix {
                segment: "1".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan._1")),
            SchemaError::MissingVersionPrefix {
                segment: "_1".to_string()
            }
        );
    }

    #[test]
    fn schema_tag_rejects_uppercase_anywhere() {
        for text in [
            "Planbus.plan.v1",
            "planbus.Plan.v1",
            "planbus.plan.V1",
            "PLANBUS.PLAN.V1",
            "planbus.plan.v1A",
            "PlanBus.Plan.V10",
        ] {
            assert!(
                matches!(
                    err(SchemaTag::parse(text)),
                    SchemaError::InvalidCharacter { .. }
                ),
                "{text} must be rejected as an invalid character"
            );
        }
    }

    #[test]
    fn schema_tag_rejects_non_numeric_major() {
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v")),
            SchemaError::NonNumericMajor {
                segment: "v".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.vx")),
            SchemaError::NonNumericMajor {
                segment: "vx".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v1a")),
            SchemaError::NonNumericMajor {
                segment: "v1a".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v-1")),
            SchemaError::NonNumericMajor {
                segment: "v-1".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v1.5")),
            SchemaError::TooManySegments { got: 4 }
        );
    }

    #[test]
    fn schema_tag_rejects_empty_segments() {
        assert_eq!(
            err(SchemaTag::parse(".plan.v1")),
            SchemaError::EmptySegment { index: 0 }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus..v1")),
            SchemaError::EmptySegment { index: 1 }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.")),
            SchemaError::EmptySegment { index: 2 }
        );
        assert_eq!(
            err(SchemaTag::parse("..")),
            SchemaError::EmptySegment { index: 0 }
        );
    }

    #[test]
    fn schema_tag_rejects_extra_dots() {
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v1.extra")),
            SchemaError::TooManySegments { got: 4 }
        );
        assert_eq!(
            err(SchemaTag::parse("a.b.c.d.e")),
            SchemaError::TooManySegments { got: 5 }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v1.")),
            SchemaError::TooManySegments { got: 4 }
        );
    }

    #[test]
    fn schema_tag_rejects_whitespace_and_outside_charset() {
        assert_eq!(
            err(SchemaTag::parse(" planbus.plan.v1")),
            SchemaError::InvalidCharacter {
                segment: 0,
                index: 0,
                ch: ' '
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v1 ")),
            SchemaError::NonNumericMajor {
                segment: "v1 ".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("plan-bus.plan.v1")),
            SchemaError::InvalidCharacter {
                segment: 0,
                index: 4,
                ch: '-'
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus/plan.v1")),
            // Split on '.' yields two segments before any character check:
            // the version segment is still missing.
            SchemaError::MissingVersion { got: 2 }
        );
        assert_eq!(
            err(SchemaTag::parse("plañbus.plan.v1")),
            SchemaError::InvalidCharacter {
                segment: 0,
                index: 3,
                ch: 'ñ'
            }
        );
    }

    #[test]
    fn schema_tag_rejects_major_overflow() {
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v4294967296")),
            SchemaError::MajorOverflow {
                segment: "v4294967296".to_string()
            }
        );
        assert_eq!(
            err(SchemaTag::parse("planbus.plan.v99999999999999999999")),
            SchemaError::MajorOverflow {
                segment: "v99999999999999999999".to_string()
            }
        );
        // The largest representable major still parses.
        assert_eq!(
            ok(SchemaTag::parse("planbus.plan.v4294967295")).major(),
            u32::MAX
        );
    }

    #[test]
    fn schema_tag_new_builds_canonical_text() {
        let tag = ok(SchemaTag::new("planbus", "plan", 1));
        assert_eq!(tag.as_str(), "planbus.plan.v1");
        assert_eq!(ok(SchemaTag::parse(tag.as_str())), tag);

        assert_eq!(
            err(SchemaTag::new("Planbus", "plan", 1)),
            SchemaError::InvalidCharacter {
                segment: 0,
                index: 0,
                ch: 'P'
            }
        );
        assert_eq!(
            err(SchemaTag::new("planbus", "", 1)),
            SchemaError::EmptySegment { index: 1 }
        );
        assert_eq!(
            err(SchemaTag::new("", "plan", 1)),
            SchemaError::EmptySegment { index: 0 }
        );
    }

    #[test]
    fn schema_tag_round_trips_through_display_and_from_str() {
        let tag = ok(SchemaTag::parse("objstore.query_result.v1"));
        assert_eq!(tag.to_string(), "objstore.query_result.v1");
        assert_eq!(ok(tag.as_str().parse::<SchemaTag>()), tag);
        assert_eq!(tag.as_ref(), "objstore.query_result.v1");
    }

    // -----------------------------------------------------------------------
    // Acceptance criterion 3 — major-version compatibility
    // -----------------------------------------------------------------------

    #[test]
    fn compatibility_allows_same_major_evolution() {
        let v1 = ok(SchemaTag::parse("planbus.plan.v1"));
        let v1_again = ok(SchemaTag::parse("planbus.plan.v1"));
        assert!(v1.is_compatible_with(&v1_again));
        assert_eq!(v1.compatibility_with(&v1_again), Compatibility::Compatible);

        // Additive evolution inside one major version keeps the tag identical.
        let extended = ok(SchemaTag::new("planbus", "plan", 1));
        assert!(v1.is_compatible_with(&extended));
        assert!(extended.is_compatible_with(&v1));
    }

    #[test]
    fn compatibility_rejects_mismatched_major_versions() {
        let v0 = ok(SchemaTag::parse("planbus.plan.v0"));
        let v1 = ok(SchemaTag::parse("planbus.plan.v1"));
        let v2 = ok(SchemaTag::parse("planbus.plan.v2"));

        assert!(!v1.is_compatible_with(&v2));
        assert_eq!(
            v1.compatibility_with(&v2),
            Compatibility::MajorMismatch { ours: 1, theirs: 2 }
        );
        assert_eq!(
            v2.compatibility_with(&v1),
            Compatibility::MajorMismatch { ours: 2, theirs: 1 }
        );
        assert!(!v0.is_compatible_with(&v1));
        assert!(!v1.is_compatible_with(&v0));
        assert!(v0.is_compatible_with(&ok(SchemaTag::parse("planbus.plan.v0"))));
    }

    #[test]
    fn compatibility_rejects_plane_and_entity_mismatch() {
        let plan = ok(SchemaTag::parse("planbus.plan.v1"));
        let summary = ok(SchemaTag::parse("planbus.summary.v1"));
        let databus_plan = ok(SchemaTag::parse("databus.plan.v1"));

        assert_eq!(
            plan.compatibility_with(&summary),
            Compatibility::EntityMismatch
        );
        assert_eq!(
            plan.compatibility_with(&databus_plan),
            Compatibility::PlaneMismatch
        );
        assert!(!plan.is_compatible_with(&summary));
        assert!(!plan.is_compatible_with(&databus_plan));
    }

    #[test]
    fn compatibility_is_symmetric_and_displayable() {
        let v1 = ok(SchemaTag::parse("planbus.plan.v1"));
        let v2 = ok(SchemaTag::parse("planbus.plan.v2"));

        assert_eq!(
            v1.compatibility_with(&v2).is_compatible(),
            v2.compatibility_with(&v1).is_compatible()
        );
        assert_eq!(Compatibility::Compatible.to_string(), "compatible");
        assert_eq!(Compatibility::PlaneMismatch.to_string(), "plane mismatch");
        assert_eq!(Compatibility::EntityMismatch.to_string(), "entity mismatch");
        assert_eq!(
            Compatibility::MajorMismatch { ours: 1, theirs: 2 }.to_string(),
            "major version mismatch: 1 vs 2"
        );
    }

    // -----------------------------------------------------------------------
    // Error surface
    // -----------------------------------------------------------------------

    #[test]
    fn schema_error_messages_name_the_failing_part() {
        assert_eq!(SchemaError::Empty.to_string(), "schema tag is empty");
        assert!(SchemaError::MissingVersion { got: 2 }
            .to_string()
            .contains("missing"));
        assert!(SchemaError::TooManySegments { got: 4 }
            .to_string()
            .contains("too many"));
        assert!(SchemaError::EmptySegment { index: 1 }
            .to_string()
            .contains("segment 1"));
        assert!(SchemaError::InvalidCharacter {
            segment: 0,
            index: 3,
            ch: 'ñ'
        }
        .to_string()
        .contains('ñ'));
        assert!(SchemaError::MissingVersionPrefix {
            segment: "1".to_string()
        }
        .to_string()
        .contains("`1`"));
        assert!(SchemaError::NonNumericMajor {
            segment: "vx".to_string()
        }
        .to_string()
        .contains("`vx`"));
        assert!(SchemaError::MajorOverflow {
            segment: "v99999999999999999999".to_string()
        }
        .to_string()
        .contains("overflow"));
    }

    #[test]
    fn schema_error_is_a_std_error() {
        let error: &dyn std::error::Error = &SchemaError::Empty;
        assert!(!error.to_string().is_empty());
    }
}
