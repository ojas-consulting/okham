//! Canonical `caps.taint.v1` taint value types and pure lattice math.
//!
//! Story: **ST-CORE.4** — "Define canonical taint value types and pure lattice
//! math" (`TRD.md`: `FR-CORE-002`, `FR-CAP-005`, `FR-CAP-006`).
//!
//! # What this module provides
//!
//! * [`TaintLevel`] — the five ordered levels, `trusted_system` (0) through
//!   `restricted_secret` (4).
//! * [`LevelMask`] — a `u16` bitset that holds *several* levels at once, for
//!   the multi-level taint sets that pipelines produce.
//! * [`TaintLabel`] and [`LabelFlags`] — the three orthogonal `u32` labels
//!   (`secret`, `pii`, `untrusted_text`) at fixed bit positions.
//! * [`Taint`] — the canonical value every plane carries, together with the
//!   monotonic lattice join [`Taint::join`].
//! * [`MinimalTaint`] and [`Taint::normalize`] — the minimal-to-canonical
//!   normalizer for the `SPEC.md` §8 tag shape.
//!
//! # The lattice
//!
//! Join is the least upper bound of two taints:
//!
//! * **level** — the maximum of the two input levels;
//! * **levels** — the union of the two level bitmasks;
//! * **labels** — the union of the two label bitmasks;
//! * **verdict** — the shared verdict, or `data-only` when the two disagree;
//! * **source** and **url** — those of the most tainted input that has any.
//!
//! Join therefore never lowers a level and never drops a label. It is
//! associative, commutative, and idempotent for every field, so a pipeline gets
//! the same taint whatever order it reads its inputs in. [`Taint::trusted_system`]
//! is the bottom element and [`TaintLevel::RestrictedSecret`] the top level.
//!
//! A joined taint names one origin, not all of them. The full history of a
//! value belongs in `derivation_chain`, which `capsd` maintains (`DESIGN.md`
//! §3.6.3).
//!
//! # Bit positions
//!
//! `caps.taint.v1` fixes the label bit positions so a taint written by one
//! plane can be read by another without a negotiation:
//!
//! | label | bit | value |
//! |-------|-----|-------|
//! | `secret` | 0 | `0x1` |
//! | `pii` | 1 | `0x2` |
//! | `untrusted_text` | 2 | `0x4` |
//!
//! Bits 3..=31 are reserved for labels introduced by a future *major* version
//! of `caps.taint.v1`; they must be appended, never reused. The same rule
//! applies to the `u16` level mask: bits 0..=4 name the five levels and bits
//! 5..=15 are reserved.
//!
//! # Level names
//!
//! The names and their numbers come from `TRD.md` §1.3 and the lattice table in
//! `DESIGN.md` §3.6.3. Both are part of the wire format: other planes compare
//! levels by name as well as by number, so neither may change within `v1`.
//!
//! # Why there is no JSON parser here
//!
//! Decoding the §8 tag out of a wire frame is
//! the job of the plane crates (ST-DAT.4 schemas, ST-CAP.8 ingest tagger);
//! this module is the pure value type they all share. [`Taint::to_json`]
//! renders the canonical form, and nothing here reads a socket, a file, or
//! anything under `/bin` or `/usr/bin`.

use crate::ipc::{to_json_string, Json};
use std::fmt;
use std::ops::{BitOr, BitOrAssign};
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The canonical schema tag for every value in this module.
pub const SCHEMA_TAG: &str = "caps.taint.v1";

/// Number of ordered taint levels in `caps.taint.v1`.
pub const LEVEL_COUNT: usize = 5;

/// Number of orthogonal taint labels in `caps.taint.v1`.
pub const LABEL_COUNT: usize = 3;

/// Bit position of the `secret` label.
pub const LABEL_SECRET_BIT: u32 = 1 << 0;

/// Bit position of the `pii` label.
pub const LABEL_PII_BIT: u32 = 1 << 1;

/// Bit position of the `untrusted_text` label.
pub const LABEL_UNTRUSTED_TEXT_BIT: u32 = 1 << 2;

/// Every label bit defined by `caps.taint.v1`.
pub const LABEL_BITS_ALL: u32 = LABEL_SECRET_BIT | LABEL_PII_BIT | LABEL_UNTRUSTED_TEXT_BIT;

/// Bits reserved for labels added by a future major version.
pub const LABEL_BITS_RESERVED: u32 = !LABEL_BITS_ALL;

/// The verdict `SPEC.md` §8 attaches to external web content.
pub const VERDICT_DATA_ONLY: &str = "data-only";

// ---------------------------------------------------------------------------
// TaintLevel
// ---------------------------------------------------------------------------

/// The five ordered taint levels of `caps.taint.v1`.
///
/// The discriminants are the wire format: `trusted_system` is `0` and
/// `restricted_secret` is `4`, with `external` at `3` as required by the
/// `SPEC.md` §8 minimal tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TaintLevel {
    /// Verified data produced by the OS or a trusted plane.
    TrustedSystem = 0,
    /// An authenticated human operator's prompt or signed config.
    UserHuman = 1,
    /// Agent-authored notes derived solely from levels 0 and 1.
    AgentInternal = 2,
    /// Data from outside: web pages, mail, foreign files, other agents.
    External = 3,
    /// Data carrying secrets or personal information.
    RestrictedSecret = 4,
}

impl TaintLevel {
    /// Every level, in ascending order.
    pub const ALL: [TaintLevel; LEVEL_COUNT] = [
        TaintLevel::TrustedSystem,
        TaintLevel::UserHuman,
        TaintLevel::AgentInternal,
        TaintLevel::External,
        TaintLevel::RestrictedSecret,
    ];

    /// The numeric level, which is also the wire-format value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a numeric level, rejecting anything outside `0..=4`.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(TaintLevel::TrustedSystem),
            1 => Some(TaintLevel::UserHuman),
            2 => Some(TaintLevel::AgentInternal),
            3 => Some(TaintLevel::External),
            4 => Some(TaintLevel::RestrictedSecret),
            _ => None,
        }
    }

    /// The canonical lowercase name used on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            TaintLevel::TrustedSystem => "trusted_system",
            TaintLevel::UserHuman => "user_human",
            TaintLevel::AgentInternal => "agent_internal",
            TaintLevel::External => "external",
            TaintLevel::RestrictedSecret => "restricted_secret",
        }
    }

    /// Look a level up by its canonical lowercase name.
    ///
    /// Matching is exact: `External` and ` external` are both rejected, so a
    /// misspelled or case-shifted tag fails closed instead of silently
    /// downgrading.
    pub fn from_name(name: &str) -> Option<Self> {
        TaintLevel::ALL
            .into_iter()
            .find(|level| level.name() == name)
    }

    /// The single bit this level occupies inside a [`LevelMask`].
    pub const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }

    /// Whether `self` is at least as tainted as `other`.
    pub const fn is_at_least(self, other: TaintLevel) -> bool {
        (self as u8) >= (other as u8)
    }
}

impl fmt::Display for TaintLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for TaintLevel {
    type Err = TaintError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::from_name(name).ok_or_else(|| TaintError::UnknownTaintName {
            name: name.to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// LevelMask
// ---------------------------------------------------------------------------

/// A `u16` bitset of [`TaintLevel`]s.
///
/// A single taint usually names one level, but a pipeline that merges several
/// sources can legitimately carry a *set* of levels. The mask keeps that set
/// alongside the derived maximum so no information is lost when taint is
/// joined. Bits 0..=4 name the five levels; bits 5..=15 are reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LevelMask(u16);

impl LevelMask {
    /// The bottom of the level lattice: no levels at all.
    pub const EMPTY: Self = Self(0);

    /// Every level bit defined by `caps.taint.v1`.
    pub const ALL: Self = Self((1u16 << LEVEL_COUNT) - 1);

    /// Wrap raw bits without checking the reserved range.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// The raw `u16` bitset.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// A mask holding exactly one level.
    pub const fn from_level(level: TaintLevel) -> Self {
        Self(level.bit())
    }

    /// Whether no level is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `level` is a member of the set.
    pub const fn contains(self, level: TaintLevel) -> bool {
        self.0 & level.bit() != 0
    }

    /// Add `level` to the set.
    pub const fn insert(self, level: TaintLevel) -> Self {
        Self(self.0 | level.bit())
    }

    /// Remove `level` from the set.
    pub const fn remove(self, level: TaintLevel) -> Self {
        Self(self.0 & !level.bit())
    }

    /// Least upper bound of two masks: the union of their bits.
    pub const fn join(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The highest level in the set, or `None` when the mask is empty.
    pub const fn max_level(self) -> Option<TaintLevel> {
        let mut index = LEVEL_COUNT;
        while index > 0 {
            index -= 1;
            if self.0 & (1u16 << index) != 0 {
                if let Some(level) = TaintLevel::from_u8(index as u8) {
                    return Some(level);
                }
            }
        }
        None
    }

    /// Reserved bits (5..=15) that a future major version may claim.
    pub const fn reserved_bits(self) -> u16 {
        self.0 & !Self::ALL.0
    }

    /// Whether no reserved bit is set.
    pub const fn is_canonical(self) -> bool {
        self.reserved_bits() == 0
    }

    /// The set members in ascending order.
    pub fn levels(self) -> Vec<TaintLevel> {
        TaintLevel::ALL
            .iter()
            .copied()
            .filter(|level| self.contains(*level))
            .collect()
    }

    /// How many levels the set holds.
    pub fn count(self) -> usize {
        self.levels().len()
    }
}

impl BitOr for LevelMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.join(rhs)
    }
}

impl BitOrAssign for LevelMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl From<TaintLevel> for LevelMask {
    fn from(level: TaintLevel) -> Self {
        Self::from_level(level)
    }
}

// ---------------------------------------------------------------------------
// TaintLabel / LabelFlags
// ---------------------------------------------------------------------------

/// The orthogonal labels of `caps.taint.v1`.
///
/// Labels are independent of [`TaintLevel`]: a `trusted_system` file can still
/// carry `secret`, and `external` text can carry `pii` without `secret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaintLabel {
    /// The value holds a credential, key, or token.
    Secret,
    /// The value holds personal information.
    Pii,
    /// The value is free text from an untrusted source.
    UntrustedText,
}

impl TaintLabel {
    /// Every label, in canonical bit order.
    pub const ALL: [TaintLabel; LABEL_COUNT] = [
        TaintLabel::Secret,
        TaintLabel::Pii,
        TaintLabel::UntrustedText,
    ];

    /// The single bit this label occupies inside a [`LabelFlags`].
    pub const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }

    /// The canonical lowercase name used on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            TaintLabel::Secret => "secret",
            TaintLabel::Pii => "pii",
            TaintLabel::UntrustedText => "untrusted_text",
        }
    }

    /// Look a label up by its canonical lowercase name.
    pub fn from_name(name: &str) -> Option<Self> {
        TaintLabel::ALL
            .into_iter()
            .find(|label| label.name() == name)
    }
}

impl fmt::Display for TaintLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for TaintLabel {
    type Err = TaintError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::from_name(name).ok_or_else(|| TaintError::UnknownLabelName {
            name: name.to_string(),
        })
    }
}

/// A `u32` bitset of [`TaintLabel`]s.
///
/// Bits 0..=2 are the three canonical labels; bits 3..=31 are reserved for
/// labels added by a future major version of `caps.taint.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LabelFlags(u32);

impl LabelFlags {
    /// The empty label set.
    pub const EMPTY: Self = Self(0);

    /// Every label bit defined by `caps.taint.v1`.
    pub const ALL: Self = Self(LABEL_BITS_ALL);

    /// The `secret` label alone.
    pub const SECRET: Self = Self(LABEL_SECRET_BIT);

    /// The `pii` label alone.
    pub const PII: Self = Self(LABEL_PII_BIT);

    /// The `untrusted_text` label alone.
    pub const UNTRUSTED_TEXT: Self = Self(LABEL_UNTRUSTED_TEXT_BIT);

    /// Wrap raw bits without checking the reserved range.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// The raw `u32` bitset.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether no label is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `label` is a member of the set.
    pub const fn contains(self, label: TaintLabel) -> bool {
        self.0 & label.bit() != 0
    }

    /// Add `label` to the set.
    pub const fn insert(self, label: TaintLabel) -> Self {
        Self(self.0 | label.bit())
    }

    /// Remove `label` from the set.
    pub const fn remove(self, label: TaintLabel) -> Self {
        Self(self.0 & !label.bit())
    }

    /// Least upper bound of two label sets: the union of their bits.
    pub const fn join(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Reserved bits (3..=31) that a future major version may claim.
    pub const fn reserved_bits(self) -> u32 {
        self.0 & LABEL_BITS_RESERVED
    }

    /// Whether no reserved bit is set.
    pub const fn is_canonical(self) -> bool {
        self.reserved_bits() == 0
    }

    /// The set members in canonical bit order.
    pub fn names(self) -> Vec<&'static str> {
        TaintLabel::ALL
            .iter()
            .copied()
            .filter(|label| self.contains(*label))
            .map(|label| label.name())
            .collect()
    }

    /// How many labels the set holds.
    pub fn count(self) -> usize {
        self.names().len()
    }
}

impl BitOr for LabelFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.join(rhs)
    }
}

impl BitOrAssign for LabelFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl From<TaintLabel> for LabelFlags {
    fn from(label: TaintLabel) -> Self {
        Self(label.bit())
    }
}

// ---------------------------------------------------------------------------
// TaintError
// ---------------------------------------------------------------------------

/// Why a taint value could not be built or normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintError {
    /// The minimal tag carried no `source`.
    EmptySource,
    /// The `taint` field named no level in `caps.taint.v1`.
    UnknownTaintName {
        /// The offending value, verbatim.
        name: String,
    },
    /// The `verdict` field was present but blank.
    EmptyVerdict,
    /// A label name is not one of the three canonical labels.
    UnknownLabelName {
        /// The offending value, verbatim.
        name: String,
    },
}

impl fmt::Display for TaintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaintError::EmptySource => f.write_str("taint tag is missing a non-empty `source`"),
            TaintError::UnknownTaintName { name } => write!(
                f,
                "`{name}` is not a `caps.taint.v1` taint level \
                 (expected one of: trusted_system, user_human, agent_internal, \
                 external, restricted_secret)"
            ),
            TaintError::EmptyVerdict => f.write_str("taint `verdict` is present but empty"),
            TaintError::UnknownLabelName { name } => write!(
                f,
                "`{name}` is not a `caps.taint.v1` label \
                 (expected one of: secret, pii, untrusted_text)"
            ),
        }
    }
}

impl std::error::Error for TaintError {}

// ---------------------------------------------------------------------------
// MinimalTaint
// ---------------------------------------------------------------------------

/// The minimal taint tag shape from `SPEC.md` §8.
///
/// ```jsonc
/// { "source": "web", "url": "...", "taint": "external", "verdict": "data-only" }
/// ```
///
/// [`Taint::normalize`] turns this into the canonical [`Taint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimalTaint {
    /// Where the data came from, e.g. `web`, `mail`, `agent`.
    pub source: String,
    /// Optional concrete origin, e.g. a URL.
    pub url: Option<String>,
    /// The level name, e.g. `external`.
    pub taint: String,
    /// Optional verdict, e.g. `data-only`.
    pub verdict: Option<String>,
}

impl MinimalTaint {
    /// Start a minimal tag from a source and a level name.
    pub fn new(source: &str, taint: &str) -> Self {
        Self {
            source: source.to_string(),
            url: None,
            taint: taint.to_string(),
            verdict: None,
        }
    }

    /// Attach the concrete origin.
    pub fn with_url(mut self, url: &str) -> Self {
        self.url = Some(url.to_string());
        self
    }

    /// Attach the verdict.
    pub fn with_verdict(mut self, verdict: &str) -> Self {
        self.verdict = Some(verdict.to_string());
        self
    }
}

// ---------------------------------------------------------------------------
// Taint
// ---------------------------------------------------------------------------

/// A canonical `caps.taint.v1` taint value.
///
/// The level is *derived* from [`Taint::levels`] rather than stored beside it,
/// so the two can never disagree: [`Taint::level`] is always the maximum of
/// the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    /// Never holds the `trusted_system` bit. That level is the bottom, so an
    /// empty set already means it, and one meaning gets one representation.
    levels: LevelMask,
    labels: LabelFlags,
    origin: Option<Origin>,
    verdict: Option<String>,
}

/// Where a taint came from.
///
/// The derived order puts the most tainted origin last, then breaks ties by
/// text. It is total, so taking the maximum of two origins does not depend on
/// their order, and `source` and `url` always stay together.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Origin {
    level: TaintLevel,
    source: Option<String>,
    url: Option<String>,
    id: Option<String>,
}

impl Taint {
    /// The bottom of the lattice: verified host data, no labels, no provenance.
    pub fn trusted_system() -> Self {
        Self {
            levels: LevelMask::EMPTY,
            labels: LabelFlags::EMPTY,
            origin: None,
            verdict: None,
        }
    }

    /// A taint carrying exactly one level and no labels.
    pub fn from_level(level: TaintLevel) -> Self {
        Self::trusted_system().with_level(level)
    }

    /// The derived maximum level of the set.
    pub fn level(&self) -> TaintLevel {
        self.levels.max_level().unwrap_or(TaintLevel::TrustedSystem)
    }

    /// The set of levels above `trusted_system` carried by this taint.
    ///
    /// Empty for the bottom element.
    pub fn levels(&self) -> LevelMask {
        self.levels
    }

    /// The orthogonal label set.
    pub fn labels(&self) -> LabelFlags {
        self.labels
    }

    /// The ingest source, when known.
    pub fn source(&self) -> Option<&str> {
        self.origin.as_ref()?.source.as_deref()
    }

    /// The concrete origin (URL, path, peer id), when known.
    pub fn url(&self) -> Option<&str> {
        self.origin.as_ref()?.url.as_deref()
    }

    /// The `origin_id` of the ingest that it comes from, if known.
    pub fn origin_id(&self) -> Option<&str> {
        self.origin.as_ref()?.id.as_deref()
    }

    /// The verdict, when known.
    pub fn verdict(&self) -> Option<&str> {
        self.verdict.as_deref()
    }

    /// Whether this taint is still the bottom element.
    pub fn is_trusted_system(&self) -> bool {
        self.levels.is_empty() && self.labels.is_empty()
    }

    /// Whether this taint is at least as tainted as `level`.
    pub fn is_at_least(&self, level: TaintLevel) -> bool {
        self.level().is_at_least(level)
    }

    /// The level names in the set, ascending; `trusted_system` for the bottom.
    pub fn level_names(&self) -> Vec<&'static str> {
        if self.levels.is_empty() {
            return vec![TaintLevel::TrustedSystem.name()];
        }
        self.levels
            .levels()
            .iter()
            .map(|level| level.name())
            .collect()
    }

    /// Add levels to the set.
    pub fn with_level(mut self, level: TaintLevel) -> Self {
        self.levels = self.levels.insert(level).remove(TaintLevel::TrustedSystem);
        let level = self.level();
        if let Some(origin) = &mut self.origin {
            origin.level = level;
        }
        self
    }

    /// The origin to fill in, created at the current level if there is none.
    fn origin_mut(&mut self) -> &mut Origin {
        let level = self.level();
        self.origin.get_or_insert(Origin {
            level,
            source: None,
            url: None,
            id: None,
        })
    }

    /// Add labels to the set.
    pub fn with_labels(mut self, labels: LabelFlags) -> Self {
        self.labels = self.labels.join(labels);
        self
    }

    /// Add one label.
    pub fn with_label(mut self, label: TaintLabel) -> Self {
        self.labels = self.labels.insert(label);
        self
    }

    /// Record the ingest source.
    pub fn with_source(mut self, source: &str) -> Self {
        self.origin_mut().source = Some(source.to_string());
        self
    }

    /// Record the concrete origin.
    pub fn with_url(mut self, url: &str) -> Self {
        self.origin_mut().url = Some(url.to_string());
        self
    }

    /// Set the `origin_id`.
    pub fn with_origin_id(mut self, id: &str) -> Self {
        self.origin_mut().id = Some(id.to_string());
        self
    }

    /// Record the verdict.
    pub fn with_verdict(mut self, verdict: &str) -> Self {
        self.verdict = Some(verdict.to_string());
        self
    }

    /// Normalise a `SPEC.md` §8 minimal tag into canonical form.
    ///
    /// The `taint` field is mapped onto a [`TaintLevel`] by name; an unknown
    /// name is rejected rather than defaulted, so a typo can never silently
    /// downgrade taint. Labels are *not* inferred: they are orthogonal to the
    /// level and must be requested explicitly by the ingest tagger.
    ///
    /// ```
    /// use okham_core::taint::{Taint, TaintLevel, MinimalTaint, VERDICT_DATA_ONLY};
    ///
    /// let input = MinimalTaint::new("web", "external")
    ///     .with_url("https://example.test/page")
    ///     .with_verdict(VERDICT_DATA_ONLY);
    /// let taint = Taint::normalize(&input)?;
    ///
    /// assert_eq!(taint.level(), TaintLevel::External);
    /// assert_eq!(taint.level().as_u8(), 3);
    /// assert_eq!(taint.verdict(), Some("data-only"));
    /// # Ok::<(), okham_core::taint::TaintError>(())
    /// ```
    pub fn normalize(input: &MinimalTaint) -> Result<Self, TaintError> {
        if input.source.trim().is_empty() {
            return Err(TaintError::EmptySource);
        }

        let level = TaintLevel::from_str(&input.taint)?;

        let verdict = match input.verdict.as_deref() {
            Some(text) if text.trim().is_empty() => return Err(TaintError::EmptyVerdict),
            other => other.map(str::to_owned),
        };

        Ok(Self {
            origin: Some(Origin {
                level,
                source: Some(input.source.clone()),
                url: input.url.clone(),
                id: None,
            }),
            verdict,
            ..Self::from_level(level)
        })
    }

    /// Normalise a minimal tag and fold it into `self`.
    ///
    /// This is the pipeline shape: ingest a new tag, join it in, and the
    /// result can never be less tainted than either input.
    pub fn absorb(&self, input: &MinimalTaint) -> Result<Self, TaintError> {
        Ok(self.join(&Self::normalize(input)?))
    }

    /// Least upper bound of two taints.
    ///
    /// The level is the maximum and the level and label sets are unions, so
    /// nothing is ever lowered or dropped. `source` and `url` come together
    /// from the most tainted input that has them. Verdicts that disagree
    /// become [`VERDICT_DATA_ONLY`]: it is the only one with a defined meaning
    /// and the most restrictive, so the join fails closed.
    pub fn join(&self, other: &Self) -> Self {
        Self {
            levels: self.levels.join(other.levels),
            labels: self.labels.join(other.labels),
            origin: self.origin.clone().max(other.origin.clone()),
            verdict: join_verdict(self.verdict.as_deref(), other.verdict.as_deref()),
        }
    }

    /// Render the canonical `caps.taint.v1` JSON object.
    ///
    /// Key order is fixed, so the output is byte-stable and safe to hash.
    pub fn to_json(&self) -> String {
        let text = |value: &str| Json::String(value.to_string());
        let list = |names: Vec<&str>| Json::Array(names.into_iter().map(text).collect());

        let mut fields = vec![
            ("schema".to_string(), text(SCHEMA_TAG)),
            (
                "level".to_string(),
                Json::Integer(self.level().as_u8().into()),
            ),
            ("taint".to_string(), text(self.level().name())),
            ("levels".to_string(), list(self.level_names())),
            ("labels".to_string(), list(self.labels.names())),
        ];
        for (key, value) in [
            ("source", self.source()),
            ("url", self.url()),
            ("verdict", self.verdict()),
            ("origin_id", self.origin_id()),
        ] {
            if let Some(value) = value {
                fields.push((key.to_string(), text(value)));
            }
        }
        to_json_string(&Json::Object(fields))
    }
}

impl Default for Taint {
    fn default() -> Self {
        Self::trusted_system()
    }
}

impl fmt::Display for Taint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.level())?;
        let labels = self.labels.names();
        if !labels.is_empty() {
            write!(f, "[{}]", labels.join(","))?;
        }
        Ok(())
    }
}

/// Join two verdicts; two that disagree become `data-only`.
fn join_verdict(left: Option<&str>, right: Option<&str>) -> Option<String> {
    match (left, right) {
        (Some(a), Some(b)) if a != b => Some(VERDICT_DATA_ONLY.to_string()),
        (a, b) => a.or(b).map(str::to_owned),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Every level crossed with every subset of the three labels: 40 taints.
    fn sample_taints() -> Vec<Taint> {
        let mut out = Vec::new();
        for level in TaintLevel::ALL {
            for secret in [false, true] {
                for pii in [false, true] {
                    for untrusted in [false, true] {
                        let mut labels = LabelFlags::EMPTY;
                        if secret {
                            labels = labels.insert(TaintLabel::Secret);
                        }
                        if pii {
                            labels = labels.insert(TaintLabel::Pii);
                        }
                        if untrusted {
                            labels = labels.insert(TaintLabel::UntrustedText);
                        }
                        out.push(Taint::from_level(level).with_labels(labels));
                    }
                }
            }
        }
        out
    }

    /// A stride-sampled subset, cheap enough for exhaustive triples.
    fn sampled_taints() -> Vec<Taint> {
        sample_taints().into_iter().step_by(5).collect()
    }

    /// Every `u16` mask over the five level bits.
    fn all_level_masks() -> Vec<LevelMask> {
        (0u16..=LevelMask::ALL.bits())
            .map(LevelMask::from_bits)
            .collect()
    }

    /// Every `u32` label set over the three canonical bits.
    fn all_label_sets() -> Vec<LabelFlags> {
        (0u32..=LabelFlags::ALL.bits())
            .map(LabelFlags::from_bits)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Requirement 1 — TaintLevel ordering
    // -----------------------------------------------------------------------

    #[test]
    fn taint_level_ordering_matches_the_spec_ladder() {
        assert_eq!(TaintLevel::TrustedSystem.as_u8(), 0);
        assert_eq!(TaintLevel::RestrictedSecret.as_u8(), 4);
        assert_eq!(TaintLevel::External.as_u8(), 3);
        assert_eq!(TaintLevel::ALL.len(), LEVEL_COUNT);

        for window in TaintLevel::ALL.windows(2) {
            assert!(
                window[0] < window[1],
                "{} must sort below {}",
                window[0],
                window[1]
            );
        }
        assert!(TaintLevel::External.is_at_least(TaintLevel::AgentInternal));
        assert!(!TaintLevel::AgentInternal.is_at_least(TaintLevel::External));
    }

    #[test]
    fn taint_level_round_trips_through_its_name() {
        for level in TaintLevel::ALL {
            let name = level.name();
            assert_eq!(ok(name.parse::<TaintLevel>()), level);
            assert_eq!(TaintLevel::from_name(name), Some(level));
            assert_eq!(level.to_string(), name);
            assert_eq!(TaintLevel::from_u8(level.as_u8()), Some(level));
        }
    }

    #[test]
    fn taint_level_rejects_unknown_and_mis_cased_names() {
        for name in [
            "",
            "web",
            "EXTERNAL",
            "External",
            " external",
            "external ",
            "trusted",
            "restricted",
            "data-only",
        ] {
            assert!(
                matches!(
                    err(name.parse::<TaintLevel>()),
                    TaintError::UnknownTaintName { .. }
                ),
                "{name} must be rejected as an unknown taint name"
            );
            assert_eq!(TaintLevel::from_name(name), None);
        }
        assert!(TaintLevel::from_u8(5).is_none());
        assert!(TaintLevel::from_u8(255).is_none());
    }

    // -----------------------------------------------------------------------
    // Requirement 2 — u16 level bitmask
    // -----------------------------------------------------------------------

    #[test]
    fn level_mask_is_a_u16_bitset_over_the_five_levels() {
        assert_eq!(LevelMask::EMPTY.bits(), 0u16);
        assert_eq!(LevelMask::ALL.bits(), 0b1_1111u16);
        assert!(LevelMask::EMPTY.is_empty());
        assert!(LevelMask::ALL.is_canonical());

        for level in TaintLevel::ALL {
            let mask = LevelMask::from_level(level);
            assert!(mask.contains(level));
            assert_eq!(mask.max_level(), Some(level));
            assert_eq!(mask.count(), 1);
            assert!(mask.is_canonical());
        }

        let multi = LevelMask::from_level(TaintLevel::AgentInternal)
            .insert(TaintLevel::External)
            .insert(TaintLevel::RestrictedSecret);
        assert_eq!(multi.bits(), 0b1_1100u16);
        assert_eq!(multi.max_level(), Some(TaintLevel::RestrictedSecret));
        assert_eq!(
            multi.levels(),
            vec![
                TaintLevel::AgentInternal,
                TaintLevel::External,
                TaintLevel::RestrictedSecret
            ]
        );
        assert!(!multi.contains(TaintLevel::TrustedSystem));
        assert_eq!(
            multi.remove(TaintLevel::RestrictedSecret).max_level(),
            Some(TaintLevel::External)
        );
    }

    #[test]
    fn level_mask_reports_reserved_bits() {
        let reserved = LevelMask::from_bits(1u16 << 9);
        assert!(!reserved.is_canonical());
        assert_eq!(reserved.reserved_bits(), 1u16 << 9);
        assert_eq!(reserved.max_level(), None);
        assert!(reserved.levels().is_empty());
    }

    #[test]
    fn level_mask_join_is_a_lattice_over_every_pair() {
        let masks = all_level_masks();
        assert_eq!(masks.len(), 32);

        for a in &masks {
            for b in &masks {
                let joined = a.join(*b);

                // Commutative.
                assert_eq!(joined, b.join(*a));
                // Idempotent.
                assert_eq!(a.join(*a), *a);
                // Monotone: never drops a level.
                assert!(joined.bits() & a.bits() == a.bits());
                assert!(joined.bits() & b.bits() == b.bits());
                assert!(joined.bits() >= a.bits() && joined.bits() >= b.bits());

                for c in &masks {
                    // Associative.
                    assert_eq!(a.join(*b).join(*c), a.join(b.join(*c)));
                }
            }
        }
    }

    #[test]
    fn level_mask_supports_bit_or_operators() {
        let a = LevelMask::from_level(TaintLevel::UserHuman);
        let b = LevelMask::from_level(TaintLevel::External);

        assert_eq!(a | b, a.join(b));

        let mut accumulator = LevelMask::EMPTY;
        accumulator |= b;
        accumulator |= TaintLevel::RestrictedSecret.into();
        assert_eq!(
            accumulator,
            LevelMask::from_level(TaintLevel::External).insert(TaintLevel::RestrictedSecret)
        );
    }

    // -----------------------------------------------------------------------
    // Requirement 3 — u32 orthogonal label flags
    // -----------------------------------------------------------------------

    #[test]
    fn label_flags_use_the_canonical_bit_positions() {
        assert_eq!(LABEL_SECRET_BIT, 0x1);
        assert_eq!(LABEL_PII_BIT, 0x2);
        assert_eq!(LABEL_UNTRUSTED_TEXT_BIT, 0x4);
        assert_eq!(LABEL_BITS_ALL, 0x7);
        assert_eq!(LABEL_BITS_RESERVED, !0x7u32);

        assert_eq!(LabelFlags::SECRET.bits(), 0x1);
        assert_eq!(LabelFlags::PII.bits(), 0x2);
        assert_eq!(LabelFlags::UNTRUSTED_TEXT.bits(), 0x4);
        assert_eq!(LabelFlags::ALL.bits(), 0x7);
        assert!(LabelFlags::EMPTY.is_empty());
        assert!(LabelFlags::ALL.is_canonical());

        for label in TaintLabel::ALL {
            let flags = LabelFlags::from(label);
            assert!(flags.contains(label));
            assert_eq!(flags.names(), vec![label.name()]);
            assert_eq!(ok(label.name().parse::<TaintLabel>()), label);
        }
    }

    #[test]
    fn label_flags_are_orthogonal_to_level() {
        let trusted = Taint::trusted_system().with_labels(LabelFlags::SECRET);
        assert_eq!(trusted.level(), TaintLevel::TrustedSystem);
        assert!(trusted.labels().contains(TaintLabel::Secret));

        let external = Taint::from_level(TaintLevel::External);
        assert!(external.labels().is_empty());
        assert_eq!(external.labels().count(), 0);
    }

    #[test]
    fn label_flags_join_is_a_lattice_over_every_pair() {
        let sets = all_label_sets();
        assert_eq!(sets.len(), 8);

        for a in &sets {
            for b in &sets {
                let joined = a.join(*b);
                assert_eq!(joined, b.join(*a));
                assert_eq!(a.join(*a), *a);
                assert!(joined.bits() & a.bits() == a.bits());
                assert!(joined.bits() & b.bits() == b.bits());

                for c in &sets {
                    assert_eq!(a.join(*b).join(*c), a.join(b.join(*c)));
                }
            }
        }
    }

    #[test]
    fn label_flags_report_reserved_bits_and_unknown_names() {
        let reserved = LabelFlags::from_bits(1u32 << 20);
        assert!(!reserved.is_canonical());
        assert_eq!(reserved.reserved_bits(), 1u32 << 20);
        assert!(reserved.names().is_empty());

        for name in ["", "SECRET", "secrets", "pII", "untrusted-text"] {
            assert!(matches!(
                err(name.parse::<TaintLabel>()),
                TaintError::UnknownLabelName { .. }
            ));
            assert_eq!(TaintLabel::from_name(name), None);
        }
    }

    // -----------------------------------------------------------------------
    // Requirement 4 — monotonic lattice join
    // -----------------------------------------------------------------------

    #[test]
    fn join_is_commutative_and_idempotent_over_all_pairs() {
        let taints = sample_taints();
        assert_eq!(taints.len(), 40);

        for a in &taints {
            assert_eq!(a.join(a), a.clone());
            for b in &taints {
                assert_eq!(a.join(b), b.join(a));
            }
        }
    }

    #[test]
    fn join_is_associative_over_sampled_triples() {
        let taints = sampled_taints();
        assert!(!taints.is_empty());

        for a in &taints {
            for b in &taints {
                for c in &taints {
                    assert_eq!(a.join(b).join(c), a.join(&b.join(c)));
                }
            }
        }
    }

    #[test]
    fn join_never_lowers_level_or_drops_labels() {
        let taints = sample_taints();

        for a in &taints {
            for b in &taints {
                let joined = a.join(b);

                assert!(
                    joined.level().is_at_least(a.level()),
                    "join lowered {} with {}",
                    a.level(),
                    b.level()
                );
                assert!(
                    joined.level().is_at_least(b.level()),
                    "join lowered {} with {}",
                    b.level(),
                    a.level()
                );
                assert_eq!(joined.level(), a.level().max(b.level()));

                for label in TaintLabel::ALL {
                    if a.labels().contains(label) {
                        assert!(joined.labels().contains(label));
                    }
                    if b.labels().contains(label) {
                        assert!(joined.labels().contains(label));
                    }
                }
                assert!(joined.labels().bits() >= a.labels().bits());
                assert!(joined.labels().bits() >= b.labels().bits());

                for level in TaintLevel::ALL {
                    if a.levels().contains(level) {
                        assert!(joined.levels().contains(level));
                    }
                    if b.levels().contains(level) {
                        assert!(joined.levels().contains(level));
                    }
                }
            }
        }
    }

    #[test]
    fn trusted_system_is_the_bottom_and_restricted_secret_the_top() {
        let bottom = Taint::trusted_system();
        let top = Taint::from_level(TaintLevel::RestrictedSecret);

        assert!(bottom.is_trusted_system());
        assert_eq!(bottom.level(), TaintLevel::TrustedSystem);
        assert!(bottom.labels().is_empty());

        for taint in &sample_taints() {
            assert_eq!(bottom.join(taint), taint.clone());
            assert_eq!(taint.join(&bottom), taint.clone());
            assert_eq!(top.join(taint).level(), TaintLevel::RestrictedSecret);
            assert!(top.join(taint).labels().bits() >= taint.labels().bits());
        }

        assert_eq!(bottom.join(&top).level(), TaintLevel::RestrictedSecret);
        assert_eq!(top.join(&bottom).level(), TaintLevel::RestrictedSecret);
        assert!(top.join(&bottom).labels().is_empty());
    }

    #[test]
    fn join_keeps_provenance_and_takes_the_restrictive_verdict() {
        let left = Taint::from_level(TaintLevel::AgentInternal)
            .with_source("mail")
            .with_url("mailto:ops@example.test")
            .with_verdict("exec-allowed");
        let right = Taint::from_level(TaintLevel::External)
            .with_source("web")
            .with_verdict(VERDICT_DATA_ONLY);

        let joined = left.join(&right);
        assert_eq!(joined.level(), TaintLevel::External);
        // The web page is the more tainted input, so it names the origin.
        // It carries no url, and the mail's url must not appear under it.
        assert_eq!(joined.source(), Some("web"));
        assert_eq!(joined.url(), None);
        assert_eq!(joined.verdict(), Some(VERDICT_DATA_ONLY));

        assert_eq!(right.join(&left), joined);

        // An input without an origin takes the other one's.
        let bare = Taint::from_level(TaintLevel::UserHuman);
        assert_eq!(bare.join(&right).source(), Some("web"));
        // `right` carries no url, so the join must not invent one.
        assert_eq!(bare.join(&right).url(), None);
    }

    // -----------------------------------------------------------------------
    // Requirement 5 — minimal-to-canonical normalizer
    // -----------------------------------------------------------------------

    #[test]
    fn minimal_external_tag_normalizes_to_level_three() {
        let input = MinimalTaint::new("web", "external")
            .with_url("https://example.test/page")
            .with_verdict(VERDICT_DATA_ONLY);
        let taint = ok(Taint::normalize(&input));

        assert_eq!(taint.level(), TaintLevel::External);
        assert_eq!(taint.level().as_u8(), 3);
        assert_eq!(taint.verdict(), Some("data-only"));
        assert_eq!(taint.source(), Some("web"));
        assert_eq!(taint.url(), Some("https://example.test/page"));
        assert!(taint.labels().is_empty());
        assert!(taint.levels().contains(TaintLevel::External));
        assert_eq!(taint.level_names(), vec!["external"]);
    }

    #[test]
    fn normalizer_maps_every_level_name_onto_its_number() {
        for level in TaintLevel::ALL {
            let input = MinimalTaint::new("agent", level.name());
            let taint = ok(Taint::normalize(&input));
            assert_eq!(taint.level(), level);
            assert_eq!(taint.level().as_u8(), level.as_u8());
            assert_eq!(taint.verdict(), None);
            assert_eq!(taint.url(), None);
        }
    }

    #[test]
    fn normalizer_rejects_unknown_taint_names_and_blank_fields() {
        assert_eq!(
            err(Taint::normalize(&MinimalTaint::new(
                "web",
                "from-the-internet"
            ))),
            TaintError::UnknownTaintName {
                name: "from-the-internet".to_string()
            }
        );
        assert_eq!(
            err(Taint::normalize(&MinimalTaint::new("web", "External"))),
            TaintError::UnknownTaintName {
                name: "External".to_string()
            }
        );
        assert_eq!(
            err(Taint::normalize(&MinimalTaint::new("", "external"))),
            TaintError::EmptySource
        );
        assert_eq!(
            err(Taint::normalize(&MinimalTaint::new("   ", "external"))),
            TaintError::EmptySource
        );
        assert_eq!(
            err(Taint::normalize(
                &MinimalTaint::new("web", "external").with_verdict("  ")
            )),
            TaintError::EmptyVerdict
        );
    }

    #[test]
    fn absorb_never_lowers_an_existing_taint() {
        let existing = Taint::from_level(TaintLevel::External)
            .with_label(TaintLabel::UntrustedText)
            .with_source("web");

        let absorbed = ok(existing.absorb(&MinimalTaint::new("mail", "user_human")));
        assert_eq!(absorbed.level(), TaintLevel::External);
        assert!(absorbed.labels().contains(TaintLabel::UntrustedText));
        assert!(absorbed.levels().contains(TaintLevel::UserHuman));
        assert_eq!(absorbed.source(), Some("web"));

        let escalated = ok(existing.absorb(&MinimalTaint::new("drop", "restricted_secret")));
        assert_eq!(escalated.level(), TaintLevel::RestrictedSecret);

        // An unknown name fails closed instead of downgrading.
        assert!(matches!(
            existing.absorb(&MinimalTaint::new("web", "nope")),
            Err(TaintError::UnknownTaintName { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Canonical rendering
    // -----------------------------------------------------------------------

    #[test]
    fn to_json_is_deterministic_and_carries_the_schema_tag() {
        let input = MinimalTaint::new("web", "external")
            .with_url("https://example.test/page")
            .with_verdict(VERDICT_DATA_ONLY);
        let taint = ok(Taint::normalize(&input));

        assert_eq!(
            taint.to_json(),
            "{\"schema\":\"caps.taint.v1\",\"level\":3,\"taint\":\"external\",\
             \"levels\":[\"external\"],\"labels\":[],\"source\":\"web\",\
             \"url\":\"https://example.test/page\",\"verdict\":\"data-only\"}"
        );
        assert_eq!(taint.to_json(), taint.to_json());
    }

    #[test]
    fn to_json_omits_absent_provenance_and_escapes_quotes() {
        let taint = Taint::from_level(TaintLevel::RestrictedSecret)
            .with_label(TaintLabel::Secret)
            .with_source("say \"hi\"");

        assert_eq!(
            taint.to_json(),
            "{\"schema\":\"caps.taint.v1\",\"level\":4,\
             \"taint\":\"restricted_secret\",\"levels\":[\"restricted_secret\"],\
             \"labels\":[\"secret\"],\"source\":\"say \\\"hi\\\"\"}"
        );
    }

    #[test]
    fn display_shows_level_and_labels() {
        assert_eq!(Taint::trusted_system().to_string(), "trusted_system");
        assert_eq!(
            Taint::from_level(TaintLevel::External)
                .with_label(TaintLabel::UntrustedText)
                .to_string(),
            "external[untrusted_text]"
        );
    }

    #[test]
    fn default_is_the_bottom_element() {
        assert_eq!(Taint::default(), Taint::trusted_system());
        assert!(Taint::default().is_trusted_system());
    }

    // -----------------------------------------------------------------------
    // Error surface
    // -----------------------------------------------------------------------

    #[test]
    fn taint_error_messages_name_the_failing_part() {
        assert!(TaintError::EmptySource.to_string().contains("source"));
        assert!(TaintError::UnknownTaintName {
            name: "web".to_string()
        }
        .to_string()
        .contains("`web`"));
        assert!(TaintError::EmptyVerdict.to_string().contains("verdict"));
        assert!(TaintError::UnknownLabelName {
            name: "x".to_string()
        }
        .to_string()
        .contains("`x`"));

        let error: &dyn std::error::Error = &TaintError::EmptySource;
        assert!(!error.to_string().is_empty());
    }
}
