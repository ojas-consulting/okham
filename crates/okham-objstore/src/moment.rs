//! Times as people and programs write them.
//!
//! The tables print `2026-12-23T13:36:37.500000Z`. Compared as text, `2026-12-23 13:36:37`
//! is before all of that day, because a space comes before `T`, and the wrong answer
//! looks like a right one. So SQLite compares columns with times through [`compare`].

use okham_core::schema::Timestamp;
use std::cmp::Ordering;

/// The name of the collation in SQL.
pub(crate) const COLLATION: &str = "moment";

const DAY: i64 = 24 * 60 * 60;

/// Earlier or later. What is no time is compared as text.
pub(crate) fn compare(a: &str, b: &str) -> Ordering {
    let key = |text: &str| canonical(text).unwrap_or_else(|| text.to_string());
    key(a).cmp(&key(b))
}

/// Any of `2026-12-23`, `2026-12-23 13:36`, `2026-12-23T13:36:37.5Z`,
/// `2026-12-23 13:36:37 UTC` and `2026-12-23T19:06:37+05:30` in one form with a fixed
/// width, in UTC. Without a zone it is UTC already.
pub(crate) fn canonical(text: &str) -> Option<String> {
    let (date, rest) = (text.get(..10)?, text.get(10..)?);
    let mut parts = date.split('-');
    let (year, month, day) = (
        number(parts.next()?, 4)?,
        number(parts.next()?, 2)?,
        number(parts.next()?, 2)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (mut seconds, mut nanos) = (days(year, month, day) * DAY, 0);
    if !rest.is_empty() {
        let rest = rest.strip_prefix(['T', 't', ' '])?;
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != ':' && c != '.')
            .unwrap_or(rest.len());
        let (time, zone) = rest.split_at(end);
        let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
        let mut parts = time.split(':');
        let (hour, minute) = (number(parts.next()?, 2)?, number(parts.next()?, 2)?);
        let second = parts.next().map_or(Some(0), |text| number(text, 2))?;
        if parts.next().is_some() || hour > 24 || minute > 59 || second > 60 {
            return None;
        }
        seconds += hour * 3600 + minute * 60 + second - offset(zone.trim())?;
        let digits: String = fraction
            .chars()
            .chain("000000000".chars())
            .take(9)
            .collect();
        nanos = number(&digits, 9)?;
    }
    let seconds = u64::try_from(seconds).ok()?;
    let whole = Timestamp::from_parts(seconds.checked_mul(1_000_000_000)?, 0).to_rfc3339();
    Some(format!("{}.{nanos:09}", whole.get(..19)?))
}

fn number(text: &str, width: usize) -> Option<i64> {
    let digits = text.len() == width && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// How many seconds a zone is ahead of UTC.
fn offset(zone: &str) -> Option<i64> {
    if ["", "Z", "z", "UTC", "GMT"].contains(&zone) {
        return Some(0);
    }
    let (sign, rest) = match zone.split_at(1) {
        ("+", rest) => (1, rest),
        ("-", rest) => (-1, rest),
        _ => return None,
    };
    let rest = rest.replace(':', "");
    let (hours, minutes) = (number(rest.get(..2)?, 2)?, rest.get(2..)?);
    let minutes = if minutes.is_empty() {
        0
    } else {
        number(minutes, 2)?
    };
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // Years begin in March here, so that a leap day is the last of its year.
    let year = if month <= 2 { year - 1 } else { year };
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    year * 365 + year / 4 - year / 100 + year / 400 + of_year - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_moment_in_many_ways() {
        let same = Some("2024-02-29T23:30:00.000000000".to_string());
        for text in [
            "2024-02-29T23:30:00Z",
            "2024-02-29 23:30",
            "2024-02-29 23:30:00.0 UTC",
            "2024-03-01T05:00:00+05:30",
            "2024-02-29T18:30:00-0500",
        ] {
            assert_eq!(canonical(text), same, "{text}");
        }
        let day = canonical("1970-01-01").unwrap_or_default();
        assert_eq!(day, "1970-01-01T00:00:00.000000000");
        for text in [
            "",
            "yesterday",
            "2024-13-01",
            "2024-02-29 lunch",
            "2024-02-29T1:2",
            "é24-02-29 é",
        ] {
            assert_eq!(canonical(text), None, "{text}");
        }
    }

    #[test]
    fn a_fraction_is_later_than_the_whole_second() {
        let (whole, later) = ("2026-12-23 13:36:37", "2026-12-23T13:36:37.000001Z");
        assert_eq!(compare(whole, later), Ordering::Less);
        assert_eq!(compare(later, later), Ordering::Equal);
    }
}
