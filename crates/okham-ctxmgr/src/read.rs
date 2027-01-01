//! Reading a record field by field. What is wrong is named.

use okham_core::ipc::Json;
use std::fmt::Display;

/// The fields of a record that has only `known` ones.
pub(crate) struct Fields<'a>(&'a Json);

impl<'a> Fields<'a> {
    pub(crate) fn of(json: &'a Json, known: &[&str]) -> Result<Self, String> {
        let Json::Object(fields) = json else {
            return Err("it is not an object".to_string());
        };
        match fields.iter().find(|(key, _)| !known.contains(&&**key)) {
            Some((key, _)) => Err(format!("{key}: is unknown")),
            None => Ok(Self(json)),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&'a Json> {
        self.0.get(key)
    }

    /// `None` for null. A field that is missing is a mistake.
    pub(crate) fn optional(&self, key: &str) -> Result<Option<&'a str>, String> {
        match self.0.get(key) {
            Some(Json::Null) => Ok(None),
            Some(Json::String(text)) => Ok(Some(text)),
            _ => Err(format!("{key}: is neither text nor null")),
        }
    }

    /// Text that is not empty.
    pub(crate) fn text(&self, key: &str) -> Result<&'a str, String> {
        let text = self.optional(key)?.filter(|text| !text.trim().is_empty());
        text.ok_or_else(|| format!("{key}: is empty"))
    }

    pub(crate) fn schema(&self, schema: &str) -> Result<(), String> {
        match self.text("schema")? {
            text if text == schema => Ok(()),
            _ => Err(format!("schema: is not {schema}")),
        }
    }

    pub(crate) fn number(&self, key: &str) -> Result<u64, String> {
        let number = self.0.get(key).and_then(Json::as_i64);
        let number = number.and_then(|number| u64::try_from(number).ok());
        number.ok_or_else(|| format!("{key}: is not a number from 0"))
    }

    /// One of a few names.
    pub(crate) fn one_of<T: Copy>(
        &self,
        key: &str,
        known: &[T],
        name: impl Fn(T) -> &'static str,
    ) -> Result<T, String> {
        let text = self.text(key)?;
        let found = known.iter().copied().find(|one| name(*one) == text);
        found.ok_or_else(|| {
            let names: Vec<_> = known.iter().map(|one| name(*one)).collect();
            format!("{key}: is not one of {}", names.join(", "))
        })
    }

    pub(crate) fn id<T, E: Display>(
        &self,
        key: &str,
        parse: impl Fn(&str) -> Result<T, E>,
    ) -> Result<T, String> {
        parse(self.text(key)?).map_err(|error| format!("{key}: {error}"))
    }

    pub(crate) fn optional_id<T, E: Display>(
        &self,
        key: &str,
        parse: impl Fn(&str) -> Result<T, E>,
    ) -> Result<Option<T>, String> {
        let text = self.optional(key)?;
        let id = text.map(|text| parse(text).map_err(|error| format!("{key}: {error}")));
        id.transpose()
    }

    /// A time as this system writes it: `2026-12-19T06:16:00Z`, with or without a fraction.
    pub(crate) fn time(&self, key: &str) -> Result<Option<String>, String> {
        let Some(text) = self.optional(key)? else {
            return Ok(None);
        };
        let shape = |(at, byte): (usize, u8)| match at {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            19 => byte == b'.',
            _ => byte.is_ascii_digit(),
        };
        let rest = text.strip_suffix('Z').filter(|rest| rest.len() >= 19);
        match rest.is_some_and(|rest| rest.bytes().enumerate().all(shape)) {
            true => Ok(Some(text.to_string())),
            false => Err(format!("{key}: is not a time like 2026-12-19T06:16:00Z")),
        }
    }
}
