//! Reading JSON where every field has to be known, and the error names the field.

use crate::canonical::is_unsafe;
use okham_core::ipc::Json;

/// One JSON object.
pub(crate) struct Fields<'a> {
    at: String,
    json: &'a Json,
}

impl<'a> Fields<'a> {
    /// An object with these fields, each of them there once.
    pub(crate) fn of(at: &str, json: &'a Json, known: &[&str]) -> Result<Self, String> {
        Self::with(at, json, known, &[])
    }

    /// The same, and those in `more` can be missing.
    pub(crate) fn with(
        at: &str,
        json: &'a Json,
        known: &[&str],
        more: &[&str],
    ) -> Result<Self, String> {
        let Json::Object(fields) = json else {
            return Err(format!("{at} has to be an object"));
        };
        let at = if at.is_empty() {
            String::new()
        } else {
            format!("{at}.")
        };
        for (index, (key, _)) in fields.iter().enumerate() {
            if !known.contains(&key.as_str()) && !more.contains(&key.as_str()) {
                return Err(format!("there is no field {at}{key}"));
            }
            if fields[..index].iter().any(|(other, _)| other == key) {
                return Err(format!("{at}{key} is there twice"));
            }
        }
        for key in known {
            if json.get(key).is_none() {
                return Err(format!("{at}{key} is missing"));
            }
        }
        Ok(Self { at, json })
    }

    pub(crate) fn get(&self, key: &str) -> &'a Json {
        self.json.get(key).unwrap_or(&Json::Null)
    }

    /// An error about the field `key`.
    pub(crate) fn wrong(&self, key: &str, what: &str) -> String {
        format!("{}{key} {what}", self.at)
    }

    /// The field `key`, read by `read`, which says what is wrong with it.
    pub(crate) fn read<T>(
        &self,
        key: &str,
        read: impl FnOnce(&'a Json) -> Result<T, &'static str>,
    ) -> Result<T, String> {
        read(self.get(key)).map_err(|what| self.wrong(key, what))
    }

    /// The object in the field `key`.
    pub(crate) fn object(&self, key: &str, known: &[&str]) -> Result<Fields<'a>, String> {
        Fields::of(&format!("{}{key}", self.at), self.get(key), known)
    }

    /// What `read` makes of each item of the list in the field `key`.
    pub(crate) fn list<T>(
        &self,
        key: &str,
        read: impl Fn(&str, &'a Json) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let Json::Array(items) = self.get(key) else {
            return Err(self.wrong(key, "has to be a list"));
        };
        let at = |index| format!("{}{key}[{index}]", self.at);
        let items = items.iter().enumerate();
        items
            .map(|(index, item)| read(&at(index), item))
            .collect::<Result<_, _>>()
    }
}

/// A text for one line that does nothing to a terminal.
pub(crate) fn line(json: &Json) -> Result<String, &'static str> {
    match json.as_str() {
        None => Err("has to be a text"),
        Some("") => Err("is empty"),
        Some(text) if text.chars().any(is_unsafe) => Err("has control characters"),
        Some(text) => Ok(text.to_string()),
    }
}

/// `null`, or what `read` makes of it.
pub(crate) fn or_null<'a, T>(
    read: impl FnOnce(&'a Json) -> Result<T, &'static str>,
) -> impl FnOnce(&'a Json) -> Result<Option<T>, &'static str> {
    move |json| match json {
        Json::Null => Ok(None),
        json => read(json).map(Some),
    }
}

/// A whole number from 0.
pub(crate) fn number(json: &Json) -> Result<u64, &'static str> {
    let number = json.as_i64().and_then(|number| u64::try_from(number).ok());
    number.ok_or("has to be a whole number from 0")
}
