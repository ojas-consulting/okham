//! The registry: what becomes of each command (ST-CMP.2).

use crate::SHIM_DIR;
use okham_core::ipc::{parse_json, Json};
use okham_databus::registry::Registry as Schemas;
use std::path::{Component, Path, PathBuf};

/// Where the registry is.
pub const REGISTRY: &str = "/etc/okham/compat/registry.json";
/// The schema of an entry.
pub const ENTRY: &str = "compat.entry.v1";

/// What an agent gets to see instead of the command itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The same.
    Identical,
    /// Records instead of text.
    StructuredDefault,
    /// A trial first.
    DryRunDefault,
    /// Advice to use something else.
    RenamedAlias,
}

impl Status {
    /// Every status.
    pub const ALL: [Status; 4] = [
        Status::Identical,
        Status::StructuredDefault,
        Status::DryRunDefault,
        Status::RenamedAlias,
    ];

    /// The name in the registry.
    pub const fn name(self) -> &'static str {
        match self {
            Status::Identical => "identical",
            Status::StructuredDefault => "structured_default",
            Status::DryRunDefault => "dry_run_default",
            Status::RenamedAlias => "renamed_alias",
        }
    }

    /// The status with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.name() == name)
    }
}

/// One command.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Its name.
    pub name: String,
    /// The program itself.
    pub legacy_path: PathBuf,
    /// The shim, if there is one.
    pub shim_path: Option<PathBuf>,
    /// What an agent gets to see.
    pub status: Status,
    /// Whether the exit code is that of the program.
    pub exit_code_compat: bool,
    /// The schema of its records.
    pub databus_schema: Option<String>,
    /// What an agent should know.
    pub notes: String,
    /// The entry as it is in the file.
    pub json: Json,
}

/// All commands, in the order of the file.
#[derive(Debug, Clone, PartialEq)]
pub struct Registry(Vec<Entry>);

impl Registry {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// What is wrong, with the name of the file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string());
        text.and_then(|text| Self::parse(&text))
            .map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Read a list of entries. One mistake and none of them counts, because half a
    /// registry would say that a command has no shim.
    ///
    /// # Errors
    ///
    /// The entry and what is wrong with it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let Json::Array(list) = parse_json(text).map_err(|error| error.to_string())? else {
            return Err("it is not a list".to_string());
        };
        let schemas = Schemas::load(None)?;
        let schema = schemas.get(ENTRY).map_err(|error| error.message)?;
        let mut entries: Vec<Entry> = Vec::new();
        for (n, json) in list.into_iter().enumerate() {
            let entry = schema.check(&json).and_then(|()| Entry::read(json));
            let entry = entry.map_err(|error| format!("entry {}: {error}", n + 1))?;
            if entries.iter().any(|known| known.name == entry.name) {
                return Err(format!("{:?} is there twice", entry.name));
            }
            entries.push(entry);
        }
        Ok(Self(entries))
    }

    /// Every entry.
    pub fn entries(&self) -> &[Entry] {
        &self.0
    }

    /// The entry of a command.
    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.0.iter().find(|entry| entry.name == name)
    }
}

impl Entry {
    /// `json` is valid against the schema. This checks what a schema cannot say.
    fn read(json: Json) -> Result<Self, String> {
        let text = |key: &str| json.get(key).and_then(Json::as_str);
        let needed = |key: &str| text(key).ok_or_else(|| format!("{key}: is missing"));
        let name = needed("name")?.to_string();
        if Path::new(&name).file_name() != Some(name.as_ref()) {
            return Err(format!("name: {name:?} is not the name of a command"));
        }
        let legacy_path = PathBuf::from(needed("legacy_path")?);
        let mut parts = legacy_path.components();
        let plain = parts.next() == Some(Component::RootDir)
            && parts.all(|part| matches!(part, Component::Normal(_)));
        if !plain || legacy_path.starts_with(SHIM_DIR) {
            let path = legacy_path.display();
            return Err(format!("legacy_path: {path} cannot be the program itself"));
        }
        let shim_path = text("shim_path").map(PathBuf::from);
        let expected = Path::new(SHIM_DIR).join(&name);
        if shim_path.as_ref().is_some_and(|path| *path != expected) {
            return Err(format!("shim_path: is not {}", expected.display()));
        }
        let status = Status::from_name(needed("semantic_status")?);
        Ok(Self {
            name,
            legacy_path,
            shim_path,
            status: status.ok_or("semantic_status: is unknown")?,
            exit_code_compat: json.get("exit_code_compat") == Some(&true.into()),
            databus_schema: text("databus_schema").map(str::to_string),
            notes: needed("notes_for_agent")?.to_string(),
            json,
        })
    }
}
