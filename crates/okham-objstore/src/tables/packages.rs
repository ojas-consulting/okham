//! `packages` (ST-OBJ.5).

use super::{column, made_by, utc};
use crate::provenance::Provenance;
use crate::table::{unavailable, Column, ForTasks, Request, Rows, Scan, Table, Value};
use okham_databus::error::ErrorEnvelope;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

static COLUMNS: [Column; 12] = [
    column("name", "TEXT", "Name of the package"),
    column("version", "TEXT", "Installed version"),
    column("arch", "TEXT", "amd64, all, ..."),
    column(
        "status",
        "TEXT",
        "installed, config-files (removed, configuration left), ...",
    ),
    column("section", "TEXT", "web, libs, admin, ..."),
    column("size_bytes", "INTEGER", "Disk space it says it needs"),
    column("summary", "TEXT", "One line about it"),
    column("source_repo", "TEXT", "Not known yet"),
    column("nix_store_path", "TEXT", "Not known yet"),
    column(
        "installed_ts",
        "TEXT",
        "When it was last installed or upgraded, UTC",
    ),
    column(
        "producer",
        "TEXT",
        "What installed it, if that was recorded: plan:p-01J9",
    ),
    column("taint_level", "TEXT", "Not known yet"),
];

/// The `packages` table.
#[derive(Debug, Clone)]
pub struct Packages {
    dpkg: PathBuf,
    edges: Provenance,
}

impl Default for Packages {
    fn default() -> Self {
        Self {
            dpkg: PathBuf::from("/var/lib/dpkg"),
            edges: Provenance::default(),
        }
    }
}

impl Packages {
    /// Read another directory instead of `/var/lib/dpkg`.
    pub fn with_dpkg(dir: &Path) -> Self {
        Self {
            dpkg: dir.to_path_buf(),
            edges: Provenance::default(),
        }
    }

    /// Take the producers from `edges`.
    pub fn with_provenance(mut self, edges: &Provenance) -> Self {
        self.edges = edges.clone();
        self
    }
}

/// A field of a deb822 paragraph, without its continuation lines.
fn field<'a>(paragraph: &'a str, name: &str) -> Option<&'a str> {
    paragraph.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        // A continuation line starts with a space, so its key never matches.
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// The name and the version of everything that is known to dpkg.
pub(crate) fn states(status: &[u8]) -> BTreeMap<String, String> {
    let status = String::from_utf8_lossy(status);
    let one = |paragraph: &str| {
        let get = |name| field(paragraph, name);
        let state = get("Status").filter(|state| !state.ends_with("not-installed"))?;
        let state = format!("{state} {}", get("Version").unwrap_or(""));
        Some((get("Package")?.to_string(), state))
    };
    let mut states = BTreeMap::new();
    for (name, state) in status.split("\n\n").filter_map(one) {
        // One package can be there for several architectures.
        let all: &mut String = states.entry(name).or_default();
        all.push_str(&state);
        all.push('\n');
    }
    states
}

impl Table for Packages {
    fn name(&self) -> &'static str {
        "packages"
    }

    fn about(&self) -> &'static str {
        "Debian packages that dpkg knows, also removed ones that left configuration."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn times(&self) -> &'static [&'static str] {
        &["installed_ts"]
    }

    fn magnitude(&self) -> f64 {
        1_000.0
    }

    fn key(&self) -> &'static [&'static str] {
        &["name", "arch"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Everything
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let status = std::fs::read(self.dpkg.join("status")).map_err(|error| {
            let hint = "This table needs a system that uses dpkg.";
            unavailable("The dpkg status file", &error.to_string(), hint)
        })?;
        let status = String::from_utf8_lossy(&status).into_owned();
        let info = self.dpkg.join("info");
        let with_time = request.uses("installed_ts");
        let makers = request.uses("producer").then(|| self.edges.makers());
        let makers = makers.transpose()?;
        let row = |paragraph: &str| {
            let get = |name| field(paragraph, name);
            let name = get("Package")?;
            let status = get("Status").and_then(|status| status.rsplit(' ').next());
            // Only a wish about a package: `apt-mark hold` for example.
            if status == Some("not-installed") {
                return None;
            }
            let arch = get("Architecture");
            let installed = with_time.then(|| {
                // Packages that exist for several architectures have it in the name.
                let names = [
                    format!("{name}.list"),
                    format!("{name}:{}.list", arch.unwrap_or("")),
                ];
                let meta = names
                    .iter()
                    .find_map(|n| std::fs::metadata(info.join(n)).ok());
                meta.and_then(|meta| utc(meta.mtime()))
            });
            let kib = get("Installed-Size").and_then(|size| size.parse::<u64>().ok());
            Some(vec![
                name.into(),
                get("Version").into(),
                arch.into(),
                status.into(),
                get("Section").into(),
                kib.map(|kib| kib * 1024).into(),
                get("Description").into(),
                Value::Null,
                Value::Null,
                installed.flatten().into(),
                made_by(makers.as_ref(), &format!("package:{name}"), scan),
                Value::Null,
            ])
        };
        let rows: Vec<_> = status.split("\n\n").filter_map(row).collect();
        Ok(Box::new(rows.into_iter()))
    }
}
