//! Where the originals are: `objstored` (ST-CTX.4).

use okham_core::ipc::{json_object, IpcClient, Json};
use okham_core::taint::TaintLevel;
use okham_databus::spill;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

/// Something that keeps records that are not needed often.
pub trait Shelf: Debug + Send {
    /// Keep these and say how to get them back. They can go after some hours. They belong to
    /// `owner`, or to this daemon. `taint` is that of the worst of them.
    ///
    /// # Errors
    ///
    /// Then none of them is kept.
    fn keep(
        &self,
        source: &str,
        owner: Option<&str>,
        taint: TaintLevel,
        rows: Vec<Json>,
    ) -> Result<String, String>;

    /// Never let these go by themselves. It does no harm to say it twice.
    ///
    /// # Errors
    ///
    /// Fails when they are gone, or when nobody answers.
    fn pin(&self, handle: &str) -> Result<(), String>;

    /// Get one of them back, by its place in the list, from 0.
    ///
    /// # Errors
    ///
    /// Fails when it is gone, or when nobody answers.
    fn row(&self, handle: &str, place: u64) -> Result<Json, String>;
}

/// The handles of `objstored`. They belong to the user that this runs as.
#[derive(Debug, Clone)]
pub struct Objstore {
    socket: PathBuf,
}

impl Objstore {
    /// The one that listens there. Whether it does is seen when it is needed.
    pub fn new(socket: &Path) -> Self {
        let socket = socket.to_path_buf();
        Self { socket }
    }

    pub(crate) fn call(&self, method: &str, params: Json) -> Result<Json, String> {
        let absent = |error| {
            format!(
                "objstored does not answer at {}: {error}",
                self.socket.display()
            )
        };
        let mut client = IpcClient::connect(&self.socket).map_err(absent)?;
        let answer = client.call(method, Some(params));
        let answer = answer.map_err(|error| format!("objstored: {error}"))?;
        let message = answer.get("error").and_then(|error| error.get("message"));
        match message.and_then(Json::as_str) {
            Some(message) => Err(format!("objstored: {}", message.trim_end_matches('.'))),
            None => Ok(answer),
        }
    }
}

impl Shelf for Objstore {
    fn keep(
        &self,
        source: &str,
        owner: Option<&str>,
        taint: TaintLevel,
        rows: Vec<Json>,
    ) -> Result<String, String> {
        let mut spill = spill::open_for(&self.socket, source, owner, taint)?;
        spill.add(rows)?;
        Ok(spill.finish()?.handle)
    }

    fn pin(&self, handle: &str) -> Result<(), String> {
        let params = json_object([("handle", handle.into())]);
        self.call("handle.pin", params).map(drop)
    }

    fn row(&self, handle: &str, place: u64) -> Result<Json, String> {
        let params = json_object([
            ("handle", handle.into()),
            ("offset", place.into()),
            ("limit", 1.into()),
        ]);
        let answer = self.call("handle.read", params)?;
        let (Some(Json::Array(columns)), Some(Json::Array(rows))) =
            (answer.get("columns"), answer.get("rows"))
        else {
            return Err("objstored: the answer has no rows".to_string());
        };
        let Some(Json::Array(cells)) = rows.first() else {
            return Err(format!("objstored: {handle} has no row {place}"));
        };
        let names = columns.iter().filter_map(Json::as_str).map(str::to_string);
        Ok(Json::Object(names.zip(cells.iter().cloned()).collect()))
    }
}
