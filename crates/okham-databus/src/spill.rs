//! Sends output that is too long to `objstored` (ST-DAT.9).

use crate::wrap::{Spill, Stored};
use okham_core::auth::TOKEN_VARIABLE;
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_core::taint::TaintLevel;
use std::path::Path;

/// One call may carry 1 MiB. Rows are sent in pieces of half of that.
const PIECE: usize = 512 * 1024;

struct Remote {
    client: Client,
    handle: String,
}

/// Start storing one result.
///
/// # Errors
///
/// Fails when `objstored` does not answer or does not want it.
pub fn open(socket: &Path, source: &str) -> Result<Box<dyn Spill>, String> {
    open_for(socket, source, None, TaintLevel::External)
}

/// The same for a result that is going to belong to `owner`. Only `ctxmgrd` may do that.
///
/// # Errors
///
/// Fails when `objstored` does not answer or does not want it.
pub fn open_for(
    socket: &Path,
    source: &str,
    owner: Option<&str>,
    taint: TaintLevel,
) -> Result<Box<dyn Spill>, String> {
    let absent = |error| format!("objstored does not answer at {}: {error}", socket.display());
    let mut client = Client {
        ipc: IpcClient::connect(socket).map_err(absent)?,
        token: std::env::var(TOKEN_VARIABLE).ok(),
    };
    let mut params = json_object([("source", source.into()), ("taint", taint.name().into())]);
    if let (Some(owner), Json::Object(fields)) = (owner, &mut params) {
        fields.push(("owner".to_string(), owner.into()));
    }
    let answer = call(&mut client, "handle.create", params)?;
    let handle = answer.get("handle").and_then(Json::as_str);
    let handle = handle.ok_or("objstored gave no handle")?.to_string();
    Ok(Box::new(Remote { client, handle }))
}

struct Client {
    ipc: IpcClient,
    /// Of the agent task that this runs in, if it does.
    token: Option<String>,
}

/// The answer, or the message of the error that it is.
fn call(client: &mut Client, method: &str, mut params: Json) -> Result<Json, String> {
    if let (Some(token), Json::Object(fields)) = (&client.token, &mut params) {
        fields.push(("cap_token".to_string(), token.as_str().into()));
    }
    let answer = client
        .ipc
        .call(method, Some(params))
        .map_err(|error| error.to_string())?;
    let message = answer.get("error").and_then(|error| error.get("message"));
    match message.and_then(Json::as_str) {
        Some(message) => Err(message.trim_end_matches('.').to_string()),
        None => Ok(answer),
    }
}

impl Remote {
    fn send(&mut self, rows: Vec<Json>) -> Result<(), String> {
        let handle = self.handle.as_str().into();
        let params = json_object([("handle", handle), ("rows", Json::Array(rows))]);
        call(&mut self.client, "handle.append", params).map(|_| ())
    }
}

impl Spill for Remote {
    fn add(&mut self, rows: Vec<Json>) -> Result<(), String> {
        let (mut piece, mut size) = (Vec::new(), 0);
        for row in rows {
            size += to_json_string(&row).len() + 1;
            if size > PIECE && !piece.is_empty() {
                self.send(std::mem::take(&mut piece))?;
                size = 0;
            }
            piece.push(row);
        }
        if piece.is_empty() {
            return Ok(());
        }
        self.send(piece)
    }

    fn finish(mut self: Box<Self>) -> Result<Stored, String> {
        let params = json_object([("handle", self.handle.as_str().into())]);
        let answer = call(&mut self.client, "handle.commit", params)?;
        let rows = answer.get("matches").and_then(Json::as_i64);
        Ok(Stored {
            handle: self.handle,
            rows: rows.and_then(|rows| u64::try_from(rows).ok()).unwrap_or(0),
        })
    }
}
