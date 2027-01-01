//! Asks a model server on this machine over HTTP (ST-CTX.9). Only what that needs.

use okham_core::ipc::{parse_json, to_json_string, Json};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// So long a server has to say something about itself.
pub(crate) const SOON: Duration = Duration::from_secs(1);
/// How an error begins if there was no answer at all.
pub(crate) const SILENT: &str = "the model server does not answer";
/// The most that is read of an answer.
const LONGEST_ANSWER: usize = 4 << 20;

/// A server, and the key that it wants.
#[derive(Clone)]
pub(crate) struct Http {
    addresses: Vec<SocketAddr>,
    key: Option<String>,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the key.
        f.debug_tuple("Http").field(&self.addresses).finish()
    }
}

/// What a server said.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) text: String,
}

impl Answer {
    pub(crate) fn json(&self) -> Option<Json> {
        parse_json(&self.text).ok()
    }

    /// The answer, if the server did it.
    pub(crate) fn good(self) -> Result<Json, String> {
        match (self.status, self.json()) {
            (200..=299, Some(json)) => Ok(json),
            (200..=299, None) => Err("the model server does not answer in JSON".to_string()),
            (status, _) => Err(format!("the model server answers with status {status}")),
        }
    }
}

impl Http {
    /// `http://127.0.0.1:PORT`. Prompts are nobody's business outside of this machine.
    pub(crate) fn new(url: &str, key: Option<String>) -> Option<Self> {
        let host = url.strip_prefix("http://")?;
        let host = host.strip_suffix('/').unwrap_or(host);
        let addresses = match host.strip_prefix("localhost:") {
            Some(port) => {
                let port = port.parse().ok()?;
                let (four, six) = (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
                vec![(four, port).into(), (six, port).into()]
            }
            None => vec![host.parse::<SocketAddr>().ok()?],
        };
        let is_here = |address: &SocketAddr| match address.ip() {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_loopback(),
        };
        let is_plain = |key: &String| !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic());
        let good = addresses.iter().all(is_here) && key.as_ref().map_or(true, is_plain);
        good.then_some(Self { addresses, key })
    }

    pub(crate) fn get(&self, path: &str) -> Result<Answer, String> {
        self.ask("GET", path, "", SOON)
    }

    pub(crate) fn post(
        &self,
        path: &str,
        body: &Json,
        patience: Duration,
    ) -> Result<Answer, String> {
        self.ask("POST", path, &to_json_string(body), patience)
    }

    fn ask(
        &self,
        method: &str,
        path: &str,
        body: &str,
        patience: Duration,
    ) -> Result<Answer, String> {
        let key = self.key.as_ref();
        let key = key.map_or(String::new(), |key| {
            format!("Authorization: Bearer {key}\r\n")
        });
        // With 1.0 the answer comes in one piece, and ends with the connection.
        let request = format!(
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\nUser-Agent: ctxmgrd\r\n{key}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let failed = |why: String| format!("{SILENT}: {why}");
        let mut last = String::new();
        for address in &self.addresses {
            match TcpStream::connect_timeout(address, SOON) {
                Err(error) => last = error.to_string(),
                Ok(stream) => return talk(stream, &request, patience).map_err(failed),
            }
        }
        Err(failed(last))
    }
}

/// Send `request` and read the answer, all of it within `patience`.
fn talk(mut stream: TcpStream, request: &str, patience: Duration) -> Result<Answer, String> {
    let until = Instant::now() + patience;
    let failed = |error: std::io::Error| error.to_string();
    stream.set_write_timeout(Some(patience)).map_err(failed)?;
    stream.write_all(request.as_bytes()).map_err(failed)?;
    let mut answer = Vec::new();
    let mut part = [0; 16 << 10];
    loop {
        if let Some(done) = whole(&answer)? {
            return Ok(done);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("it takes too long".to_string());
        }
        stream.set_read_timeout(Some(left)).map_err(failed)?;
        match stream.read(&mut part) {
            Ok(0) => return ended(&answer),
            Ok(count) => answer.extend_from_slice(&part[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Err("it takes too long".to_string())
            }
            Err(error) => return Err(failed(error)),
        }
        if answer.len() > LONGEST_ANSWER {
            return Err("it says too much".to_string());
        }
    }
}

/// The status, the lines of the head, and where the body starts.
fn head(answer: &[u8]) -> Result<Option<(u16, String, usize)>, String> {
    let Some(end) = answer.windows(4).position(|part| part == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
    let status = head
        .strip_prefix("http/1.")
        .and_then(|rest| rest.get(2..5)?.parse().ok())
        .ok_or("this is not HTTP")?;
    Ok(Some((status, head, end + 4)))
}

/// The answer, if its head says how long it is and all of it is there. Some servers keep the
/// connection open.
fn whole(answer: &[u8]) -> Result<Option<Answer>, String> {
    let Some((status, head, start)) = head(answer)? else {
        return Ok(None);
    };
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok());
    let Some(length) = length else {
        return Ok(None);
    };
    let body = answer[start..].get(..length);
    body.map(|body| answered(status, body)).transpose()
}

fn ended(answer: &[u8]) -> Result<Answer, String> {
    let (status, head, start) = head(answer)?.ok_or("it hung up")?;
    if head.contains("\ncontent-length:") {
        return Err("it hung up".to_string());
    }
    if head.contains("\ntransfer-encoding:") {
        return Err("it answers in parts, although it was asked not to".to_string());
    }
    answered(status, &answer[start..])
}

fn answered(status: u16, body: &[u8]) -> Result<Answer, String> {
    let text = String::from_utf8(body.to_vec()).map_err(|_| "this is no text")?;
    Ok(Answer { status, text })
}
