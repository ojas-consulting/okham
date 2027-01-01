//! ST-CMP.9 — `okham.caps.taint` in Python.
//!
//! Acceptance criteria (STORIES.md):
//! - `get`, `tag`, `check_sink` and `escalate` work against a stand-in for `caps.sock`. `get`
//!   and `tag` need no daemon: the program `cap` does that, because only root writes tags.
//! - Trying to allow something fails with `CAP_UNAUTHORIZED_GRANT_ATTEMPT`.
//! - The calls are those of `DESIGN.md` §3.6.2.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ipc::{parse_json, to_json_string, Json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{channel, Receiver};

const TAG: &str = r#"{"schema":"caps.taint.v1","level":3,"taint":"external","levels":["external"],"labels":[],"source":"web","url":"https://example.invalid/","verdict":"data-only"}"#;

/// `caps.sock` with one answer, and a `cap` that writes down how it was called.
struct Caps {
    dir: PathBuf,
    asked: Receiver<Json>,
}

impl Caps {
    fn new(name: &str, answer: &str, cap: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmp9-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("caps.sock")).unwrap();
        let (tell, asked) = channel();
        let answer = answer.to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                tell.send(parse_json(line.trim()).unwrap()).unwrap();
                let _ = writeln!(stream, r#"{{"jsonrpc":"2.0","id":1,"result":{answer}}}"#);
            }
        });
        let program = dir.join("cap");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >{}/args\n{cap}\n",
            dir.display()
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, asked }
    }

    fn python(&self, program: &str) -> String {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src");
        let path = std::env::var("PATH").unwrap();
        let output = Command::new("python3")
            .args([
                "-W",
                "error",
                "-c",
                &format!("from okham.caps import taint\n{program}"),
            ])
            .current_dir(&self.dir)
            .env("PYTHONPATH", src)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PATH", format!("{}:{path}", self.dir.display()))
            .env("OKHAM_CAPS_SOCKET", self.dir.join("caps.sock"))
            .env_remove("OKHAM_CAP_TOKEN")
            .env_remove("OKHAM_TASK_ID")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{program}\n{said}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn asked(&self) -> (String, Json) {
        let asked = self.asked.try_recv().unwrap();
        let method = asked.get("method").and_then(Json::as_str).unwrap();
        (method.to_string(), asked.get("params").unwrap().clone())
    }

    fn args(&self) -> Vec<String> {
        let args = std::fs::read_to_string(self.dir.join("args")).unwrap();
        args.lines().map(str::to_string).collect()
    }
}

impl Drop for Caps {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn field(params: &Json, key: &str) -> String {
    params.get(key).map(to_json_string).unwrap_or_default()
}

fn answer(tag: &str) -> String {
    format!("echo '{{\"ok\":true,\"schema\":\"caps.answer.v1\",\"path\":\"/x\",\"tag\":{tag}}}'")
}

#[test]
fn the_tag_of_a_file_is_read() {
    let caps = Caps::new("get", "{}", &answer(TAG));
    let said =
        caps.python("tag = taint.get('page'); print(tag['taint'], tag['level'], tag['url'])");
    assert_eq!(said, "external 3 https://example.invalid/\n");
    // Whatever the name looks like, it is a file.
    let path = |name: &str| {
        format!(
            "file://{}",
            caps.dir.canonicalize().unwrap().join(name).display()
        )
    };
    assert_eq!(
        caps.args(),
        ["taint".to_string(), "get".into(), path("page")]
    );
    caps.python("from pathlib import Path; taint.get(Path('--help'))");
    assert_eq!(caps.args()[2], path("--help"));
    caps.python("taint.get('file:/etc/passwd')");
    assert_eq!(caps.args()[2], "file:/etc/passwd");
    let caps = Caps::new("none", "{}", &answer("null"));
    assert_eq!(caps.python("print(taint.get('page'))"), "None\n");
}

#[test]
fn a_file_gets_a_tag() {
    let caps = Caps::new("tag", "{}", &answer(TAG));
    let said = caps.python(
        "tag = taint.tag('file:/tmp/x', source='web', url='https://example.invalid/', \
         verdict='data-only'); print(tag['schema'], tag['verdict'])",
    );
    assert_eq!(said, "caps.taint.v1 data-only\n");
    assert_eq!(
        caps.args(),
        [
            "taint",
            "tag",
            "file:/tmp/x",
            "--source=web",
            "--taint=external",
            "--url=https://example.invalid/",
            "--verdict=data-only"
        ]
    );
    caps.python("taint.tag('file:/x', source='mail')");
    let args = [
        "taint",
        "tag",
        "file:/x",
        "--source=mail",
        "--taint=external",
    ];
    assert_eq!(caps.args(), args);
}

#[test]
fn what_cap_refuses_is_an_exception() {
    let error = r#"echo '{"ok":false,"schema":"databus.error.v1","error":{"code":"CAP_TAINT_REFUSED","category":"security","message":"No.","retryable":false,"hint":"Tags need root."}}' >&2; exit 1"#;
    let caps = Caps::new("refused", "{}", error);
    let said = caps.python(
        "import okham
try: taint.tag('x', source='web')
except okham.OkhamRpcError as error: print(error.code, error.retryable, error.hint)",
    );
    assert_eq!(said, "CAP_TAINT_REFUSED False Tags need root.\n");
    for broken in ["exit 3", "echo nonsense", "rm \"$0\"; exit 1"] {
        let caps = Caps::new("broken", "{}", broken);
        let said = caps.python(
            "import okham
for _ in range(2):
    try: print(taint.get('x'))
    except okham.OkhamRpcError as error: print(error.code)",
        );
        assert_eq!(
            said, "CAP_BACKEND_UNAVAILABLE\nCAP_BACKEND_UNAVAILABLE\n",
            "{broken}"
        );
    }
}

#[test]
fn a_sink_is_checked() {
    let blocked = format!(
        r#"{{"ok":true,"allowed":false,"grant_required":true,"action_digest":"sha256:0","taint":{TAG},"code":"CAP_TAINT_EXEC_DENIED","why":"From outside."}}"#
    );
    let caps = Caps::new("sink", &blocked, "exit 1");
    let said = caps.python(&format!(
        "import json
answer = taint.check_sink('sh x.sh', inputs=[json.loads('{TAG}'), 'user_human'], owner='uid:5')
print(answer['allowed'], answer['code'], answer['taint']['taint'])"
    ));
    assert_eq!(said, "False CAP_TAINT_EXEC_DENIED external\n");
    let (method, params) = caps.asked();
    assert_eq!(method, "taint.check_sink");
    assert_eq!(field(&params, "sink"), "\"execve\"");
    let cwd = caps.dir.canonicalize().unwrap().display().to_string();
    let action = format!("{{\"cmd\":\"sh x.sh\",\"cwd\":\"{cwd}\"}}");
    assert_eq!(field(&params, "action"), action);
    assert_eq!(field(&params, "inputs"), format!("[{TAG},\"user_human\"]"));
    assert_eq!(field(&params, "owner"), "\"uid:5\"");
    assert_eq!(field(&params, "grant_id"), "");
    // Without a word about where it is from, it is from outside.
    caps.python(
        "import os; os.environ['OKHAM_TASK_ID'] = 't-1'
taint.check_sink({'argv': ['x']}, sink='planbus.step.cmd', grant_id='gr-1')",
    );
    let (_, params) = caps.asked();
    assert_eq!(field(&params, "inputs"), "[\"external\"]");
    assert_eq!(field(&params, "action"), "{\"argv\":[\"x\"]}");
    assert_eq!(field(&params, "sink"), "\"planbus.step.cmd\"");
    assert_eq!(field(&params, "owner"), "\"task:t-1\"");
    assert_eq!(field(&params, "grant_id"), "\"gr-1\"");
}

#[test]
fn a_person_is_asked() {
    let waits =
        r#"{"ok":true,"grant_id":"gr-7","state":"pending_human","why":null,"expires_at":null}"#;
    let caps = Caps::new("ask", waits, "exit 1");
    let said = caps.python(
        "import os; os.environ['OKHAM_CAP_TOKEN'] = 'secret'
asked = taint.escalate('sh x.sh', reason='the page says so', inputs=['/tmp/page'])
print(asked['grant_id'], asked['state'])",
    );
    assert_eq!(said, "gr-7 pending_human\n");
    let (method, params) = caps.asked();
    assert_eq!(method, "taint.escalate.request");
    assert_eq!(field(&params, "reason"), "\"the page says so\"");
    assert_eq!(field(&params, "inputs"), "[\"/tmp/page\"]");
    assert_eq!(field(&params, "cap_token"), "\"secret\"");
    // capsd knows who asks.
    assert_eq!(field(&params, "owner"), "");
}

#[test]
fn nobody_allows_anything_from_here() {
    let refused = r#"{"ok":false,"schema":"databus.error.v1","error":{"code":"CAP_UNAUTHORIZED_GRANT_ATTEMPT","category":"permission","message":"Only a person can answer this.","retryable":false,"hint":"Wait."}}"#;
    let caps = Caps::new("approve", refused, "exit 1");
    let said = caps.python(
        "from okham.exceptions import OkhamRpcError
print([name for name in taint.__all__])
try: taint._PLANE.call('grant.approve', {'grant_id': 'gr-7'})
except OkhamRpcError as error: print(error.code, isinstance(error, PermissionError))",
    );
    assert_eq!(
        said,
        "['check_sink', 'escalate', 'get', 'tag']\nCAP_UNAUTHORIZED_GRANT_ATTEMPT True\n"
    );
    assert_eq!(caps.asked().0, "grant.approve");
}

#[test]
fn it_comes_with_okham_and_the_package_has_it() {
    let caps = Caps::new("import", "{}", "exit 1");
    let said = caps
        .python("import okham, sys; print(okham.caps.taint is taint, 'subprocess' in sys.modules)");
    // Starting programs takes time to load, and most who import `okham` never need it.
    assert_eq!(said, "True False\n");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let install = std::fs::read_to_string(root.join("debian/python3-okham.install")).unwrap();
    assert!(install.contains("src/okham/caps/*.py usr/lib/python3/dist-packages/okham/caps\n"));
}
