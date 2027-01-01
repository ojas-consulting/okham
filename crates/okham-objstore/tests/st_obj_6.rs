//! ST-OBJ.6 — `systemd_units`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_databus::error::ErrorEnvelope;
use okham_objstore::table::Value;
use okham_objstore::tables::systemd_units::{Systemctl, Systemd, SystemdUnits};
use std::sync::{Arc, Mutex};

const SHOWN: &str = "Id=nginx.service
ActiveState=failed
SubState=failed
LoadState=loaded
UnitFileState=enabled
Result=exit-code
Description=A web server
MainPID=0
Slice=system.slice
FragmentPath=/usr/lib/systemd/system/nginx.service
ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; start_time=[n/a] }
MemoryCurrent=[not set]
NRestarts=0

Id=dbus.service
ActiveState=active
SubState=running
LoadState=loaded
UnitFileState=static
Result=success
Description=D-Bus = System Message Bus
MainPID=42
Slice=system.slice
FragmentPath=/usr/lib/systemd/system/dbus.service
ExecStart={ path=/usr/bin/dbus-daemon ; argv[]=@dbus-daemon @dbus-daemon --system ; ignore_errors=no }
MemoryCurrent=2097152
NRestarts=2
";

struct Fake(Arc<Mutex<Vec<String>>>);

const LISTED: &str = r#"[
{"unit":"nginx.service","load":"loaded","active":"failed","sub":"failed","description":"A web server"},
{"unit":"dbus.service","load":"loaded","active":"active","sub":"running","description":"D-Bus = System Message Bus"}]"#;

impl Systemd for Fake {
    fn list(&self) -> Result<String, ErrorEnvelope> {
        self.0.lock().unwrap().push("list".to_string());
        Ok(LISTED.to_string())
    }

    fn show(&self, units: &[&str]) -> Result<String, ErrorEnvelope> {
        self.0
            .lock()
            .unwrap()
            .push(format!("show {}", units.join(" ")));
        let blocks = SHOWN.split("\n\n");
        let asked = |block: &&str| {
            units
                .iter()
                .any(|unit| block.contains(&format!("Id={unit}\n")))
        };
        Ok(blocks.filter(asked).collect::<Vec<_>>().join("\n\n"))
    }
}

#[test]
fn properties_become_columns() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let engine = engine(SystemdUnits::with(Box::new(Fake(Arc::clone(&asked)))));
    let found = rows(&engine, "SELECT unit, sub_state, result, main_pid, memory_current, exec_start FROM systemd_units WHERE active_state = 'failed'");
    assert_eq!(
        found,
        [[
            "nginx.service".into(),
            "failed".into(),
            "exit-code".into(),
            Value::Null,
            Value::Null,
            "/usr/sbin/nginx -g daemon on; master_process on;".into(),
        ]]
    );
    let found = rows(&engine, "SELECT description, main_pid, memory_current, restarts FROM systemd_units WHERE unit = 'dbus.service'");
    assert_eq!(
        found,
        [[
            "D-Bus = System Message Bus".into(),
            Value::Int(42),
            Value::Int(2_097_152),
            Value::Int(2)
        ]]
    );
    assert_eq!(
        *asked.lock().unwrap(),
        ["list", "show nginx.service", "show dbus.service"],
        "details only of the units that matter"
    );
}

/// systemd needs a millisecond for the details of one unit, and as much for a list of all.
#[test]
fn details_are_only_asked_for_if_they_are_wanted() {
    for (sql, expected, wanted) in [
        (
            "SELECT unit, load_state, sub_state, description FROM systemd_units WHERE active_state = 'failed'",
            "nginx.service loaded failed A web server",
            &["list"][..],
        ),
        ("SELECT count(*) FROM systemd_units", "2", &["list"]),
        (
            "SELECT main_pid FROM systemd_units WHERE unit LIKE 'DBUS%'",
            "42",
            &["list", "show dbus.service"],
        ),
        (
            "SELECT unit FROM systemd_units WHERE unit LIKE '%s_rv_ce' AND restarts > 1",
            "dbus.service",
            &["list", "show nginx.service dbus.service"],
        ),
        (
            "SELECT main_pid FROM systemd_units WHERE unit LIKE 'x%'",
            "",
            &["list"],
        ),
        (
            "SELECT unit FROM systemd_units WHERE active_state = 'failed' OR sub_state = 'running' ORDER BY 1 DESC LIMIT 1",
            "nginx.service",
            &["list"],
        ),
    ] {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let engine = engine(SystemdUnits::with(Box::new(Fake(Arc::clone(&asked)))));
        let found = rows(&engine, sql);
        let text = |value: &Value| match value {
            Value::Text(text) => text.clone(),
            Value::Int(number) => number.to_string(),
            other => format!("{other:?}"),
        };
        let found: Vec<_> = found.iter().flatten().map(text).collect();
        assert_eq!(found.join(" "), expected, "{sql}");
        let mut asked = asked.lock().unwrap().clone();
        asked.dedup();
        assert_eq!(asked, wanted, "{sql}");
    }
}

#[test]
fn the_real_one_answers_or_says_why_not() {
    match ask(
        &engine(SystemdUnits::with(Box::new(Systemctl))),
        "SELECT DISTINCT active_state FROM systemd_units",
    ) {
        // Every system has some that are loaded and do nothing now.
        Ok((found, _)) => {
            for state in ["active", "inactive"] {
                assert!(found.contains(&vec![state.into()]), "{state}: {found:?}");
            }
        }
        Err(error) => {
            assert_eq!(error.code, "OBJ_BACKEND_UNAVAILABLE", "{}", error.message);
            assert!(error.hint.contains("container"));
        }
    }
}
