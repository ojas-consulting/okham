//! ST-DAT.11 — apt-get and dpkg through their status file descriptor.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;

/// An `apt-get` that writes a recorded status stream to the fd it was given.
fn apt(name: &str, status: &str, stdout: &str, code: i32) -> Fakes {
    let fakes = Fakes::new(&format!("dat11-{name}"));
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    fakes.add("apt-get", &format!(
        "echo \"$@\" > {}/args\nfor a; do case \"$a\" in APT::Status-Fd=*) fd=${{a#*=}};; esac; done\n\
         cat {dir}/{stdout}\ncat {dir}/{status} >/proc/self/fd/$fd\nexit {code}", fakes.0.display()));
    fakes
}

fn row(items: &[Json], package: &str) -> (String, String) {
    let item = items
        .iter()
        .find(|i| i.get("package") == Some(&package.into()))
        .expect(package);
    let text = |key: &str| {
        item.get(key)
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string()
    };
    (text("action"), text("version"))
}

#[test]
fn an_installation_is_one_row_per_package() {
    let fakes = apt("install", "apt-status.txt", "apt-stdout.txt", 0);
    let run = wrap(
        &["--", "apt-get", "install", "-y", "socat"],
        &[("PATH", &fakes.path())],
    );
    let items = run.items("apt.package_action.v1");
    assert_eq!(
        row(&items, "socat"),
        ("install".into(), "1.8.0.0-4ubuntu0.1".into()),
        "{}",
        run.text
    );
    let pct = items.iter().find_map(|i| i.get("progress_pct"));
    assert!(pct.is_some());
    assert!(
        run.text.len() < 2500,
        "{} bytes: {}",
        run.text.len(),
        run.text
    );
    let called = std::fs::read_to_string(fakes.0.join("args")).unwrap();
    assert!(called.trim().ends_with("install -y socat"), "{called}");
}

#[test]
fn nobody_confirms_on_behalf_of_the_caller() {
    let fakes = apt("confirm", "apt-status.txt", "apt-stdout.txt", 0);
    wrap(
        &["--", "apt-get", "remove", "socat"],
        &[("PATH", &fakes.path())],
    );
    let called = std::fs::read_to_string(fakes.0.join("args")).unwrap();
    assert!(
        !called.contains("-y") && !called.contains("Assume-Yes"),
        "{called}"
    );
}

#[test]
fn a_failing_package_is_named() {
    let fakes = apt("error", "apt-status-error.txt", "apt-stdout.txt", 100);
    let run = wrap(
        &["--", "apt-get", "install", "-y", "broken"],
        &[("PATH", &fakes.path())],
    );
    assert_eq!(run.code, 100);
    assert_eq!(
        row(&run.items("apt.package_action.v1"), "broken").0,
        "error"
    );
    assert_eq!(
        run.error("details").get("package"),
        Some(&"broken".into()),
        "{}",
        run.text
    );
    assert!(run.error("message").as_str().unwrap().contains("broken"));
}

#[test]
fn an_unanswered_question_is_recognised() {
    let fakes = Fakes::new("dat11-abort");
    fakes.add(
        "apt-get",
        "echo 'Do you want to continue? [Y/n] Abort.'; exit 1",
    );
    let run = wrap(
        &["--", "apt-get", "install", "x"],
        &[("PATH", &fakes.path())],
    );
    assert_eq!(run.error("code"), "DATABUS_INTERACTIVE_PROMPT".into());
    assert!(run.error("hint").as_str().unwrap().contains("-y"));
}

#[test]
fn dpkg_reports_the_same_way() {
    let fakes = Fakes::new("dat11-dpkg");
    fakes.add("dpkg", "while [ $# -gt 0 ]; do [ \"$1\" = --status-fd ] && fd=$2; shift; done
printf 'processing: install: tool\\nstatus: tool: half-installed\\nstatus: tool:amd64: unpacked\\nprocessing: configure: tool\\nstatus: tool:amd64: installed\\n' >/proc/self/fd/$fd
echo 'Setting up tool (2.1-1) ...'");
    let run = wrap(
        &["--", "dpkg", "-i", "tool.deb"],
        &[("PATH", &fakes.path())],
    );
    let items = run.items("apt.package_action.v1");
    assert_eq!(
        (items.len(), row(&items, "tool")),
        (1, ("install".into(), "2.1-1".into())),
        "{}",
        run.text
    );
}

#[test]
fn a_trigger_is_no_installation_and_a_removal_no_purge() {
    // As dpkg 1.22 says it for `dpkg -r sl`, and for a package that has settings.
    let fakes = Fakes::new("dat11-trigger");
    fakes.add("dpkg", "while [ $# -gt 0 ]; do [ \"$1\" = --status-fd ] && fd=$2; shift; done
printf 'status: sl: installed\\nprocessing: remove: sl\\nstatus: sl: half-configured\\nstatus: sl: half-installed\\nstatus: man-db: triggers-pending\\nstatus: sl: config-files\\nstatus: sl: not-installed\\n' >/proc/self/fd/$fd
printf 'processing: purge: old\\nstatus: old: config-files\\nstatus: old: not-installed\\nprocessing: configure: new\\nstatus: new: installed\\n' >/proc/self/fd/$fd
printf 'processing: trigproc: man-db\\nstatus: man-db: half-configured\\nstatus: man-db: installed\\nprocessing: trigproc: new\\nstatus: new: half-configured\\nstatus: new: installed\\n' >/proc/self/fd/$fd");
    let run = wrap(&["--", "dpkg", "-r", "sl"], &[("PATH", &fakes.path())]);
    let items = run.items("apt.package_action.v1");
    let action = |package| row(&items, package).0;
    assert_eq!(
        [action("sl"), action("old"), action("new"), action("man-db")],
        ["remove", "purge", "install", "trigger"],
        "{}",
        run.text
    );
}
