//! `audit-admin`: what only an administrator does with the audit log.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match admin::run(&words) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, error)) => {
            eprintln!("audit-admin: {error}");
            ExitCode::from(code)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("audit-admin: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod admin {
    use okham_audit::anchor::Anchor;
    use okham_audit::keys::{FileKey, Signer};
    use okham_audit::old_logs::{self, OldLog, LOGS};
    use okham_audit::policy::{self, Policy};
    use okham_audit::redact::Redactor;
    use okham_audit::verify::{verify, Options};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;

    const USAGE: &str = "usage: audit-admin old-logs [--redact | --remove]
  Logs from before the audit log was signed. Nothing took the secrets out of them.
  Without an option this only says which there are.
  --redact  take out what looks like a secret, and keep the rest
  --remove  delete them
       audit-admin verify [--log=DIR] [--from-seq=N] [--anchor=FILE]
  Whether anything in the audit log was changed, taken out or put in. FILE has what
  `journalctl -u audit-ingestd` said about the end of the log, from another machine if
  possible. Without it nobody can tell whether the end was cut off, or all of it is new.
       audit-admin rotate-key
  Sign the audit log with a new key from now on. The old key names it in its last record and
  is deleted, so who has a copy of it can add nothing after that without it being seen.";

    pub fn run(words: &[&str]) -> Result<(), (u8, String)> {
        match words {
            ["--help" | "-h"] => {
                println!("{USAGE}");
                Ok(())
            }
            ["old-logs"] => old(None),
            ["old-logs", "--redact"] => old(Some(false)),
            ["old-logs", "--remove"] => old(Some(true)),
            ["verify", options @ ..] => check(options),
            ["rotate-key"] => rotate(),
            // As the user of the daemon, for `rotate-key`.
            ["--new-key"] => new_key(),
            _ => Err((2, USAGE.to_string())),
        }
    }

    const LOG: &str = "/var/log/okham/audit";

    /// Make a key, and have `audit-ingestd` go over to it.
    fn rotate() -> Result<(), (u8, String)> {
        let failed = |error: String| (1, error);
        let keys = Path::new(LOG).join("keys");
        let owner = std::fs::metadata(&keys);
        let owner = owner.map_err(|error| failed(format!("{}: {error}", keys.display())))?;
        // The directory is the daemon's. Root itself writes nothing where others can put links.
        let this = std::env::current_exe().map_err(|error| failed(error.to_string()))?;
        let mut maker = Command::new(this);
        maker.arg("--new-key").uid(owner.uid()).gid(owner.gid());
        let made = maker.output().map_err(|error| failed(error.to_string()))?;
        if !made.status.success() {
            let why = String::from_utf8_lossy(&made.stderr).trim().to_string();
            return Err(failed(format!("there is no new key: {why}")));
        }
        let id = String::from_utf8_lossy(&made.stdout).trim().to_string();
        let restart = Command::new("systemctl")
            .args(["try-restart", "audit-ingestd.service"])
            .status();
        if !restart.is_ok_and(|status| status.success()) {
            let what = "is made, but audit-ingestd did not start again with it";
            let hint = "`systemctl status audit-ingestd` says why";
            return Err(failed(format!("{id} {what}. {hint}")));
        }
        // Only the new one is left when the log has gone over to it.
        for _ in 0..50 {
            let names = std::fs::read_dir(&keys).map_err(|error| failed(error.to_string()))?;
            let is_key = |entry: &std::io::Result<std::fs::DirEntry>| {
                let path = entry.as_ref().map(std::fs::DirEntry::path);
                path.is_ok_and(|path| path.extension().is_some_and(|end| end == "key"))
            };
            if names.filter(is_key).count() == 1 {
                println!("The audit log is signed with {id} now. The old key is deleted.");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        println!("{id} is made. The audit log goes over to it when audit-ingestd starts.");
        Ok(())
    }

    fn new_key() -> Result<(), (u8, String)> {
        let key = FileKey::create(&Path::new(LOG).join("keys")).map_err(|error| (1, error))?;
        println!("{}", key.key_id());
        Ok(())
    }

    fn check(words: &[&str]) -> Result<(), (u8, String)> {
        let mut options = Options::default();
        let mut log = Path::new(LOG);
        for word in words {
            let usage = || (2, USAGE.to_string());
            match word.split_once('=').ok_or_else(usage)? {
                ("--log", dir) => log = Path::new(dir),
                ("--from-seq", seq) => options.from_seq = seq.parse().map_err(|_| usage())?,
                ("--anchor", file) => {
                    let text = std::fs::read_to_string(file);
                    let text = text.map_err(|error| (1, format!("{file}: {error}")))?;
                    let anchors = Anchor::read_all(&text);
                    options.anchors = anchors.map_err(|error| (1, format!("{file}: {error}")))?;
                }
                _ => return Err(usage()),
            }
        }
        let report = verify(log, &options).map_err(|error| (1, error))?;
        println!("{}", report.prose(options.anchors.is_empty()));
        match report.problem {
            None => Ok(()),
            Some(_) => Err((1, "the audit log is not as it was written".to_string())),
        }
    }

    /// Show the old logs, or remove them, or take the secrets out.
    fn old(remove: Option<bool>) -> Result<(), (u8, String)> {
        let failed = |error| (1, error);
        let policy = Policy::load(Path::new(policy::FILE)).map_err(failed)?;
        // The salt is only for hashes, and an old log gets none.
        let redactor = Redactor::new(&policy, b"").map_err(failed)?;
        let logs = old_logs::find(Path::new(LOGS), &redactor).map_err(failed)?;
        if logs.is_empty() {
            println!("There are no old logs.");
            return Ok(());
        }
        for log in &logs {
            let path = log.path.display();
            match remove {
                None => println!("{}", line(log)),
                Some(true) => {
                    let removed = std::fs::remove_file(&log.path);
                    removed.map_err(|error| failed(format!("{path}: {error}")))?;
                    println!("{path}: deleted");
                }
                Some(false) => {
                    old_logs::redact(&log.path, &redactor).map_err(failed)?;
                    println!("{path}: secrets taken out of {} lines", log.secrets);
                }
            }
        }
        match remove {
            None => println!(
                "These are from before the audit log was signed, and nothing took the secrets \
                 out of them.\n`audit-admin old-logs --redact` takes out what looks like one, \
                 `audit-admin old-logs --remove` deletes the files."
            ),
            Some(true) => {}
            Some(false) => println!(
                "A secret that looks like ordinary text can still be in there. To be sure, use \
                 --remove."
            ),
        }
        Ok(())
    }

    fn line(log: &OldLog) -> String {
        let who = match log.others_read {
            true => "EVERYBODY on this machine can read it",
            false => "only root and the daemon that wrote it can read it",
        };
        format!(
            "{}: {} lines, {} KiB, {} with what looks like a secret; {who}",
            log.path.display(),
            log.lines,
            log.bytes.div_ceil(1024),
            log.secrets
        )
    }
}
