//! `audit-bridge`: brings what the kernel reports about agent tasks into the audit log
//! (ST-AUD.6).

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match bridge::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("audit-bridge: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("audit-bridge: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod bridge {
    use okham_audit::kernel::{task_of_process, write, Kernel};
    use okham_core::audit_client;
    use okham_core::audit_trail::AuditTrail;
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::{to_json_string, Json};
    use okham_core::seams::{AuditEvent, AuditSink, SeamError};
    use rustix::io::Errno;
    use rustix::net::{
        bind, netlink, recv, socket_with, sockopt, AddressFamily, RecvFlags, SocketFlags,
        SocketType,
    };
    use std::error::Error;
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    const USAGE: &str = "usage: audit-bridge [--print | --audit-log=FILE] [--stdin]
  --print   print the events instead of writing them down
  --stdin   read lines as auditd writes them, not the kernel";

    /// Then a new file is started.
    const AUDIT_FILE: u64 = 64 << 20;
    /// What waits longer than this gets no more records.
    const TICK: Duration = Duration::from_secs(2);
    /// Everybody who may read the reports is in this group, see `linux/audit.h`.
    const READERS: u32 = 1;
    /// So much may wait here if a lot happens at once.
    const BUFFER: usize = 8 << 20;

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut log = "/var/log/okham/audit-bridge/audit.jsonl".to_string();
        let (mut print, mut stdin) = (false, false);
        for arg in args {
            match arg.split_once('=') {
                Some(("--audit-log", file)) => log = file.to_string(),
                None if arg == "--print" => print = true,
                None if arg == "--stdin" => stdin = true,
                _ => return Err(format!("{arg:?} is no option\n{USAGE}").into()),
            }
        }
        let sink: Box<dyn AuditSink> = match print {
            true => Box::new(Print),
            false => audit_client::open(Path::new(&log), AUDIT_FILE)
                .map_err(|error| format!("{log}: {error}"))?,
        };
        let trail = AuditTrail::new(sink);
        let mut kernel = Kernel::new(Box::new(task_of_process));
        if stdin {
            for line in std::io::stdin().lock().split(b'\n') {
                let line = line?;
                write(&trail, kernel.line(&String::from_utf8_lossy(&line)))?;
            }
            return Ok(write(&trail, kernel.finish())?);
        }
        listen(&trail, &mut kernel)
    }

    fn listen(trail: &AuditTrail, kernel: &mut Kernel) -> Result<(), Box<dyn Error>> {
        let flags = SocketFlags::CLOEXEC;
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            flags,
            Some(netlink::AUDIT),
        )?;
        bind(&socket, &netlink::SocketAddrNetlink::new(0, READERS))
            .map_err(|error| format!("the kernel does not let me read its reports: {error}"))?;
        sockopt::set_socket_recv_buffer_size(&socket, BUFFER)?;
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Recv, Some(TICK))?;
        let mut log = open_log();
        // What it threw away before is no news.
        while let Some(line) = log.as_mut().and_then(next_line) {
            kernel.kmsg(&line);
        }
        let notifier = Notifier::from_env()?;
        let variable = |name| std::env::var(name).ok();
        let (usec, pid) = (variable("WATCHDOG_USEC"), variable("WATCHDOG_PID"));
        let watchdog = watchdog_interval(usec.as_deref(), pid.as_deref(), std::process::id());
        notifier.ready()?;
        write(
            trail,
            vec![AuditEvent::on_host("kernel.watching", Json::Object(vec![]))],
        )?;

        let mut buffer = vec![0; 64 << 10];
        let mut ticked = Instant::now();
        loop {
            match recv(&socket, &mut buffer[..], RecvFlags::empty()) {
                Ok((bytes, _)) => {
                    // `struct nlmsghdr`: length, kind, flags, number, sender.
                    let message = &buffer[..bytes];
                    if let (Some(kind), Some(text)) = (message.get(4..6), message.get(16..)) {
                        let kind = u16::from_ne_bytes([kind[0], kind[1]]);
                        let text = String::from_utf8_lossy(text);
                        let text = text.trim_end_matches(['\0', '\n']);
                        write(trail, kernel.message(kind, text))?;
                    }
                }
                Err(Errno::NOBUFS) => write(trail, vec![kernel.overrun()])?,
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
            if ticked.elapsed() >= TICK.min(watchdog.unwrap_or(TICK)) {
                ticked = Instant::now();
                while let Some(line) = log.as_mut().and_then(next_line) {
                    write(trail, kernel.kmsg(&line).into_iter().collect())?;
                }
                write(trail, kernel.tick())?;
                trail.tell()?;
                let _ = notifier.watchdog();
            }
        }
    }

    /// Without it only what the kernel itself threw away stays unknown.
    fn open_log() -> Option<File> {
        let flags = rustix::fs::OFlags::NONBLOCK.bits();
        let flags = i32::try_from(flags).unwrap_or_default();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open("/dev/kmsg");
        file.map_err(|error| eprintln!("audit-bridge: /dev/kmsg: {error}"))
            .ok()
    }

    /// One message, or `None` if there is no more now.
    fn next_line(log: &mut File) -> Option<String> {
        let mut line = [0; 8 << 10];
        loop {
            match log.read(&mut line) {
                Ok(0) => return None,
                Ok(bytes) => return Some(String::from_utf8_lossy(&line[..bytes]).into_owned()),
                // Older messages were written over. The next one is there.
                Err(error) if error.raw_os_error() == Some(Errno::PIPE.raw_os_error()) => {}
                Err(_) => return None,
            }
        }
    }

    struct Print;

    impl AuditSink for Print {
        fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
            let line = to_json_string(&event.to_json());
            writeln!(std::io::stdout(), "{line}")
                .map_err(|error| SeamError::Unavailable(error.to_string()))
        }
    }
}
