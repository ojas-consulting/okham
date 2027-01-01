//! `okhamctl`: operator commands that concern every plane.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let code = okham_core::doctor::main(&args, &mut std::io::stdout(), &mut std::io::stderr());
    ExitCode::from(code)
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("okhamctl: the daemons use Unix domain sockets, so this needs a Unix host");
    ExitCode::from(2)
}
