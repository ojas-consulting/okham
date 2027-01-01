//! `databus`: run commands and get records. See `databus --help`.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let code = okham_databus::cli::main(&args, &mut std::io::stdout());
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("databus: this needs a Unix host");
    ExitCode::from(2)
}
