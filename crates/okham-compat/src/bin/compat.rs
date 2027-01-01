//! `compat`: what becomes of a command inside an agent task. See `compat --help`.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let code = okham_compat::cli::main(&args, &mut std::io::stdout());
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("compat: this needs a Unix host");
    ExitCode::from(2)
}
