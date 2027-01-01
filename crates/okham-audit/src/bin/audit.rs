//! `audit`: what happened on this machine. See `audit --help`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let (mut input, mut out) = (std::io::stdin(), std::io::stdout());
    let code = okham_audit::cli::main(&args, &mut input, &mut out);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("audit: this needs Linux");
    ExitCode::from(2)
}
