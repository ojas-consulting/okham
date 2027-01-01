//! `cap`: run agent tasks in a sandbox. See `cap --help`.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("cap: every argument has to be UTF-8");
        return std::process::ExitCode::from(2);
    };
    let code = okham_caps::cli::main(&args);
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("cap: this needs Linux");
    std::process::ExitCode::from(2)
}
