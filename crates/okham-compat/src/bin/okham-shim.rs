//! The launcher behind every shim (ST-CMP.1, 4 and 5). It becomes the command that it was
//! called as, or runs it and prints records.

#[cfg(unix)]
fn main() {
    use mode::Stream;
    use okham_compat::{alias, call, mode, real_command, DEPTH, REAL_DIR};
    use std::os::unix::process::CommandExt;

    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_default();
    let mut args: Vec<_> = args.collect();
    let env = |name: &str| std::env::var(name).ok();
    let called = std::path::Path::new(&argv0).file_name().unwrap_or_default();
    let renamed = alias::hint(&called.to_string_lossy(), &env);
    let launcher = std::env::current_exe();
    let real = launcher.and_then(|own| Ok((real_command(&argv0, REAL_DIR.as_ref(), &own)?, own)));
    let error = match real {
        Ok((real, own)) => {
            let name = real.file_name().unwrap_or_default();
            let form = if renamed || call::is_endless(&name.to_string_lossy(), &args) {
                None
            } else {
                mode::records(&env, &mut args, || mode::captured(Stream::Stdout))
            };
            if mode::is_for_an_agent(&env) {
                for (variable, value) in call::NO_QUESTIONS {
                    if std::env::var_os(variable).is_none() {
                        std::env::set_var(variable, value);
                    }
                }
            }
            if std::env::var_os(DEPTH).map_or(true, |depth| depth.is_empty() || depth == "0") {
                std::env::set_var(DEPTH, "1");
            }
            if let Some(path) = std::env::var_os("PATH") {
                std::env::set_var("PATH", call::without_shims(&path, name, &own));
            }
            if let Some(form) = form {
                let input = call::reads_input(&name.to_string_lossy(), &args)
                    || mode::input_is_for_the_command();
                args.insert(0, real.into());
                let mut out = std::io::stdout().lock();
                std::process::exit(okham_databus::cli::shim(args, form, input, &mut out));
            }
            let mut command = std::process::Command::new(real);
            command.arg0(&argv0).args(args).exec()
        }
        Err(error) => error,
    };
    eprintln!(
        "okham-shim: {REAL_DIR}/{}: {error}",
        called.to_string_lossy()
    );
    // As a shell reports it.
    let missing = error.kind() == std::io::ErrorKind::NotFound;
    std::process::exit(if missing { 127 } else { 126 });
}

#[cfg(not(unix))]
fn main() {}
