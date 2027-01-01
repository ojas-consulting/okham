//! See `okham_objstore::bench`.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use okham_objstore::bench::{run, Options};
    use std::process::ExitCode;

    const USAGE: &str = "usage: objbench [--socket=PATH] [--dir=DIR] [--files=N] [--samples=N] \
                         [--spill-bytes=N]\n\nPrints JSON lines. Exit code: 0 fast enough, 1 not, \
                         2 it could not be measured.";
    let mut options = Options::default();
    for arg in std::env::args().skip(1) {
        let parsed = arg.split_once('=').and_then(|(name, value)| {
            match name {
                "--socket" => options.socket = value.into(),
                "--dir" => options.dir = value.into(),
                "--files" => options.files = value.parse().ok()?,
                "--samples" => options.samples = value.parse().ok()?,
                "--spill-bytes" => options.spill_bytes = value.parse().ok()?,
                _ => return None,
            }
            Some(())
        });
        if parsed.is_none() {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    match run(&options, &mut std::io::stdout().lock()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("objbench: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}
