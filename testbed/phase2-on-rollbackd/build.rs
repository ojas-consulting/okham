//! The tests ask cargo for programs that belong to another package.

use std::path::PathBuf;

fn main() {
    let out = std::env::var_os("OUT_DIR").map(PathBuf::from);
    // target/debug/build/phase2-…/out
    let target = out.as_deref().and_then(|out| out.ancestors().nth(3));
    for name in ["plan", "planbusd"] {
        if let Some(target) = target {
            let program = target.join(name);
            println!("cargo:rustc-env=CARGO_BIN_EXE_{name}={}", program.display());
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}
