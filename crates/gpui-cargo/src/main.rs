//! Cargo entry point for developing the native preview with either Xcode or Command Line Tools.
use gpui_cargo::{cargo_command, runtime_shaders};
use std::{
    env, io,
    path::Path,
    process::{self, Command},
};

fn run() -> io::Result<i32> {
    let mut args = env::args_os().skip(1);
    let command = args.next().ok_or_else(|| io::Error::other("expected a Cargo subcommand"))?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    if command == "package-macos" {
        if !cfg!(target_os = "macos") {
            return Err(io::Error::other("macOS is required to package the GPUI .app"));
        }
        if args.next().is_some() {
            return Err(io::Error::other("package-macos does not take arguments"));
        }
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        return Ok(Command::new(cargo)
            .args(["run", "--quiet", "--locked", "--manifest-path"])
            .arg(manifest)
            .args(["--features", "macos-package", "--bin", "gpui-package-macos"])
            .status()?
            .code()
            .unwrap_or(1));
    }
    Ok(cargo_command(cargo, command, args, runtime_shaders()).status()?.code().unwrap_or(1))
}

fn main() {
    process::exit(run().unwrap_or_else(|error| {
        eprintln!("cargo gpui: {error}");
        1
    }));
}
