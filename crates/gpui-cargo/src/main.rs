//! Cargo entry point for developing the native preview with either Xcode or Command Line Tools.
use std::{
    env,
    ffi::OsString,
    io,
    process::{self, Command, Stdio},
};

fn needs_runtime_shaders(macos: bool, available: impl Fn(&str) -> bool) -> bool {
    macos && (!available("metal") || !available("metallib"))
}

fn cargo_command(cargo: OsString, command: OsString, args: impl IntoIterator<Item = OsString>, runtime_shaders: bool) -> Command {
    let mut child = Command::new(cargo);
    child.arg(command);
    if runtime_shaders {
        child.args(["--features", "gpui/runtime_shaders"]);
    }
    child.args(args);
    child
}

fn run() -> io::Result<i32> {
    let mut args = env::args_os().skip(1);
    let command = args.next().ok_or_else(|| io::Error::other("expected a Cargo subcommand"))?;
    let runtime_shaders = needs_runtime_shaders(cfg!(target_os = "macos"), |tool| {
        Command::new("xcrun")
            .args(["--sdk", "macosx", "--find", tool])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    Ok(cargo_command(cargo, command, args, runtime_shaders).status()?.code().unwrap_or(1))
}

fn main() {
    process::exit(run().unwrap_or_else(|error| {
        eprintln!("cargo gpui: {error}");
        1
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_macs_missing_a_metal_tool_use_runtime_shaders() {
        assert!(!needs_runtime_shaders(false, |_| panic!("unexpected probe")));
        for (metal, metallib) in [(true, true), (false, true), (true, false), (false, false)] {
            let available = |tool: &str| match tool {
                "metal" => metal,
                "metallib" => metallib,
                _ => panic!("unexpected Metal tool"),
            };
            assert_eq!(needs_runtime_shaders(true, available), !(metal && metallib));
        }
    }

    #[test]
    fn forwards_arguments_without_shell_parsing_and_preserves_the_separator() {
        let args = ["-p", "tune-gpui", "--", "--data", "台帳 folder", "-D", "warnings"];
        for runtime in [false, true] {
            let cmd = cargo_command("cargo".into(), "run".into(), args.map(Into::into), runtime);
            let mut expected = vec!["run"];
            if runtime {
                expected.extend(["--features", "gpui/runtime_shaders"]);
            }
            expected.extend(args);
            assert!(cmd.get_args().eq(expected));
        }
    }
}
