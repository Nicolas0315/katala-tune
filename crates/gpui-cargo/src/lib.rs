//! Shared Cargo arguments for CLT and full Xcode development.
#[cfg(feature = "artifact")]
pub mod artifact;
use std::{
    ffi::OsString,
    process::{Command, Stdio},
};

fn needs_runtime_shaders(macos: bool, available: impl Fn(&str) -> bool) -> bool {
    macos && (!available("metal") || !available("metallib"))
}

pub fn cargo_command(cargo: OsString, command: OsString, args: impl IntoIterator<Item = OsString>, runtime_shaders: bool) -> Command {
    let mut child = Command::new(cargo);
    child.arg(command);
    if runtime_shaders {
        child.args(["--features", "gpui/runtime_shaders"]);
    }
    child.args(args);
    child
}

pub fn runtime_shaders() -> bool {
    needs_runtime_shaders(cfg!(target_os = "macos"), |tool| {
        Command::new("xcrun")
            .args(["--sdk", "macosx", "--find", tool])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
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
