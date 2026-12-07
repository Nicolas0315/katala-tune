use crate::cargo_command;
use std::{
    ffi::OsString,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
};
pub const EXE: &str = "katala-tune-gpui";
fn executable(reader: impl BufRead) -> io::Result<PathBuf> {
    let mut binary = None;
    for line in reader.lines() {
        let line = line?;
        let message: serde_json::Value = serde_json::from_str(&line).map_err(io::Error::other)?;
        if message["reason"] == "compiler-artifact"
            && message["target"]["name"] == EXE
            && let Some(path) = message["executable"].as_str()
        {
            binary = Some(PathBuf::from(path));
        }
    }
    binary.ok_or_else(|| io::Error::other("Cargo did not report the GPUI executable"))
}

pub fn build(root: &Path, cargo: OsString, runtime_shaders: bool) -> io::Result<(ExitStatus, io::Result<PathBuf>)> {
    let args = ["--locked", "--release", "--package", "tune-gpui", "--bin", EXE, "--message-format=json-render-diagnostics"];
    let mut child = cargo_command(cargo, "build".into(), args.map(Into::into), runtime_shaders).current_dir(root).stdout(Stdio::piped()).spawn()?;
    let result = executable(BufReader::new(child.stdout.take().expect("piped Cargo output")));
    let status = child.wait()?;
    Ok((status, result))
}
#[test]
fn discovers_the_requested_executable_even_in_a_configured_target_directory() {
    let messages = br#"{"reason":"compiler-artifact","target":{"name":"gpui"},"executable":null}
{"reason":"compiler-artifact","target":{"name":"another"},"executable":"/other"}
{"reason":"compiler-artifact","target":{"name":"katala-tune-gpui"},"executable":"/external drive/target/custom/release/katala-tune-gpui"}
{"reason":"build-finished","success":true}
"#;
    assert_eq!(executable(&messages[..]).unwrap(), Path::new("/external drive/target/custom/release/katala-tune-gpui"));
    assert!(executable(&b""[..]).is_err());
}
