use std::{
    ffi::OsString,
    fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const APP: &str = "Katala Tune GPUI Preview.app";
const EXE: &str = "katala-tune-gpui";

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

fn git(root: &Path, arg: &str) -> io::Result<String> {
    let output = Command::new("git").current_dir(root).args(["rev-parse", arg]).output()?;
    if !output.status.success() {
        return Err(io::Error::other("could not determine the package source revision"));
    }
    String::from_utf8(output.stdout).map(|s| s.trim_end().to_owned()).map_err(io::Error::other)
}

fn run(cargo: OsString, runtime_shaders: bool) -> io::Result<i32> {
    let root = PathBuf::from(git(&std::env::current_dir()?, "--show-toplevel")?);
    let revision = git(&root, "HEAD")?;
    let args = ["--locked", "--release", "--package", "tune-gpui", "--bin", EXE, "--message-format=json-render-diagnostics"];
    let mut child =
        gpui_cargo::cargo_command(cargo, "build".into(), args.map(Into::into), runtime_shaders).current_dir(&root).stdout(Stdio::piped()).spawn()?;
    let result = executable(BufReader::new(child.stdout.take().expect("piped Cargo output")));
    let status = child.wait()?;
    if !status.success() {
        return Ok(status.code().unwrap_or(1));
    }
    let app = bundle(&root, &result?, &revision)?;
    println!("{}", app.display());
    Ok(0)
}

fn bundle(root: &Path, binary: &Path, revision: &str) -> io::Result<PathBuf> {
    let dist = root.join("dist");
    fs::create_dir_all(&dist)?;
    let stage = tempfile::Builder::new().prefix(".gpui-package-").tempdir_in(&dist)?;
    let candidate = stage.path().join(APP);
    let contents = candidate.join("Contents");
    fs::create_dir_all(contents.join("MacOS"))?;
    fs::create_dir(contents.join("Resources"))?;
    let target = contents.join("MacOS").join(EXE);
    fs::copy(binary, &target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    }
    fs::copy(root.join("build/icon.icns"), contents.join("Resources/icon.icns"))?;
    let version = env!("CARGO_PKG_VERSION").split('-').next().unwrap();
    fs::write(contents.join("Info.plist"), include_str!("Info.plist.in").replace("@VERSION@", version).replace("@REVISION@", revision))?;
    for args in [&["--force", "--sign", "-"][..], &["--verify", "--deep", "--strict"]] {
        let status = Command::new("codesign").args(args).arg(&candidate).status()?;
        if !status.success() {
            return Err(io::Error::other(format!("codesign failed with {status}")));
        }
    }
    let final_app = dist.join(APP);
    let previous = stage.path().join("previous.app");
    let existed = match fs::rename(&final_app, &previous) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Err(error) = fs::rename(&candidate, &final_app) {
        if existed && let Err(rollback) = fs::rename(&previous, &final_app) {
            let retained = stage.keep();
            return Err(io::Error::other(format!("could not publish app ({error}) or restore its predecessor ({rollback}); backup in {}", retained.display())));
        }
        return Err(error);
    }
    Ok(final_app)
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

fn main() {
    if !cfg!(target_os = "macos") {
        eprintln!("macOS is required to package the GPUI .app");
        std::process::exit(1);
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    std::process::exit(run(cargo, gpui_cargo::runtime_shaders()).unwrap_or_else(|error| {
        eprintln!("cargo gpui package-macos: {error}");
        1
    }));
}
