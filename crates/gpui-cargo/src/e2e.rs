//! Exercise the preview that Cargo just built, using an isolated ledger and database.
use gpui_cargo::{artifact, cargo_command, runtime_shaders};
use serde_json::Value;
use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

#[derive(Debug)]
enum Failure {
    Io(io::Error),
    Child(ExitStatus),
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn explicit(name: &str) -> io::Result<OsString> {
    env::var_os(name).filter(|value| !value.is_empty()).ok_or_else(|| io::Error::other(format!("set {name} to an explicit path")))
}

fn selftest(bin: &Path, config: &Path, data: &Path, extra: &[&OsStr]) -> Result<String, Failure> {
    let output =
        Command::new(bin).arg("--selftest").args(extra).arg("--config").arg(config).arg("--data").arg(data).stderr(std::process::Stdio::inherit()).output()?;
    let text = String::from_utf8(output.stdout).map_err(io::Error::other)?;
    print!("{text}");
    if !output.status.success() {
        return Err(Failure::Child(output.status));
    }
    Ok(text)
}

fn expect(ok: bool, expected: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(io::Error::other(format!("expected {expected}"))) }
}

fn run() -> Result<i32, Failure> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("workspace root");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let runtime = runtime_shaders();
    let tmp = tempfile::tempdir()?;
    let reservation = tmp.path().join("synthetic-collection.lock");
    fs::File::create_new(&reservation)?;
    let tests = |extra: &[&str]| -> io::Result<i32> {
        let args = ["--locked", "--release", "--package", "tune-gpui"].into_iter().chain(extra.iter().copied());
        Ok(cargo_command(cargo.clone(), "test".into(), args.map(Into::into), runtime)
            .current_dir(root)
            .env("TUNE_TEST_COLLECTION_LOCK", &reservation)
            .status()?
            .code()
            .unwrap_or(1))
    };
    let status = tests(&[])?;
    if status != 0 {
        return Ok(status);
    }
    let (status, bin) = artifact::build(root, cargo.clone(), runtime)?;
    if !status.success() {
        return Ok(status.code().unwrap_or(1));
    }
    let bin = bin?;
    let config = tmp.path().join("nodes.json");
    let mut fixture: Value = serde_json::from_slice(&fs::read(root.join("config/nodes.example.json"))?).map_err(io::Error::from)?;
    let nodes = fixture["nodes"].as_array_mut().ok_or_else(|| io::Error::other("invalid example ledger"))?;
    let count = nodes.len();
    for node in nodes {
        node["connectivity"] = false.into();
    }
    fs::write(&config, serde_json::to_vec(&fixture).map_err(io::Error::from)?)?;
    let out = selftest(&bin, &config, &tmp.path().join("data"), &[])?;
    let expected = format!("selftest ok nodes={count} views=17");
    expect(out.trim_end_matches(['\r', '\n']) == expected, &expected)?;
    let status = tests(&["--test", "saved_views", "--", "--ignored"])?;
    if status != 0 {
        return Ok(status);
    }
    println!("e2e-gpui OK");
    if cfg!(target_os = "macos") {
        let status = tests(&["--test", "native_shutdown", "--", "--ignored", "--test-threads=1"])?;
        if status != 0 {
            return Ok(status);
        }
        println!("e2e-gpui native shutdown OK");
    }
    if let Some(node) = env::var_os("E2E_LIVE_NODE").filter(|n| !n.is_empty()) {
        let out = selftest(&bin, &PathBuf::from(explicit("E2E_CONFIG")?), &tmp.path().join("live-data"), &["--live".as_ref(), &node])?;
        let points = out.lines().find_map(|line| line.strip_prefix("selftest live points=")).and_then(|s| s.parse::<usize>().ok());
        expect(points.is_some_and(|n| n >= 3), "at least three Live samples")?;
        println!("e2e-gpui live OK");
    }
    if env::var_os("E2E_LOGS").is_some_and(|v| !v.is_empty()) {
        let out = selftest(&bin, &PathBuf::from(explicit("E2E_CONFIG")?), &PathBuf::from(explicit("E2E_DATA")?), &["--logs".as_ref()])?;
        expect(out.lines().any(|s| s.starts_with("selftest logs rows=")), "saved log rows")?;
        println!("e2e-gpui logs OK");
    }
    let out = selftest(&bin, &config, &tmp.path().join("confirm-data"), &["--confirm-demo".as_ref()])?;
    expect(out.lines().filter(|s| s.starts_with("selftest confirm")).eq(["selftest confirm shown=true approved=false"]), "confirmation shown and cancelled")?;
    println!("e2e-gpui confirm OK");
    let review = root.join("test/fixtures/review/task-completion.json");
    let out = selftest(&bin, &config, &tmp.path().join("review-data"), &["--review".as_ref(), review.as_os_str()])?;
    expect(out.lines().filter(|s| s.starts_with("selftest review")).eq(["selftest review rows=3"]), "three review rows")?;
    println!("e2e-gpui review OK");
    Ok(0)
}
fn main() {
    std::process::exit(match run() {
        Ok(code) => code,
        Err(Failure::Child(status)) => {
            eprintln!("cargo gpui e2e: selftest exited with {status}");
            status.code().unwrap_or(1)
        }
        Err(Failure::Io(error)) => {
            eprintln!("cargo gpui e2e: {error}");
            1
        }
    });
}
