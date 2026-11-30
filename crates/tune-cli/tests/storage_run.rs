use serde_json::Value;
#[cfg(any(windows, target_os = "macos"))]
use serde_json::json;
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn wrapper(dir: &Path, report: &str, expected: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tune"));
    c.current_dir(dir).args([
        "storage-run",
        "--job-id",
        "sample",
        "--target",
        ".",
        "--report",
        report,
        "--expected-peak-bytes",
        expected,
        "--other-reserved-bytes",
        "0",
        "--os-reserve-bytes",
        "0",
        "--category",
        "artifact=out",
    ]);
    c
}

#[test]
fn refuses_overlap_or_existing_report_before_spawning() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("out/nested")).unwrap();
    let report = root.path().join("report.json");
    let exe = env!("CARGO_BIN_EXE_tune");
    assert_eq!(
        wrapper(root.path(), "report.json", "1").args(["--category", "log=out/nested", "--", exe, "--version"]).output().unwrap().status.code(),
        Some(2)
    );
    assert!(!report.exists());
    fs::write(&report, b"prior result").unwrap();
    assert_eq!(wrapper(root.path(), "report.json", "1").args(["--", exe, "--version"]).output().unwrap().status.code(), Some(2));
    assert_eq!(fs::read(&report).unwrap(), b"prior result");
}

#[test]
fn admission_and_failed_commands_leave_distinct_private_evidence() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    let execute = |report, expected, program, args: &[&str]| {
        let status = wrapper(root.path(), report, expected).arg("--").arg(program).args(args).output().unwrap().status;
        let text = fs::read_to_string(root.path().join(report)).unwrap();
        assert!(!text.contains("sensitive-argument"));
        let r: Value = serde_json::from_str(&text).unwrap();
        (status, r)
    };
    let exe = env!("CARGO_BIN_EXE_tune");
    let (_, r) = execute("hold.json", "9007199254740991", "missing-program", &["sensitive-argument"]);
    assert_eq!(r["status"], "blocked");
    assert!(r["peak_bytes"].is_null());
    if environment_held(&r) {
        return;
    }
    assert_eq!(r["reason"], "insufficient_space");
    let (status, r) = execute("failed.json", "1", "nonexistent-storage-run-test-program", &["sensitive-argument"]);
    assert!(!status.success());
    assert_eq!(r["reason"], "spawn_error");
    let (status, r) = execute("child-error.json", "1", exe, &["invalid-command", "sensitive-argument"]);
    assert!(!status.success());
    assert_eq!(r["reason"], "command_failed");
    assert_eq!(r["exit_code"], 2);
    let (status, r) = execute("ok.json", "1", exe, &["--version"]);
    assert!(status.success());
    assert_eq!(r["status"], "completed");
    assert!(r.get("proxy_profile").is_none());
    assert!(r["samples"].as_array().unwrap().len() >= 2);
    assert_eq!(r["categories"][0]["logical_delta_bytes"], 0);
    assert!(r["residual_bytes"].is_null());
    assert_eq!(r["net_bytes"], r["unattributed_net_bytes"]);
    assert!(!root.path().join("ok.json.incomplete").exists());
}

fn environment_held(r: &Value) -> bool {
    r["status"] == "blocked" && matches!(r["reason"].as_str(), Some("guest_capacity_only" | "environment_unknown"))
}

#[cfg(any(windows, target_os = "macos"))]
fn write_proxy_inputs(dir: &Path, p95: [u32; 4], selected: u32) -> (String, String) {
    let platform = if cfg!(windows) { "Windows" } else { "Darwin" };
    let sources = json!({"one.mov":"a".repeat(64), "two.mov":"b".repeat(64)});
    let hashes = vec!["c".repeat(64); 40];
    let trials: Vec<_> = [20, 5, 5, 20]
        .into_iter()
        .zip(p95)
        .map(|(workers, ms)| {
            json!({
                "workers":workers, "output_sha256":hashes, "foreground_ms":{"count":2,"p95":ms}, "foreground_samples_ms":[ms,ms]
            })
        })
        .collect();
    let benchmark = serde_json::to_vec(&json!({"platform":platform,"sources":sources,"jobs_each":40,"trials":trials})).unwrap();
    let benchmark_sha256 = tune_core::db::sha256_hex(&benchmark);
    let profile = serde_json::to_vec(&json!({
        "scope":"interactive background media proxy lab", "sources":sources,"jobs_each":40,
        "rule":"select the lower first-frame p95 only when both paired comparisons agree",
        "platforms":{(platform):{"interactive_workers":selected,"bench_sha256":benchmark_sha256,"observed":{
            "5":{"foreground_trial_p95_ms":[p95[1],p95[2]],"foreground_sample_counts":[2,2]},
            "20":{"foreground_trial_p95_ms":[p95[0],p95[3]],"foreground_sample_counts":[2,2]}
        }}}
    }))
    .unwrap();
    let profile_sha256 = tune_core::db::sha256_hex(&profile);
    fs::write(dir.join("profile.json"), profile).unwrap();
    fs::write(dir.join("benchmark.json"), benchmark).unwrap();
    (profile_sha256, benchmark_sha256)
}

#[cfg(any(windows, target_os = "macos"))]
fn proxy_job(dir: &Path, flags: &[&str]) -> std::process::Output {
    wrapper(dir, "sample.json", "0")
        .args(flags)
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "storage_fixture"])
        .env("STORAGE_FIXTURE_ACTION", "record-workers")
        .env("KATALA_TUNE_PROXY_WORKERS", "20")
        .output()
        .unwrap()
}

#[test]
#[cfg(any(windows, target_os = "macos"))]
fn measured_proxy_profile_reaches_child_and_receipt() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    let (profile, benchmark) = write_proxy_inputs(root.path(), [40, 10, 11, 41], 5);
    let outcome = proxy_job(root.path(), &["--proxy-profile", "profile.json", "--proxy-benchmark", "benchmark.json"]);
    assert!(outcome.status.success(), "{}", String::from_utf8_lossy(&outcome.stderr));
    assert_eq!(fs::read_to_string(root.path().join("workers.txt")).unwrap(), "5");
    let r: Value = serde_json::from_slice(&fs::read(root.path().join("sample.json")).unwrap()).unwrap();
    assert_eq!(r["proxy_profile"], json!({"workers":5,"profile_sha256":profile,"benchmark_sha256":benchmark}));
}

#[test]
#[cfg(any(windows, target_os = "macos"))]
fn invalid_proxy_profile_is_rejected_before_start() {
    let flags = ["--proxy-profile", "profile.json", "--proxy-benchmark", "benchmark.json"];
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    fs::create_dir(path.join("out")).unwrap();
    write_proxy_inputs(path, [40, 10, 51, 41], 5);
    let outcome = proxy_job(path, &flags);
    assert_eq!(outcome.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&outcome.stderr).contains("paired proxy trials do not select"));
    assert!(!path.join("workers.txt").exists());
    assert!(!path.join("sample.json").exists());
    write_proxy_inputs(path, [40, 10, 11, 41], 5);
    let benchmark = path.join("benchmark.json");
    let mut data = fs::read(&benchmark).unwrap();
    data.push(b' ');
    fs::write(benchmark, data).unwrap();
    let outcome = proxy_job(path, &flags);
    assert_eq!(outcome.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&outcome.stderr).contains("SHA-256 does not match"));
    let outcome = proxy_job(path, &flags[..2]);
    assert_eq!(outcome.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&outcome.stderr).contains("must be used together"));
    assert!(!path.join("workers.txt").exists());
    assert!(!path.join("sample.json").exists());
}

fn held_in(dir: &Path) -> bool {
    fs::read(dir.join("sample.json")).ok().and_then(|v| serde_json::from_slice(&v).ok()).is_some_and(|r| environment_held(&r))
}

// The integration-test executable doubles as a native child on both Windows and Unix.
fn fixture(dir: &Path, action: &str) -> Command {
    let mut cmd = wrapper(dir, "sample.json", "0");
    cmd.arg("--").arg(std::env::current_exe().unwrap()).args(["--ignored", "--exact", "storage_fixture", "--nocapture"]).env("STORAGE_FIXTURE_ACTION", action);
    cmd
}

#[test]
#[ignore = "only invoked by the storage-run tests as their native child process"]
fn storage_fixture() {
    let Ok(action) = std::env::var("STORAGE_FIXTURE_ACTION") else { return };
    match action.as_str() {
        "record-workers" => fs::write("workers.txt", std::env::var("KATALA_TUNE_PROXY_WORKERS").unwrap()).unwrap(),
        "replace-result" => {
            fs::write("sample.new", b"result from child").unwrap();
            fs::rename("sample.new", "sample.json").unwrap();
        }
        "replace-claim" => {
            if let Err(e) = fs::rename("sample.json.incomplete", "moved-claim") {
                // Some Windows filesystems prevent renaming a directory with open handles.
                if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied {
                    fs::write("rename-refused", b"").unwrap();
                    return;
                }
                panic!("could not move claim: {e}");
            }
            fs::write("sample.json.incomplete", b"replacement").unwrap();
        }
        "wait" => {
            println!("ready-for-interrupt");
            io::stdout().flush().unwrap();
            io::stdin().read_to_end(&mut Vec::new()).unwrap();
        }
        _ => panic!("invalid child fixture"),
    }
}

fn staged(dir: &Path, prefix: &str) -> Value {
    let path: PathBuf = fs::read_dir(dir.join("sample.json.incomplete"))
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.file_name().to_string_lossy().starts_with(prefix))
        .unwrap()
        .path();
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn preserves_a_report_created_by_the_child() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    let status = fixture(root.path(), "replace-result").output().unwrap().status;
    if held_in(root.path()) {
        return;
    }
    assert_eq!(fs::read(root.path().join("sample.json")).unwrap(), b"result from child");
    assert!(!status.success());
    assert_eq!(staged(root.path(), "result-")["status"], "completed");
}

#[test]
fn preserves_a_replaced_claim_and_does_not_publish_under_it() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    let status = fixture(root.path(), "replace-claim").output().unwrap().status;
    if held_in(root.path()) {
        return;
    }
    if root.path().join("rename-refused").exists() {
        assert!(status.success());
        assert!(!root.path().join("sample.json.incomplete").exists());
        return;
    }
    assert!(!status.success());
    assert_eq!(fs::read(root.path().join("sample.json.incomplete")).unwrap(), b"replacement");
    assert!(!root.path().join("sample.json").exists());
}

#[test]
fn interrupted_run_keeps_a_readable_receipt_and_excludes_a_second_wrapper() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("out")).unwrap();
    let mut child = fixture(root.path(), "wait").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdout = io::BufReader::new(child.stdout.take().unwrap());
    let ready = stdout.by_ref().lines().map(Result::unwrap).any(|s| s.contains("ready-for-interrupt"));
    if !ready && held_in(root.path()) {
        assert!(!child.wait().unwrap().success());
        return;
    }
    assert!(ready);
    let other = fixture(root.path(), "replace-result").output().unwrap();
    assert_eq!(other.status.code(), Some(2));
    child.kill().unwrap();
    // Closing the pipe allows the orphaned fixture child to exit, including on Windows.
    drop(child.stdin.take());
    child.wait().unwrap();
    io::copy(&mut stdout, &mut io::sink()).unwrap();
    assert!(!root.path().join("sample.json").exists());
    let receipt = staged(root.path(), "started-");
    assert_eq!(receipt["status"], "failed");
    assert_eq!(receipt["reason"], "incomplete");
}
