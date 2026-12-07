#![cfg(target_os = "macos")]

use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use tune_core::nodes::local_host;

#[test]
fn auto_local_ledger_reads_rust_samples_before_install_and_with_a_stale_helper() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let cli = root.join("tune");
    fs::copy(env!("CARGO_BIN_EXE_tune"), &cli).unwrap();
    let config = root.join("nodes.json");
    fs::write(&config, json!({"nodes":[{"id":"local","os":"macos","alias":"local","local_hostname":local_host()}]}).to_string()).unwrap();
    for stale in [false, true] {
        if stale {
            let helper = root.join("tune-agent");
            fs::write(&helper, "#!/bin/sh\nexit 2\n").unwrap();
            fs::set_permissions(helper, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let output = Command::new(&cli)
            .args(["live", "local", "--seconds", "4"])
            .env("KATALA_TUNE_CONFIG", &config)
            .env("KATALA_TUNE_DATA_DIR", root.join("private-data"))
            .env("HOME", root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let observed = &report["local"];
        assert_eq!(observed["info"]["impl"], "rust", "{observed}");
        assert!(observed["samples"].as_u64().unwrap() >= 1);
        assert!(observed["last"]["cpu"].is_number());
        assert!(String::from_utf8_lossy(&output.stderr).contains("stopped in "));
        assert!(!root.join("private-data/bin/tune-agent").exists());
    }
}

#[test]
fn embedded_sampler_stops_on_eof_and_ignores_global_sensors_when_bound() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
        time::{Duration, Instant},
    };
    let root = tempfile::tempdir().unwrap();
    let global = root.path().join(".katala-tune/bin");
    let private = root.path().join("preview/bin");
    fs::create_dir_all(&global).unwrap();
    fs::create_dir_all(&private).unwrap();
    let sentinel = global.join("was-started");
    let script = global.join("macmon");
    fs::write(&script, "#!/bin/sh\ntouch \"$HOME/.katala-tune/bin/was-started\"\n").unwrap();
    fs::set_permissions(script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tune"))
        .arg("--local-live-sample")
        .arg(&private)
        .args(["interval=0.3", "watch=1", "max=10"])
        .env("HOME", root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut samples = 0;
    for line in &mut lines {
        let frame: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if frame["type"] == "s" {
            samples += 1;
            if samples == 2 {
                break;
            }
        }
    }
    assert_eq!(samples, 2);
    let started = Instant::now();
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!sentinel.exists());
}

#[test]
fn bound_managed_sampler_sees_only_the_private_sensor_in_native_and_auto() {
    let scratch = tempfile::tempdir().unwrap();
    let data = scratch.path().join("preview");
    let private = data.join("bin");
    let inherited = scratch.path().join("home/.katala-tune/bin");
    fs::create_dir_all(&private).unwrap();
    fs::create_dir_all(&inherited).unwrap();
    for (dir, tag) in [(&private, "private"), (&inherited, "global")] {
        let path = dir.join("macmon");
        fs::write(&path, format!("#!/bin/sh\nprintf '{tag}'\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let helper = private.join("tune-agent");
    fs::write(&helper, "#!/bin/sh\nif [ -x \"$HOME/.katala-tune/bin/macmon\" ]; then exec \"$HOME/.katala-tune/bin/macmon\"; fi\nexec macmon\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    tune_core::helpers::bind_process_data_dir(&data).unwrap();
    for mode in ["auto", "native"] {
        let node = tune_core::nodes::Node::from_value(&json!({"id":"fixture","local_hostname":"fixture","os":"macos","live_sampler":mode}), "fixture");
        let launch = tune_core::live::launch(&node, &tune_core::live::Opts::default()).unwrap();
        assert!(launch.keep_stdin && launch.stdin.is_empty());
        let out = Command::new(launch.program).args(launch.args).env("HOME", scratch.path().join("home")).env("PATH", &inherited).output().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"private");
    }
}
