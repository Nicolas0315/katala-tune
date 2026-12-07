#![cfg(target_os = "macos")]

use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn ordinary_mac_probe_uses_native_code_before_install_and_after_an_old_helper() {
    let sandbox = tempfile::tempdir().unwrap();
    let root = sandbox.path();
    let cli = root.join("tune");
    fs::copy(env!("CARGO_BIN_EXE_tune"), &cli).unwrap();
    let config = root.join("nodes.json");
    fs::write(
        &config,
        json!({"nodes":[{"id":"fixture","os":"macos","alias":"local","local_hostname":tune_core::nodes::local_host(),"benchmark":false,"network":false}]})
            .to_string(),
    )
    .unwrap();
    let seen = root.join("python-called");
    let python = root.join("python3");
    fs::write(&python, "#!/bin/sh\ntouch \"$HOME/python-called\"\nexit 3\n").unwrap();
    fs::set_permissions(&python, fs::Permissions::from_mode(0o700)).unwrap();
    for stale in [false, true] {
        if stale {
            let agent = root.join("tune-agent");
            fs::write(&agent, "#!/bin/sh\n[ \"$1\" = snapshot-native ] || exit 90\nexit 2\n").unwrap();
            fs::set_permissions(agent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let child = Command::new(&cli)
            .args(["probe", "fixture"])
            .env("HOME", root)
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .env("KATALA_TUNE_CONFIG", &config)
            .env("KATALA_TUNE_DATA_DIR", root.join("data"))
            .output()
            .unwrap();
        let rows: Value = serde_json::from_slice(&child.stdout).unwrap();
        assert!(child.status.success());
        assert_eq!(rows[0]["ok"], true);
        let data = &rows[0]["data"];
        assert_eq!(data["implementation"], "rust");
        assert_eq!(data["benchmark_skipped"], true);
        assert!(data["netsec"].is_null());
        assert!(!seen.exists());
    }
}
