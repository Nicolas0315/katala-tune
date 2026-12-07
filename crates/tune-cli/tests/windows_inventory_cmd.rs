#![cfg(unix)]

use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use tune_core::db::Store;

#[test]
fn cmd_inventory_falls_back_only_for_an_absent_or_older_sampler_and_keeps_previous_rows_on_error() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let ledger = dir.join("nodes.json");
    let data = dir.join("data");
    fs::write(&ledger, json!({"nodes":[{"id":"fixture","os":"windows","alias":"fixture.invalid","ssh_shell":"cmd"}]}).to_string()).unwrap();
    let ssh = dir.join("ssh");
    fs::write(&ssh, r#"#!/bin/sh
for remote do :; done
case "$remote" in 'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand '*) ;; *) exit 40;; esac
if IFS= read -r input; then
    echo legacy >> "$TRACE"
    echo '{"items":[{"source":"winreg","name":"compat","version":"1","explicit":true}]}'
    exit "$COMPAT_EXIT"
fi
echo native >> "$TRACE"
if [ "$MODE" = bad-json ]; then echo '{"items":[]}'; exit 0; fi
echo '{"schema":"katala_inventory.v1","implementation":"rust","os":"windows","items":[{"source":"winreg","name":"native","version":"1","explicit":true}],"errors":[],"failed_sources":[]}'
exit "$MODE"
"#).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();

    let trace = dir.join("trace");
    let paths = std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()))).unwrap();
    let run = |mode, compat_exit| {
        fs::write(&trace, "").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_tune"))
            .args(["inventory", "fixture"])
            .env("KATALA_TUNE_CONFIG", &ledger)
            .env("KATALA_TUNE_DATA_DIR", &data)
            .env("PATH", &paths)
            .env("TRACE", &trace)
            .env("MODE", mode)
            .env("COMPAT_EXIT", compat_exit)
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        (report["results"][0].clone(), fs::read_to_string(&trace).unwrap())
    };
    for mode in ["2", "127"] {
        let (result, calls) = run(mode, "0");
        assert_eq!(result["implementation"], "legacy_powershell");
        assert_eq!(calls, "native\nlegacy\n");
    }
    let (result, calls) = run("0", "0");
    assert_eq!(result["implementation"], "rust");
    assert_eq!(calls, "native\n");
    let saved = || Store::open(&data).unwrap().inventory(Some("fixture"), false).unwrap();
    let before = saved();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0]["name"], "native");
    for (mode, compat_exit, calls) in
        [("1", "0", "native\n"), ("126", "0", "native\n"), ("255", "0", "native\n"), ("bad-json", "0", "native\n"), ("2", "255", "native\nlegacy\n")]
    {
        let (result, trace) = run(mode, compat_exit);
        assert_eq!(trace, calls);
        assert_eq!(result["ok"], false);
        assert_eq!(before, saved());
    }
}
