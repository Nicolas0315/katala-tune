#![cfg(windows)]

use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn ordinary_windows_live_reads_native_samples_without_installing_or_requiring_an_updated_agent() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let cli = root.join("tune.exe");
    fs::copy(env!("CARGO_BIN_EXE_tune"), &cli).unwrap();
    let ledger = root.join("nodes.json");
    fs::write(&ledger, json!({"nodes":[{"id":"local","alias":"fixture","os":"windows","local_hostname":tune_core::nodes::local_host()}]}).to_string()).unwrap();
    let stale = root.join("tune-agent.exe");
    for old in [false, true] {
        if old {
            fs::write(&stale, b"incompatible old fixture").unwrap();
        }
        let output = Command::new(&cli)
            .args(["live", "local", "--seconds", "5"])
            .env("KATALA_TUNE_CONFIG", &ledger)
            .env("KATALA_TUNE_DATA_DIR", root.join("data"))
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(output.status.success());
        assert_eq!(report["local"]["info"]["impl"], "rust");
        assert!(report["local"]["samples"].as_u64().unwrap() >= 1);
        assert!(String::from_utf8_lossy(&output.stderr).contains("stopped in "));
        assert!(!root.join("data/bin/tune-agent.exe").exists());
        if old {
            assert_eq!(fs::read(&stale).unwrap(), b"incompatible old fixture");
        }
    }
}
