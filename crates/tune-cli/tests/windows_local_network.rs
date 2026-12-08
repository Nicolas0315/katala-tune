#![cfg(windows)]

use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn passive_windows_diagnosis_uses_the_application_without_a_sampler_install() {
    let root = tempfile::tempdir().unwrap();
    let cli = root.path().join("tune.exe");
    fs::copy(env!("CARGO_BIN_EXE_tune"), &cli).unwrap();
    let data = root.path().join("data");
    let config = root.path().join("nodes.json");
    let ledger = |allowed| json!({"nodes":[{"id":"local","os":"windows","local_hostname":tune_core::nodes::local_host(),"connectivity":allowed}]});
    fs::write(&config, ledger(true).to_string()).unwrap();
    for broken in [false, true] {
        if broken {
            fs::create_dir_all(data.join("bin")).unwrap();
            fs::write(data.join("bin/tune-agent.exe"), b"incompatible fixture").unwrap();
        }
        let output = Command::new(&cli).arg("network").env("KATALA_TUNE_DATA_DIR", &data).env("KATALA_TUNE_CONFIG", &config).output().unwrap();
        assert!(output.status.success());
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let local = &result["nodes"][0];
        assert_eq!(local["implementation"], "rust");
        assert_eq!(local["data"]["active_probes"], false);
        assert!(local["data"].get("https").is_none());
    }
    fs::write(&config, ledger(false).to_string()).unwrap();
    let refused = Command::new(&cli).arg("network").env("KATALA_TUNE_DATA_DIR", &data).env("KATALA_TUNE_CONFIG", &config).output().unwrap();
    assert!(!refused.status.success());
    assert_eq!(fs::read_dir(&data).unwrap().count(), 1);
    assert_eq!(fs::read(data.join("bin/tune-agent.exe")).unwrap(), b"incompatible fixture");
}
