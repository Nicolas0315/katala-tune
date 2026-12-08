#![cfg(windows)]

use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn local_inventory_uses_the_embedded_reader_and_preserves_existing_source_rows_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let data = path.join("data");
    let ledger = path.join("nodes.json");
    let app = path.join("appdata");
    let package = app.join("npm/node_modules/local-inventory-fixture");
    fs::create_dir_all(&package).unwrap();
    fs::write(package.join("package.json"), r#"{"version":"1.2.3"}"#).unwrap();
    fs::write(&ledger, json!({"nodes":[{"id":"local","os":"windows","local_hostname":tune_core::nodes::local_host()}]}).to_string()).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tune"))
            .args(args)
            .env("APPDATA", &app)
            .env("KATALA_TUNE_CONFIG", &ledger)
            .env("KATALA_TUNE_DATA_DIR", &data)
            .output()
            .unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let direct = run(&["inventory-local"]);
    assert_eq!(direct["implementation"], "rust");
    assert!(direct["items"].as_array().unwrap().iter().any(|v| v["name"] == "local-inventory-fixture" && v["version"] == "1.2.3"));
    assert!(!data.exists());
    let first = run(&["inventory", "local"]);
    assert_eq!(first["results"][0]["implementation"], "rust");
    fs::create_dir_all(data.join("bin")).unwrap();
    fs::write(data.join("bin/tune-agent.exe"), b"incompatible fixture").unwrap();
    fs::write(package.join("package.json"), "{").unwrap();
    let partial = run(&["inventory", "local"]);
    assert_eq!(partial["results"][0]["implementation"], "rust");
    assert!(run(&["inventory-local"])["failed_sources"].as_array().unwrap().contains(&json!("npm")));
    let saved = tune_core::db::Store::open(&data).unwrap().inventory(Some("local"), false).unwrap();
    assert!(saved.iter().any(|r| r["source"] == "npm" && r["name"] == "local-inventory-fixture" && r["version"] == "1.2.3"));
    assert_eq!(fs::read(data.join("bin/tune-agent.exe")).unwrap(), b"incompatible fixture");
}
