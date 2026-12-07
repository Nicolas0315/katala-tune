#![cfg(unix)]
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output, Stdio},
};
use tune_core::topology::TopologyLimits;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}
fn reader(data: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tune"))
        .args(["topology-posix-reader", "--budget-ms", "10000"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(data).unwrap()).unwrap();
    child.wait_with_output().unwrap()
}
#[test]
fn normal_remote_entry_reads_only_approved_checkout_and_rejects_changed_sources() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let root = base.join("root");
    let repo = root.join("selected");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["-c", "user.email=fixture", "-c", "user.name=fixture", "commit", "-qm", "fixture", "--allow-empty"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let text = br#"{"name":"selected-package","version":"1.0.0"}"#;
    fs::write(repo.join("package.json"), text).unwrap();
    let other = root.join("other");
    fs::create_dir(&other).unwrap();
    git(&other, &["init", "-q"]);
    fs::write(other.join("package.json"), "UNAPPROVED-FIXTURE").unwrap();
    let policy = json!([{"root_index":0,"relative_path":"selected","expected_head":head,"manifests":[{"relative_path":"package.json","bytes":text.len(),"sha256":tune_core::db::sha256_hex(text)}]}]);
    let hostname = tune_core::topology::adapters::remote::identity_hash(&tune_core::nodes::local_host());
    let data = json!({
        "scope_id": "remote:fixture", "observed_at_ms": 1, "roots": [root], "configs": [],
        "source_allowlist": policy, "git_program": "/usr/bin/git", "limits": TopologyLimits::default(),
        "work_timeout_ms": 9000, "cursor": null, "expected_runtime": "native",
        "expected_distro": null, "expected_identity_hash": hostname
    });
    let o = reader(&data);
    assert!(o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("UNAPPROVED-FIXTURE"));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(v["counters"]["children"], 5);
    assert_eq!(v["repositories"][0]["manifests"][0]["content"], std::str::from_utf8(text).unwrap());
    // Compare the same approved checkout to the retired Python protocol.
    let mut exact = data.clone();
    exact["roots"] = json!([repo]);
    exact["source_allowlist"][0]["relative_path"] = json!(".");
    let mut old = Command::new("python3").args(["-B", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let source = format!(
        "import json\nCONFIG=json.loads({})\n{}",
        serde_json::to_string(&exact.to_string()).unwrap(),
        include_str!("../../../test/fixtures/reference/topology_posix.py")
    );
    old.stdin.take().unwrap().write_all(source.as_bytes()).unwrap();
    let old = old.wait_with_output().unwrap();
    assert!(old.status.success());
    let old: Value = serde_json::from_slice(&old.stdout).unwrap();
    let rust = reader(&exact);
    assert!(rust.status.success());
    let rust: Value = serde_json::from_slice(&rust.stdout).unwrap();
    assert_eq!(rust["runtime"], old["runtime"]);
    assert_eq!(rust["target_identity"], old["target_identity"]);
    // The original wire format omits the optional false config_file_read flag.
    type Rows = Vec<tune_core::topology::RawRepository>;
    let old_rows: Rows = serde_json::from_value(old["repositories"].clone()).unwrap();
    let rust_rows: Rows = serde_json::from_value(rust["repositories"].clone()).unwrap();
    assert_eq!(serde_json::to_value(old_rows).unwrap(), serde_json::to_value(rust_rows).unwrap());
    let mut invalid = data.clone();
    invalid["expected_identity_hash"] = json!("0".repeat(64));
    let o = reader(&invalid);
    assert!(!o.status.success() && o.stdout.is_empty());
    for (key, value) in
        [("expected_runtime", json!("wsl")), ("configs", json!([{"path":"/unselected"}])), ("source_allowlist", json!([])), ("git_program", json!("/bin/sh"))]
    {
        let mut refused = data.clone();
        refused[key] = value;
        let out = reader(&refused);
        assert!(!out.status.success() && out.stdout.is_empty(), "{key}");
    }
    let ssh = base.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
for last do :; done
case "$last" in "exec ~/.katala-tune/bin/tune topology-posix-reader --budget-ms "[0-9]*) ;; *) exit 8;; esac
echo invoked >> "$KT_CALLS"
exec "$KT_TUNE" topology-posix-reader --budget-ms "${last##* }"
"#,
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let conf = base.join("nodes.json");
    let env = json!({
        "id": "fixture", "platform": "posix", "posix_reader": "managed", "kind": "native",
        "transport": "ssh", "expected_identity_hash": hostname, "roots": [root], "source_allowlist": policy
    });
    let ledger = json!({
        "topology": {"enabled": true},
        "nodes": [{"id": "remote", "os": "macos", "alias": "fixture", "topology": {"environments": [env]}}]
    });
    fs::write(&conf, ledger.to_string()).unwrap();
    let exe = env!("CARGO_BIN_EXE_tune");
    let calls = base.join("calls");
    let db = base.join("db");
    let normal = || {
        let out = Command::new(exe)
            .arg("topology-refresh")
            .env("KT_TUNE", exe)
            .env("KT_CALLS", &calls)
            .env("PATH", format!("{}:/usr/bin:/bin", base.display()))
            .env("KATALA_TUNE_CONFIG", &conf)
            .env("KATALA_TUNE_DATA_DIR", &db)
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let report = normal();
    assert!(report["scopes"].as_array().unwrap().iter().any(|s| s["status"] == "complete"), "{report}");
    assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 1);
    fs::remove_file(repo.join("package.json")).unwrap();
    symlink(other.join("package.json"), repo.join("package.json")).unwrap();
    let denied = reader(&data);
    assert!(!denied.status.success() && denied.stdout.is_empty());
    fs::remove_file(repo.join("package.json")).unwrap();
    fs::write(repo.join("package.json"), vec![b'X'; text.len()]).unwrap();
    let denied = reader(&data);
    assert!(!denied.status.success() && denied.stdout.is_empty());
    let after = normal();
    assert!(after["scopes"].as_array().unwrap().iter().all(|s| s["status"] != "complete"));
}
