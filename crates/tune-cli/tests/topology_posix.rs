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
fn oracle(exact: &Value) -> Value {
    let mut old = Command::new("python3").args(["-B", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let source = format!(
        "import json\nCONFIG=json.loads({})\n{}",
        serde_json::to_string(&exact.to_string()).unwrap(),
        include_str!("../../../test/fixtures/reference/topology_posix.py")
    );
    old.stdin.take().unwrap().write_all(source.as_bytes()).unwrap();
    let old = old.wait_with_output().unwrap();
    assert!(old.status.success());
    serde_json::from_slice(&old.stdout).unwrap()
}
fn install_ssh(base: &Path) {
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
    let old = oracle(&exact);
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
    install_ssh(&base);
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

#[test]
fn small_budget_refreshes_resume_only_allowed_checkouts_across_restarts() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("roots");
    let mut policy = vec![];
    for id in ["a", "b", "c"] {
        let path = root.join(id);
        fs::create_dir_all(&path).unwrap();
        git(&path, &["init", "-q"]);
        git(&path, &["-c", "user.email=fixture", "-c", "user.name=fixture", "commit", "-qm", "fixture", "--allow-empty"]);
        let manifest = format!(r#"{{"name":"{id}"}}"#);
        fs::write(path.join("package.json"), &manifest).unwrap();
        policy.push(json!({"root_index":0,"relative_path":id,"expected_head":git(&path,&["rev-parse","HEAD"]),
            "manifests":[{"relative_path":"package.json","bytes":manifest.len(),"sha256":tune_core::db::sha256_hex(manifest.as_bytes())}]}));
    }
    let limits = TopologyLimits { repositories_per_environment: 1, entries_per_environment: 8, ..Default::default() };
    let mut data = json!({"scope_id":"remote:fixture","observed_at_ms":1,"roots":[root],"configs":[],"source_allowlist":policy,
        "git_program":"/usr/bin/git","limits":limits,"work_timeout_ms":9000,"cursor":null,"expected_runtime":"native",
        "expected_distro":null,"expected_identity_hash":null});
    let mut captured = vec![];
    for legacy in [true, false] {
        data["cursor"] = Value::Null;
        let mut names = vec![];
        for step in 0..3 {
            let out = if legacy {
                oracle(&data)
            } else {
                let out = reader(&data);
                assert!(out.status.success());
                serde_json::from_slice(&out.stdout).unwrap()
            };
            let repos = out["repositories"].as_array().unwrap();
            assert_eq!(repos.len(), 1);
            names.push(repos[0]["relative_path"].as_str().unwrap().to_owned());
            assert_eq!(out["progress"].is_object(), step < 2);
            data["cursor"] = out["progress"].clone();
        }
        captured.push(names);
    }
    assert_eq!(captured[0], ["a", "b", "c"]);
    assert_eq!(captured[0], captured[1]);
    // Expire a multi-checkout page before Git can finish; no partial bytes
    // are committed. A later invocation retries the same first approved item.
    let mut tight = data.clone();
    tight["limits"]["repositories_per_environment"] = json!(3);
    tight["work_timeout_ms"] = json!(1);
    let expired = reader(&tight);
    assert!(expired.status.success());
    let expired: Value = serde_json::from_slice(&expired.stdout).unwrap();
    assert_eq!(expired["repositories"], json!([]));
    assert_eq!(expired["progress"]["index"], 0);
    assert_eq!(expired["progress"]["width"], 2);
    tight["work_timeout_ms"] = json!(9000);
    tight["cursor"] = expired["progress"].clone();
    let recovered = reader(&tight);
    assert!(recovered.status.success());
    let recovered: Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(recovered["repositories"][0]["relative_path"], "a");
    assert_eq!(recovered["repositories"][1]["relative_path"], "b");
    assert_eq!(recovered["progress"]["index"], 2);
    let mut altered = tight.clone();
    altered["source_allowlist"].as_array_mut().unwrap().reverse();
    let denied = reader(&altered);
    assert!(!denied.status.success() && denied.stdout.is_empty());

    install_ssh(&base);
    let cfg = base.join("nodes.json");
    let db = base.join("db");
    let exe = env!("CARGO_BIN_EXE_tune");
    let env = json!({"id":"fixture","platform":"posix","posix_reader":"managed","kind":"native","transport":"ssh","roots":[root],"source_allowlist":policy});
    fs::write(
        &cfg,
        json!({"topology":{"enabled":true,"limits":limits},"nodes":[{"id":"remote","alias":"fixture","os":"macos","topology":{"environments":[env]}}]})
            .to_string(),
    )
    .unwrap();
    for expected in [Some(1), Some(2), None, Some(1)] {
        let out = Command::new(exe)
            .args(["topology-refresh", "remote"])
            .env("KATALA_TUNE_CONFIG", &cfg)
            .env("KATALA_TUNE_DATA_DIR", &db)
            .env("KT_TUNE", exe)
            .env("KT_CALLS", base.join("calls"))
            .env("PATH", format!("{}:/usr/bin:/bin", base.display()))
            .output()
            .unwrap();
        assert!(out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(report["scopes"].as_array().unwrap().iter().any(|s| s["status"] == "complete"), "{report}");
        let saved = tune_core::db::Store::open(&db).unwrap().topology_progress("remote:fixture").unwrap().unwrap();
        assert_eq!(saved["index"].as_u64(), expected, "{saved}");
    }
}

#[test]
fn oversized_checkout_retries_narrower_file_pages_without_certifying_fragments() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    git(&root, &["init", "-q"]);
    git(&root, &["-c", "user.email=fixture", "-c", "user.name=fixture", "commit", "-qm", "fixture", "--allow-empty"]);
    let mut manifests = vec![];
    for (path, text) in [("Cargo.toml", format!("# {}", "a".repeat(2600))), ("package.json", format!(r#"{{"name":"b","pad":"{}"}}"#, "b".repeat(2600)))] {
        fs::write(root.join(path), &text).unwrap();
        manifests.push(json!({"relative_path":path,"bytes":text.len(),"sha256":tune_core::db::sha256_hex(text.as_bytes())}));
    }
    let limits = TopologyLimits { stdout_bytes: 4600, ..Default::default() };
    let mut data = json!({"scope_id":"remote:size","observed_at_ms":1,"roots":[root],"configs":[],"source_allowlist":[{
        "root_index":0,"relative_path":".","expected_head":git(&root,&["rev-parse","HEAD"]),"manifests":manifests}],
        "git_program":"/usr/bin/git","limits":limits,"work_timeout_ms":9000,"cursor":null,"expected_runtime":"native",
        "expected_distro":null,"expected_identity_hash":null});
    let mut files = vec![];
    for step in 0..3 {
        let output = reader(&data);
        assert!(output.status.success());
        assert!(output.stdout.len() <= 4600);
        let page: Value = serde_json::from_slice(&output.stdout).unwrap();
        if step == 0 {
            assert_eq!(page["repositories"], json!([]));
            assert_eq!(page["progress"]["index"], 0);
        } else {
            let repo = &page["repositories"][0];
            assert_eq!(repo["manifests"].as_array().unwrap().len(), 1);
            assert!(!repo["failures"].as_array().unwrap().is_empty());
            files.push(repo["manifests"][0]["relative_path"].as_str().unwrap().to_owned());
        }
        data["cursor"] = page["progress"].clone();
    }
    assert!(data["cursor"].is_null());
    assert_eq!(files, ["Cargo.toml", "package.json"]);
}

#[test]
fn stalled_input_reports_timeout_and_malformed_input_reports_policy_failure() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tune"))
        .args(["topology-posix-reader", "--budget-ms", "100"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let held = child.stdin.take().unwrap();
    let result = child.wait_with_output().unwrap();
    drop(held);
    assert_eq!(result.status.code(), Some(124));
    assert!(result.stdout.is_empty());
    assert_eq!(reader(&json!({})).status.code(), Some(77));
}
