use serde_json::{Value, json};
use std::process::Command;

#[test]
fn normal_ai_limits_reads_only_allowed_windows_and_preserves_them_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let fake = bin.join("fake.cjs");
    std::fs::write(&fake,r#"
const rl = require('node:readline').createInterface({input:process.stdin});
const fs = require('node:fs');
const emit = value => console.log(JSON.stringify(value));
let initialized=false;
rl.on('line',line=>{
 const m=JSON.parse(line);
 if(m.method==='initialize')emit({id:m.id,result:{fixturePrivate:'unpublished-fixture'}});
 else if(m.method==='initialized')initialized=true;
 else if(initialized && m.method==='account/rateLimits/read'){
  fs.appendFileSync(process.env.KT_CALLS,'r');
  emit({method:'fixture',params:{private:'unpublished-fixture'}});
  if(process.env.KT_MODE==='error')emit({id:m.id,error:{message:'authentication required unpublished-fixture'}});
  else if(m.id===1)emit({id:m.id,result:{rateLimits:{primary:null,secondary:null}}});
  else emit({id:m.id,result:{rateLimits:{planType:'unpublished-fixture',primary:{usedPercent:25,windowDurationMins:300,resetsAt:1900000000},secondary:{usedPercent:61,windowDurationMins:10080,resetsAt:1900500000}}}});
 }else process.exit(5);
});
"#).unwrap();
    #[cfg(windows)]
    std::fs::write(bin.join("codex.cmd"), "@echo off\r\nnode \"%~dp0fake.cjs\" %*\r\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let wrapper = bin.join("codex");
        // Finder can find the Codex shim before it can find its interpreter.
        let supplement = root.path().join(".local/bin");
        std::fs::create_dir_all(&supplement).unwrap();
        let interpreter = supplement.join("kt-fixture-node");
        let node = Command::new("node").args(["-p", "process.execPath"]).output().unwrap();
        assert!(node.status.success());
        std::os::unix::fs::symlink(String::from_utf8(node.stdout).unwrap().trim(), interpreter).unwrap();
        let mut script = b"#!/usr/bin/env kt-fixture-node\n".to_vec();
        script.extend(std::fs::read(&fake).unwrap());
        std::fs::write(&wrapper, script).unwrap();
        std::fs::set_permissions(wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let conf = root.path().join("nodes.json");
    let calls = root.path().join("calls");
    std::fs::write(
        &conf,
        json!({"nodes":[
            {"id":"synthetic","os":if cfg!(windows) {"windows"} else {"macos"},"local_hostname":tune_core::nodes::local_host()},
            {"id":"paused","os":"macos","status":"paused","alias":"must-not-connect"},
            {"id":"shared","os":"windows","shared":true,"alias":"must-not-connect"},
            {"id":"disabled","os":"macos","codex_limits":false,"alias":"must-not-connect"}
        ]})
        .to_string(),
    )
    .unwrap();
    let mut paths = vec![bin];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    for (mode, state, reads) in [("normal", "ok", "rr"), ("error", "error", "rrr")] {
        let out = Command::new(env!("CARGO_BIN_EXE_tune"))
            .arg("ai-limits")
            .env("HOME", root.path())
            .env("KT_MODE", mode)
            .env("KT_CALLS", &calls)
            .env("KATALA_TUNE_CONFIG", &conf)
            .env("KATALA_TUNE_DATA_DIR", root.path().join("db"))
            .env("PATH", std::env::join_paths(&paths).unwrap())
            .output()
            .unwrap();
        assert!(out.status.success());
        let raw = String::from_utf8(out.stdout).unwrap();
        assert!(!raw.contains("unpublished-fixture"));
        let r: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(r["results"], json!([{"node_id":"synthetic","state":state}]));
        assert_eq!(r["limits"][0]["windows"].as_array().unwrap().len(), 2);
        assert_eq!(r["limits"][0]["windows"][0]["used_pct"], 25.0);
        assert!(r["limits"][0]["probe_version"].is_string());
        if mode == "error" {
            assert_eq!(r["limits"][0]["error"], "authentication required to read rate limits");
        }
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), reads);
    }
}

#[cfg(unix)]
#[test]
fn remote_version_is_reported_and_transport_failure_has_no_version() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let ssh = d.path().join("ssh");
    std::fs::write(
        &ssh,
        r#"#!/bin/sh
case "$*" in *"exec ~/.katala-tune/bin/tune codex-limits-local") ;; *) exit 42;; esac
if [ "$KT_FAILED" = yes ]; then exit 255; fi
echo '{"schema":"katala_codex_limits.v1","implementation":"rust","version":"fixture-1","codex":true,"windows":[],"empty":true,"error":null}'
"#,
    )
    .unwrap();
    std::fs::set_permissions(ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = d.path().join("nodes.json");
    std::fs::write(&cfg, r#"{"nodes":[{"id":"remote","os":"macos","alias":"fixture"}]}"#).unwrap();
    let mut paths = vec![d.path().to_owned()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    for fail in [false, true] {
        let out = Command::new(env!("CARGO_BIN_EXE_tune"))
            .args(["ai-limits", "remote"])
            .env("KATALA_TUNE_CONFIG", &cfg)
            .env("KT_FAILED", if fail { "yes" } else { "no" })
            .env("KATALA_TUNE_DATA_DIR", d.path().join("db"))
            .env("PATH", std::env::join_paths(&paths).unwrap())
            .output()
            .unwrap();
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let status = &v["limits"][0];
        assert_eq!(status["state"], if fail { "error" } else { "empty" });
        assert_eq!(status["probe_version"], if fail { Value::Null } else { json!("fixture-1") });
    }
}
