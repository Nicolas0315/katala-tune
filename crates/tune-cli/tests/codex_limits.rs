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
        std::fs::write(&wrapper, "#!/bin/sh\nexec node \"$(dirname \"$0\")/fake.cjs\" \"$@\"\n").unwrap();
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
        if mode == "error" {
            assert_eq!(r["limits"][0]["error"], "authentication required to read rate limits");
        }
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), reads);
    }
}
