#![cfg(unix)]
use serde_json::json;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use tune_core::db::Store;

#[test]
fn usual_cli_replay_preserves_security_cursor_on_denial_and_skips_opt_out() {
    let workspace = tempfile::tempdir().unwrap();
    let dir = workspace.path();
    let ssh = dir.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
for last do :; done
case "$last" in
  "exec ~/.katala-tune/bin/tune-agent.exe logs-events "*)
    echo events >> "$KT_CALLS"
    cat "$KT_EVENTS";;
  "exec ~/.katala-tune/bin/tune-agent.exe logs-logons "*)
    echo security >> "$KT_CALLS"
    cat "$KT_SECURITY";;
  *) exit 99;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let row = json!({"uid":"42","ts":tune_core::db::now_ms(),"level":"warn","provider":"Display","event_id":"41","message":"device fixture","count":1});
    fs::write(dir.join("events"),json!({"probe":"win_logs","implementation":"rust","sources":{"win_system":{"cursor":"42","rows":[row],"dropped":0},"win_application":{"cursor":"0","rows":[],"dropped":0},"neonmonitor":{"cursor":"0","note":"not-found-for-account","rows":[],"dropped":0}}}).to_string()).unwrap();
    let run = |network, security: serde_json::Value| {
        fs::write(
            dir.join("nodes.json"),
            json!({"nodes":[{"id":"fixture-win","alias":"fixture-win","os":"windows","ssh_shell":"bash","network":network}]}).to_string(),
        )
        .unwrap();
        fs::write(dir.join("security"), json!({"probe":"win_logons","implementation":"rust","sources":{"win_security":security}}).to_string()).unwrap();
        let path = std::env::join_paths(std::iter::once(dir.to_owned()).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()))).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_tune"))
            .arg("logs")
            .arg("--db")
            .arg(dir.join("db"))
            .arg("fixture-win")
            .env("PATH", path)
            .env("KATALA_TUNE_CONFIG", dir.join("nodes.json"))
            .env("KATALA_TUNE_DATA_DIR", dir.join("db"))
            .env("KT_CALLS", dir.join("calls"))
            .env("KT_EVENTS", dir.join("events"))
            .env("KT_SECURITY", dir.join("security"))
            .output()
            .unwrap();
        assert!(o.status.success());
    };
    run(true, json!({"cursor":"17:123","rows":[],"dropped":0}));
    run(true, json!({"note":"no-permission","cursor":"0","rows":[],"dropped":0}));
    run(false, json!({"cursor":"99:900","rows":[],"dropped":0}));
    // An otherwise successful response must not discard the unread range.
    let mut broken: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("events")).unwrap()).unwrap();
    broken["sources"]["win_system"]["cursor"] = json!("99");
    broken["sources"]["win_system"]["rows"][0]["ts"] = serde_json::Value::Null;
    fs::write(dir.join("events"), broken.to_string()).unwrap();
    run(false, serde_json::Value::Null);
    let store = Store::open(&dir.join("db")).unwrap();
    assert_eq!(store.query_logs(&json!({"node_id":"fixture-win"})).unwrap().len(), 1);
    let system = store.cursor("fixture-win", "win_system").unwrap().unwrap();
    assert_eq!(system["cursor"], "42");
    assert_eq!(system["last_error"], "Invalid Windows log report");
    let security = store.cursor("fixture-win", "win_security").unwrap().unwrap();
    assert_eq!(security["cursor"], "17:123");
    assert!(security["last_error"].is_string());
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert_eq!(calls.lines().filter(|s| *s == "events").count(), 4);
    assert_eq!(calls.lines().filter(|s| *s == "security").count(), 2);
}
