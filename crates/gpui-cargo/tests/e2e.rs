//! Drive every optional smoke step with a reported executable outside the worktree.
#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn e2e_runs_the_reported_program_and_propagates_cargo_and_gui_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let cargo = tmp.path().join("fake cargo");
    let gui = tmp.path().join("configured target with spaces");
    let calls = tmp.path().join("calls");
    fs::write(
        &cargo,
        r#"#!/bin/sh
echo "$*" >> "$CALLS"
case "$1" in
 test) exit "${TEST_STATUS:-0}" ;;
 build) printf '{"reason":"compiler-artifact","target":{"name":"katala-tune-gpui"},"executable":"%s"}\n' "$GUI" ;;
 *) exit 81 ;;
esac
"#,
    )
    .unwrap();
    fs::write(
        &gui,
        r#"#!/bin/sh
echo "$*" >> "$CALLS"
case "$2" in
 --live) echo 'selftest live points=3' ;;
 --logs) echo 'selftest logs rows=0' ;;
 --confirm-demo) echo 'selftest confirm shown=true approved=false' ;;
 --review) echo 'selftest review rows=3' ;;
 --config) grep -q '"connectivity":false' "$3" || exit 82
           echo "selftest ok nodes=$NODES views=17" ;;
 *) exit 83 ;;
esac
exit "${GUI_STATUS:-0}"
"#,
    )
    .unwrap();
    for path in [&cargo, &gui] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let nodes: serde_json::Value = serde_json::from_slice(include_bytes!("../../../config/nodes.example.json")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gpui-e2e"));
    cmd.env("CARGO", &cargo)
        .env("CALLS", &calls)
        .env("GUI", &gui)
        .env("NODES", nodes["nodes"].as_array().unwrap().len().to_string())
        .env_remove("CARGO_TARGET_DIR")
        .env("E2E_LIVE_NODE", "fixture")
        .env("E2E_CONFIG", tmp.path().join("explicit ledger"))
        .env("E2E_LOGS", "1")
        .env("E2E_DATA", tmp.path().join("explicit db"));
    let result = cmd.output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let log = fs::read_to_string(&calls).unwrap();
    assert_eq!(log.lines().filter(|line| line.starts_with("--selftest")).count(), 5);
    for step in ["--test saved_views", "--live fixture", "--logs", "--review", "--confirm-demo"] {
        assert!(log.contains(step));
    }
    assert_eq!(log.contains("--test native_shutdown"), cfg!(target_os = "macos"));
    let result = cmd.env("TEST_STATUS", "37").output().unwrap();
    assert_eq!(result.status.code(), Some(37));
    let result = cmd.env_remove("TEST_STATUS").env("GUI_STATUS", "9").output().unwrap();
    assert_eq!(result.status.code(), Some(9));
}
