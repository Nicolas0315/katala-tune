use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn local_accounting_resumes_and_verifies_without_persisting_content() {
    let fixture = tempfile::tempdir().unwrap();
    let home = fixture.path();
    let project = home.join(".claude/projects/demo");
    fs::create_dir_all(&project).unwrap();
    let private = "private-fixture-body-must-stay-local";
    let row = json!({"sessionId":"demo","type":"assistant","timestamp":"2026-11-01T10:03:00Z","message":{
        "id":"response","model":"model-fixture","usage":{"output_tokens":7},"content":[{"type":"text","text":private}]}});
    fs::write(project.join("f.jsonl"), format!("{row}\n")).unwrap();
    let config = home.join("nodes.json");
    fs::write(&config,json!({"nodes":[
        {"id":"demo","os":if cfg!(windows) {"windows"} else {"macos"},"local_hostname":tune_core::nodes::local_host(),"ai_sessions":true,"codex_limits":false},
        {"id":"shared","shared":true,"os":"windows","alias":"must-not-connect"},
        {"id":"disabled","ai_sessions":false,"os":"macos","alias":"must-not-connect"}
    ]}).to_string()).unwrap();
    let db = home.join("data");
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tune"))
            .args(args)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("KATALA_TUNE_CONFIG", &config)
            .env("KATALA_TUNE_DATA_DIR", &db)
            .output()
            .unwrap();
        assert!(output.status.success());
        for stream in [&output.stdout, &output.stderr] {
            assert!(!stream.windows(private.len()).any(|w| w == private.as_bytes()));
        }
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let first = run(&["ai"]);
    let rows = first["results"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["node_id"], "demo");
    assert_eq!(rows[0]["responses"], 1);
    assert_eq!(run(&["ai"])["results"][0]["bytes_read"], 0);
    let trace = run(&["ai-verify", "demo", "claude:demo/f.jsonl"]);
    assert_eq!(trace["spans"][0]["verify_state"], "ok");
    assert_eq!(trace["spans"][0]["probe"], tune_core::ai_sessions::AI_PROBE_NAME);
    for entry in fs::read_dir(db).unwrap().flatten().filter(|entry| entry.path().is_file()) {
        assert!(!fs::read(entry.path()).unwrap().windows(private.len()).any(|w| w == private.as_bytes()));
    }
}

#[test]
fn matches_the_previous_collector_on_synthetic_session_files() {
    let suite = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/ai-sessions.test.js");
    let result = Command::new("node")
        .args(["--test", "--test-name-pattern=AI セッション"])
        .arg(suite)
        .env("KATALA_TEST_AI_CLI", env!("CARGO_BIN_EXE_tune"))
        .output()
        .expect("AI session compatibility fixtures require Node");
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
}
