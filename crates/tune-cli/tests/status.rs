use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use tune_core::db::{Check, Store, now_ms};

fn status_command(config: &Path, data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tune"));
    command.arg("status").env("KATALA_TUNE_CONFIG", config).env("KATALA_TUNE_DATA_DIR", data);
    command
}

fn run_status(config: &Path, data: &Path, recompute: bool) -> Value {
    let mut command = status_command(config, data);
    if recompute {
        command.arg("--recompute");
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn status_filters_removed_scopes_with_and_without_recompute() {
    let tmp = std::env::temp_dir().join(format!("katala-tune-cli-status-test-{}-{}", std::process::id(), now_ms()));
    let data = tmp.join("data");
    std::fs::create_dir_all(&tmp).unwrap();
    let config = tmp.join("nodes.json");
    std::fs::write(&config, r#"{"nodes":[{"id":"current","alias":"unused","os":"windows"}]}"#).unwrap();
    let db = Store::open(&data).unwrap();
    let now = now_ms();
    db.save_checks("removed", &[Check { id: "probe".into(), name: "probe".into(), status: "fail".into(), detail: None }], now).unwrap();
    db.save_checks("current", &[Check { id: "probe".into(), name: "probe".into(), status: "warn".into(), detail: None }], now).unwrap();
    db.save_checks("_app", &[Check { id: "db".into(), name: "db".into(), status: "ok".into(), detail: None }], now).unwrap();
    drop(db);

    let normal = run_status(&config, &data, false);
    assert!(normal.get("devenv_report").is_none());
    assert_eq!(normal["counts"], json!({ "ok": 1, "warn": 1, "fail": 0, "unknown": 0 }));
    assert!(normal["checks"].as_array().unwrap().iter().all(|row| row["scope"] != "removed"));
    assert_eq!(normal["checks"].as_array().unwrap().iter().find(|row| row["scope"] == "current" && row["id"] == "probe").unwrap()["status"], "warn");

    let recomputed = run_status(&config, &data, true);
    assert!(recomputed["checks"].as_array().unwrap().iter().all(|row| row["scope"] != "removed"));
    assert_eq!(recomputed["checks"].as_array().unwrap().iter().find(|row| row["scope"] == "current" && row["id"] == "probe").unwrap()["status"], "unknown");
    assert!(recomputed["events"].as_array().unwrap().iter().any(|row| row["scope"] == "removed"));
    assert!(Store::open(&data).unwrap().checks().unwrap().iter().any(|row| row["scope"] == "removed"));

    let _ = std::fs::remove_dir_all(tmp);
}

fn doctor_report() -> Value {
    let unknown_counts = json!({"PASS": 2, "WARN": 0, "FAIL": 0, "UNKNOWN": 1, "NOT_APPLICABLE": 0});
    let skipped_counts = json!({"PASS": 0, "WARN": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 1});
    json!({
        "schema_version": 1,
        "options": {"offline": true, "skip_repos": true},
        "exit_code": 1,
        "counts": {"PASS": 2, "WARN": 0, "FAIL": 0, "UNKNOWN": 1, "NOT_APPLICABLE": 1},
        "checks": [
            {"id": "private-fixture-marker", "status": "UNKNOWN", "counts": unknown_counts},
            {"id": "repo-scan", "status": "NOT_APPLICABLE", "counts": skipped_counts}
        ]
    })
}

#[test]
fn status_appends_only_doctor_summary_and_distinguishes_file_age() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let config = tmp.path().join("nodes.json");
    let report = tmp.path().join("Doctor summary.json");
    fs::write(&config, r#"{"nodes":[{"id":"current","alias":"unused","os":"windows"}]}"#).unwrap();
    let source = doctor_report();
    fs::write(&report, source.to_string()).unwrap();

    let read_status = || {
        let output = status_command(&config, &data).arg("--devenv-report").arg(&report).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("private-fixture-marker"));
        assert!(!text.contains("Doctor summary.json"));
        serde_json::from_str::<Value>(&text).unwrap()
    };
    let expected = run_status(&config, &data, false);
    let mut actual = read_status();
    let summary = actual.as_object_mut().unwrap().remove("devenv_report").unwrap();
    assert_eq!(actual, expected);
    assert_eq!(
        summary,
        json!({
            "schema_version": 1,
            "options": source["options"],
            "exit_code": 1,
            "counts": source["counts"],
            "check_count": 2,
            "file_mtime_freshness": "RECENT",
            "observation_freshness": "UNKNOWN"
        })
    );

    let mut source_with_zero = source;
    source_with_zero["exit_code"] = json!(0);
    let mut boundary = source_with_zero.to_string();
    boundary.extend(std::iter::repeat_n(' ', 256 * 1024 - boundary.len()));
    fs::write(&report, &boundary).unwrap();
    let summary = read_status();
    assert_eq!(summary["devenv_report"]["exit_code"], 0);
    assert_eq!(summary["devenv_report"]["counts"]["UNKNOWN"], 1);

    let file = fs::OpenOptions::new().write(true).open(&report).unwrap();
    let day = Duration::from_secs(24 * 60 * 60);
    file.set_modified(SystemTime::now() - day * 2).unwrap();
    assert_eq!(read_status()["devenv_report"]["file_mtime_freshness"], "STALE");
    file.set_modified(SystemTime::now() + day).unwrap();
    assert_eq!(read_status()["devenv_report"]["file_mtime_freshness"], "UNKNOWN");
    assert_eq!(fs::read_to_string(&report).unwrap(), boundary);
}

#[test]
fn status_uses_doctor_observation_time_independently_of_file_mtime() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let config = tmp.path().join("nodes.json");
    let report = tmp.path().join("Doctor summary.json");
    let mut source = doctor_report();
    let now = SystemTime::now();
    let day = Duration::from_secs(24 * 60 * 60);
    let recent_mtime = now - Duration::from_secs(60);
    let recently_observed = DateTime::<Utc>::from(now - Duration::from_secs(3600)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let future_observation = DateTime::<Utc>::from(now + day).format("%Y-%m-%dT%H:%M:%SZ").to_string();

    for (observed_at, mtime, observation_state, file_state) in [
        (json!("2000-01-01T00:00:00Z"), recent_mtime, "STALE", "RECENT"),
        (json!(recently_observed), now - day * 2, "RECENT", "STALE"),
        (json!(future_observation), recent_mtime, "UNKNOWN", "RECENT"),
        (Value::Null, recent_mtime, "UNKNOWN", "RECENT"),
        (json!("private-fixture-marker"), recent_mtime, "UNKNOWN", "RECENT"),
        (json!("2000-01-01T00:00:00+00:00"), recent_mtime, "UNKNOWN", "RECENT"),
        (json!("2000-01-01T00:00:00+09:00"), recent_mtime, "UNKNOWN", "RECENT"),
        (json!("2026-02-31T00:00:00Z"), recent_mtime, "UNKNOWN", "RECENT"),
        (json!("2016-12-31T23:59:60Z"), recent_mtime, "UNKNOWN", "RECENT"),
    ] {
        source["observed_at"] = observed_at;
        fs::write(&report, source.to_string()).unwrap();
        fs::OpenOptions::new().write(true).open(&report).unwrap().set_modified(mtime).unwrap();
        let output = status_command(&config, &data).arg("--devenv-report").arg(&report).output().unwrap();
        assert!(output.status.success(), "Doctor v1 observed_at import exit {:?}", output.status.code());
        assert!(output.stderr.is_empty());
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        let summary = &status["devenv_report"];
        assert_eq!(summary["observation_freshness"], observation_state);
        assert_eq!(summary["file_mtime_freshness"], file_state);
        assert_eq!(summary["counts"], source["counts"]);
        assert_eq!(summary["exit_code"], source["exit_code"]);
        assert!(summary.get("observed_at").is_none());
    }
}

#[test]
fn status_rejects_incomplete_or_unsupported_doctor_files_before_db_open() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let config = tmp.path().join("nodes.json");
    let report = tmp.path().join("private-fixture-marker.json");
    let assert_rejected = |path: &Path| {
        let output = status_command(&config, &data).arg("--recompute").arg("--devenv-report").arg(path).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8(output.stderr).unwrap().contains("private-fixture-marker"));
        assert!(!data.exists());
        assert!(!config.exists());
    };

    assert_rejected(&report);
    assert_rejected(tmp.path());

    fs::write(&report, r#"{"schema_version":1,"redacted_detail":"private-fixture-marker""#).unwrap();
    assert_rejected(&report);

    for (pointer, value) in [
        ("/schema_version", json!(2)),
        ("/counts/PASS", json!(3)),
        ("/counts/FAIL", json!(-1)),
        ("/checks/0/id", json!("repo-scan")),
        ("/checks/0/status", json!("PASS")),
        ("/checks/0/status", json!("NEW_STATUS")),
        ("/checks/0/counts", json!({"PASS": 0, "WARN": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 0})),
        ("/options", json!({"offline": true})),
        ("/options", json!({"offline": true, "skip_repos": true, "detail": "private-fixture-marker"})),
    ] {
        let mut source = doctor_report();
        *source.pointer_mut(pointer).unwrap() = value;
        fs::write(&report, source.to_string()).unwrap();
        assert_rejected(&report);
    }

    let mut wrong_timestamp_type = doctor_report();
    wrong_timestamp_type["observed_at"] = json!(true);
    fs::write(&report, wrong_timestamp_type.to_string()).unwrap();
    assert_rejected(&report);

    let mut contradictory = doctor_report();
    contradictory["exit_code"] = json!(0);
    contradictory["counts"]["FAIL"] = json!(1);
    contradictory["checks"][0]["counts"]["FAIL"] = json!(1);
    contradictory["checks"][0]["status"] = json!("FAIL");
    fs::write(&report, contradictory.to_string()).unwrap();
    assert_rejected(&report);

    let mut bytes = doctor_report().to_string().into_bytes();
    bytes.resize(256 * 1024 + 1, b' ');
    fs::write(&report, bytes).unwrap();
    assert_rejected(&report);
}

#[test]
fn status_requires_one_doctor_file() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let config = tmp.path().join("nodes.json");
    let report = tmp.path().join("private-fixture-marker.json");
    fs::write(&report, doctor_report().to_string()).unwrap();
    let missing = status_command(&config, &data).args(["--devenv-report", "--recompute"]).output().unwrap();
    let duplicate = status_command(&config, &data).arg("--devenv-report").arg(&report).arg("--devenv-report").arg(&report).output().unwrap();
    for output in [missing, duplicate] {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8(output.stderr).unwrap().contains("private-fixture-marker"));
        assert!(!data.exists());
        assert!(!config.exists());
    }
}
