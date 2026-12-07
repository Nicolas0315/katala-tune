//! 保存ベースラインからの所見。共有 fixture（test/baseline-findings.test.js と同じ）で JS と判定を揃える。合成 DB のみ。
use rusqlite::params;
use serde_json::{Value, json};
use tune_core::{
    baseline_findings::{baseline_findings, findings_from_reports},
    db::Store,
};
const H: i64 = 3_600_000;
const D: i64 = 24 * H;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/baseline-findings.json")).unwrap()
}

#[test]
fn shared_report_cases_match_javascript_literal_contract() {
    let f = fixture();
    for c in f["reports"].as_array().unwrap() {
        let reports = c["reports"].as_array().unwrap();
        assert_eq!(Value::Array(findings_from_reports(reports)), c["expect"], "{}", c["name"]);
    }
}

fn saved_store(f: &Value, s: &Value) -> Store {
    let store = Store::open_in_memory().unwrap();
    let db = store.conn();
    let end = f["end"].as_i64().unwrap();
    let metric = f["metric"].as_str().unwrap();
    db.execute("UPDATE metrics_retention_state SET sealed_before=?,last_now=?", params![end, end]).unwrap();
    let row = |v: f64| json!({ metric: [v * 60.0, 60, v] }).to_string();
    let days = s["days"].as_i64().unwrap_or(28);
    let base = s["base"].as_f64().unwrap();
    // profile: 直近24時間の各時刻と同じ時刻（日をまたいで同じ位置）の平常の値。無ければ base で一定
    let profile: Option<Vec<f64>> = s.get("profile").map(|p| p.as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect());
    let mut at = end - days * D;
    while at < end - D {
        let v = profile.as_ref().map_or(base, |p| p[((at - (end - D)) / H).rem_euclid(24) as usize]);
        db.execute("INSERT INTO metrics_history VALUES ('fixture','hour',?,?)", params![at, row(v)]).unwrap();
        at += H;
    }
    for (i, v) in s["recent"].as_array().unwrap().iter().enumerate() {
        if let Some(v) = v.as_f64() {
            db.execute("INSERT INTO metrics_history VALUES ('fixture','hour',?,?)", params![end - D + i as i64 * H, row(v)]).unwrap();
        }
    }
    store
}

#[test]
fn saved_time_series_give_deterministic_findings_without_writes() {
    let f = fixture();
    let end = f["end"].as_i64().unwrap();
    for s in f["saved"].as_array().unwrap() {
        let store = saved_store(&f, s);
        let before: i64 = store.conn().query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap();
        let found = baseline_findings(&store, "fixture", end + H / 2);
        let ids: Vec<Value> = found.iter().map(|x| x["id"].clone()).collect();
        assert_eq!(Value::Array(ids), s["expect_ids"], "{}", s["name"]);
        if let Some(state) = s.get("expect_state") {
            assert_eq!(&found[0]["baseline"]["state"], state, "{}", s["name"]);
        }
        if let Some(title) = s.get("expect_title") {
            assert_eq!(&found[0]["title"], title, "{}", s["name"]);
        }
        let after: i64 = store.conn().query_row("SELECT total_changes()", [], |r| r.get(0)).unwrap();
        assert_eq!(before, after, "reading the baseline must not write: {}", s["name"]);
    }
}

#[test]
fn saved_findings_match_the_report_mapping() {
    // DB 経由の所見が、同じ報告を純関数に通した結果と一致する（文言・数値の丸めを含む）
    let f = fixture();
    let end = f["end"].as_i64().unwrap();
    for s in f["saved"].as_array().unwrap() {
        let store = saved_store(&f, s);
        let reports: Vec<Value> = ["cpu", "mem", "commit"].iter().map(|m| store.metrics_baseline("fixture", m, end + H / 2).unwrap()).collect();
        assert_eq!(baseline_findings(&store, "fixture", end + H / 2), findings_from_reports(&reports), "{}", s["name"]);
    }
}

#[test]
fn other_nodes_and_missing_storage_give_no_finding() {
    let f = fixture();
    let end = f["end"].as_i64().unwrap();
    let s = f["saved"].as_array().unwrap().iter().find(|x| x["name"] == "step_up_elevated").unwrap().clone();
    let store = saved_store(&f, &s);
    assert!(baseline_findings(&store, "other", end + H / 2).is_empty());
    assert!(baseline_findings(&store, "", end + H / 2).is_empty());
    store.conn().execute_batch("DROP TABLE metrics_history").unwrap();
    assert!(baseline_findings(&store, "fixture", end + H / 2).is_empty());
}
