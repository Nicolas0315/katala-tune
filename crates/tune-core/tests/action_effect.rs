//! #35 操作の効果判定と、その保存。lib/action-effect.js と共有 fixture で同じ判定になることを確かめる
use serde_json::{Value, json};
use tune_core::{action_effect, db::Store};

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/action-effect.json")).unwrap()
}

fn case(name: &str) -> Value {
    fixture()["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap()["expected"].clone()
}

#[test]
fn judge_matches_js_fixture() {
    let f = fixture();
    let cases = f["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let after = c["after"].as_array().unwrap();
        let got = action_effect::judge_effect(&c["before"], after, c["effective"].as_bool().unwrap());
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
    for v in action_effect::VERDICTS {
        assert!(cases.iter().any(|c| c["expected"]["verdict"] == v), "{v}");
    }
    assert_eq!(action_effect::MIN_AFTER, 2);
}

#[test]
fn label_and_summary_match_js_fixture() {
    for c in fixture()["cases"].as_array().unwrap() {
        let label = action_effect::effect_label(&c["expected"]).map(|(label, tone)| json!({"label": label, "tone": tone})).unwrap_or(Value::Null);
        assert_eq!(label, c["label"], "{}", c["name"]);
        assert_eq!(action_effect::effect_summary(&c["expected"]), c["summary"].as_str().unwrap(), "{}", c["name"]);
    }
    assert_eq!(action_effect::effect_label(&Value::Null), None);
    assert_eq!(action_effect::effect_label(&json!({"verdict": "great"})), None);
}

fn ok(db: &Store, id: &str, at: i64) {
    db.add_action(&json!({"id": id, "at": at, "node_id": "n1", "type": "power-plan", "params": {"plan": "x"}, "label": "L", "ok": null, "output": ""}))
        .unwrap();
    assert!(db.finish_action(id, true, "done", None).unwrap());
}

fn effect_of(db: &Store, id: &str) -> Value {
    db.actions(200).unwrap().into_iter().find(|a| a["id"] == id).unwrap()["effect"].clone()
}

#[test]
fn effect_is_kept_for_succeeded_actions_across_reopen() {
    let dir = tempdir();
    let improved = case("memory_freed_is_improved");
    {
        let db = Store::open(&dir).unwrap();
        ok(&db, "a1", 1);
        db.add_action(&json!({"id": "f1", "at": 2, "node_id": "n1", "type": "power-plan", "params": {}, "label": "L", "ok": false, "output": "x"})).unwrap();
        db.add_action(&json!({"id": "i1", "at": 3, "node_id": "n1", "type": "power-plan", "params": {}, "label": "L", "ok": null, "output": ""})).unwrap();
        assert!(db.record_effect("a1", &improved, 1000).unwrap());
        assert!(!db.record_effect("f1", &improved, 1000).unwrap(), "失敗した操作には残さない");
        assert!(!db.record_effect("i1", &improved, 1000).unwrap(), "未完了の操作には残さない");
        assert!(!db.record_effect("none", &improved, 1000).unwrap());
    }
    let db = Store::open(&dir).unwrap();
    assert_eq!(effect_of(&db, "a1"), json!({"verdict": "improved", "reason": null, "metrics": improved["metrics"], "measured_at": 1000}));
    assert_eq!(effect_of(&db, "f1"), Value::Null);
    assert_eq!(effect_of(&db, "i1"), Value::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn older_measurement_does_not_overwrite_newer() {
    let db = Store::open_in_memory().unwrap();
    ok(&db, "a1", 1);
    assert!(db.record_effect("a1", &case("one_worse_outweighs_one_better"), 2000).unwrap());
    assert!(!db.record_effect("a1", &case("memory_freed_is_improved"), 1000).unwrap());
    assert_eq!(effect_of(&db, "a1")["verdict"], "worsened");
    assert!(db.record_effect("a1", &case("memory_freed_is_improved"), 3000).unwrap());
    assert_eq!(effect_of(&db, "a1")["verdict"], "improved");
}

#[test]
fn invalid_effect_or_time_is_refused() {
    let db = Store::open_in_memory().unwrap();
    ok(&db, "a1", 1);
    let improved = case("memory_freed_is_improved");
    for (e, at) in [(json!({"verdict": "great"}), 1), (Value::Null, 1), (improved.clone(), -1), (improved.clone(), 9_007_199_254_740_992)] {
        assert!(db.record_effect("a1", &e, at).is_err(), "{e} {at}");
    }
    assert_eq!(effect_of(&db, "a1"), Value::Null);
}

#[test]
fn broken_effect_reads_as_none() {
    let dir = tempdir();
    {
        let db = Store::open(&dir).unwrap();
        ok(&db, "a1", 1);
        ok(&db, "a2", 2);
    }
    {
        let raw = rusqlite::Connection::open(dir.join("katala-tune.db")).unwrap();
        raw.execute("UPDATE tune_actions SET effect = ? WHERE id = ?", ["{not json", "a1"]).unwrap();
        raw.execute("UPDATE tune_actions SET effect = ? WHERE id = ?", ["{\"verdict\":\"great\"}", "a2"]).unwrap();
    }
    let db = Store::open(&dir).unwrap();
    assert_eq!(effect_of(&db, "a1"), Value::Null);
    assert_eq!(effect_of(&db, "a2"), Value::Null);
    assert!(db.record_effect("a1", &case("memory_freed_is_improved"), 5).unwrap(), "壊れた記録は新しい判定で置き換える");
    assert_eq!(effect_of(&db, "a1")["verdict"], "improved");
    let _ = std::fs::remove_dir_all(&dir);
}

fn tempdir() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!("kt-effect-{}-{}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    std::fs::create_dir_all(&d).unwrap();
    d
}
