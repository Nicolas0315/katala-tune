//! 台帳の運用状態（lib/ledger.js・lib/health.js）を仕様として、tune-core が同じ入力に同じ出力を返すかを確かめる。
//! 入力は架空の機体だけ。node（24 以上）が要る（KATALA_TUNE_PARITY=skip で飛ばせる）。

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tune_core::health;
use tune_core::nodes::{Node, Observation, partition, target_ledger, wsl_ledger};

/// 全件台帳の WSL の欄（#29）の場面
fn wsl_cases() -> Vec<Value> {
    let d = |state: &str, observed: bool, reason: Value| json!({ "name": "x", "state": state, "observed": observed, "reason": reason });
    let on = |extra: Value| {
        let mut w = json!({ "observation_enabled": true, "installed": true, "listed": true, "list_error": null, "distros": [] });
        for (k, v) in extra.as_object().unwrap() {
            w[k] = v.clone();
        }
        w
    };
    vec![
        Value::Null,
        json!({ "config": false }),
        json!({ "observation_enabled": false, "installed": false }),
        json!({ "observation_enabled": true, "installed": false }),
        on(json!({ "list_error": "timeout", "listed": false })),
        on(json!({ "listed": false })),
        on(json!({ "list_error": "" })),
        on(json!({ "distros": [null, 3, ["x"]] })),
        on(
            json!({ "distros": [d("running", true, Value::Null), d("stopped_unobserved", false, json!("not-running")), d("running", false, json!("internal-distro-skipped"))] }),
        ),
        on(json!({ "distros": [d("running", true, Value::Null), d("running", false, json!("timeout")), d("unknown", false, json!("running-list-failed"))] })),
        on(json!({ "distros": [d("stopped_unobserved", false, json!("not-running")), d("stopped_unobserved", false, json!("not-running"))] })),
        on(json!({ "distros": [d("running", false, json!("observation-limit"))] })),
        json!([]),
        json!({ "observation_enabled": "yes" }),
    ]
}

fn cases() -> (Vec<Value>, Value) {
    let nodes = vec![
        json!({ "id": "a", "os": "macos" }),
        json!({ "id": "b", "os": "windows", "status": "online" }),
        json!({ "id": "c", "os": "windows", "status": "retired", "status_reason": " 解体 ", "status_date": "2026-09-30" }),
        json!({ "id": "d", "os": "macos", "status": "NO-SSH" }),
        json!({ "id": "e", "os": "windows", "status": "paused", "status_reason": 7 }),
        json!({ "id": "f", "os": "windows", "status": "out_of_scope", "status_date": "2026-10-01" }),
        json!({ "id": "g", "os": "windows", "status": "retried" }),
        json!({ "id": "h", "os": "windows", "status": 3 }),
        json!({ "id": "i", "os": "windows", "status": true }),
        json!({ "id": "j", "os": "macos", "status": null }),
        json!({ "id": "k", "os": "macos", "status": "" }),
        json!({ "id": "l", "os": "macos", "status": ["retired"] }),
        json!({ "id": "m", "os": "macos", "status": "a-very-long-unknown-status-value-that-exceeds-forty-characters" }),
        json!({ "id": "n", "os": "macos", "status": "  Retired  " }),
        json!({ "id": "o", "os": "windows" }),
        json!({ "id": "p", "os": "windows" }),
        json!({ "id": "q", "os": "windows", "status": "paused" }),
        json!({ "id": "r", "os": "macos" }),
    ];
    let obs = json!({
        "a": { "ok": 1_800_000_000_000_i64 },
        "b": { "err": "ssh: connect to host b port 22: Operation timed out\n" },
        "j": { "ok": 5, "err": "x\ny\nz" },
        "o": { "ok": 7, "wsl": wsl_cases()[8].clone() },
        "p": { "ok": 7 },
        "q": { "ok": 7, "wsl": wsl_cases()[8].clone() },
        "r": { "ok": 7, "wsl": wsl_cases()[8].clone() },
    });
    (nodes, obs)
}

#[test]
fn ledger_matches_js() {
    if std::env::var("KATALA_TUNE_PARITY").as_deref() == Ok("skip") {
        eprintln!("KATALA_TUNE_PARITY=skip のため JS との比較を飛ばした");
        return;
    }
    let (raw, obs) = cases();
    let nodes: Vec<Node> = raw.iter().map(|v| Node::from_value(v, "no-such-host")).collect();
    let dir = std::env::temp_dir().join(format!("kt-parity-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("cases.json");
    std::fs::write(&f, json!({ "nodes": raw, "obs": obs, "wsl": wsl_cases() }).to_string()).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("js").join("eval_ledger.js");
    let out = Command::new("node").arg("--no-warnings").arg(&script).arg(&f).output().expect("node が要る（KATALA_TUNE_PARITY=skip で飛ばせる）");
    assert!(out.status.success(), "eval_ledger.js が失敗: {}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    let js: Value = serde_json::from_slice(&out.stdout).unwrap();

    let op: Vec<Value> = nodes.iter().map(|n| serde_json::to_value(OpJson::from(n)).unwrap()).collect();
    assert_eq!(js["opState"], Value::Array(op));
    let refusal: Vec<Value> = nodes.iter().map(|n| n.refusal().map_or(Value::Null, Value::String)).collect();
    assert_eq!(js["refusal"], Value::Array(refusal));
    let (targets, excluded) = partition(&nodes);
    assert_eq!(js["partition"], Value::Array(excluded));
    assert_eq!(js["targets"], json!(targets.iter().map(|n| n.id.clone()).collect::<Vec<_>>()));
    let led = target_ledger(&nodes, |id| Observation {
        last_ok_at: obs[id]["ok"].as_i64(),
        last_error: obs[id]["err"].as_str().map(str::to_string),
        wsl: obs[id].get("wsl").cloned(),
    });
    assert_eq!(js["targetLedger"], led);
    let wsl: Vec<Value> = wsl_cases().iter().map(|w| wsl_ledger(Some(w))).collect();
    assert_eq!(js["wslLedger"], Value::Array(wsl));
    // 場面が全部の状態を通る
    let seen: Vec<&str> = js["wslLedger"].as_array().unwrap().iter().filter_map(|w| w["status"].as_str()).collect();
    for s in ["no_record", "off", "none", "list_failed", "empty", "observed", "partial"] {
        assert!(seen.contains(&s), "{s}");
    }
    let row = |id: &str| led["rows"].as_array().unwrap().iter().find(|r| r["node_id"] == id).unwrap().clone();
    assert_eq!(row("o")["wsl"]["status"], "observed");
    assert_eq!(row("p")["wsl"]["status"], "no_record");
    assert_eq!(row("q")["wsl"], Value::Null, "除外の機体に WSL の欄を出さない");
    assert_eq!(row("r")["wsl"], Value::Null, "Windows 以外に WSL の欄を出さない");
    assert_eq!(row("b")["wsl"], Value::Null, "未観測の機体に古い WSL を出さない");
    let checks: Vec<Value> = nodes
        .iter()
        .map(|n| {
            Value::Array(
                health::node_checks(&n.raw, None, &[], &json!({ "now": 1 }))
                    .into_iter()
                    .filter(|c| c.id == "ledger")
                    .map(|c| serde_json::to_value(c).unwrap())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(js["checks"], Value::Array(checks));
}

#[derive(serde::Serialize)]
struct OpJson {
    state: String,
    active: bool,
    valid: bool,
    reason: String,
    date: String,
}

impl From<&Node> for OpJson {
    fn from(n: &Node) -> Self {
        let s = n.op_state();
        OpJson { state: s.state, active: s.active, valid: s.valid, reason: s.reason, date: s.date }
    }
}
