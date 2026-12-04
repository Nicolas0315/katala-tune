//! 操作の効果の判定（#35）。lib/action-effect.js と同じ判定。副作用なし。
//! 操作前の基準と操作後の測定を比べ、改善・変化なし・悪化・実効待ち・未測定を返す。
use crate::js::jnum;
use serde_json::{Value, json};

struct Metric {
    key: &'static str,
    path: &'static [&'static str],
    up: bool,
    tol: f64,
    unit: &'static str,
    label: &'static str,
}

const METRICS: [Metric; 4] = [
    Metric { key: "mem_available_pct", path: &["memory", "available_pct"], up: true, tol: 3.0, unit: "pt", label: "空きメモリ" },
    Metric { key: "swap_used_gb", path: &["memory", "swap_used_gb"], up: false, tol: 0.5, unit: "GB", label: "swap" },
    Metric { key: "commit_pct", path: &["memory", "commit_pct"], up: false, tol: 3.0, unit: "pt", label: "コミット" },
    Metric { key: "cpu_busy", path: &["cpu_busy"], up: false, tol: 10.0, unit: "pt", label: "CPU" },
];
/// 再読込直後の揺れを1回の測定で判定しない
pub const MIN_AFTER: usize = 2;
/// 小数の引き算の誤差（1.7→2.2 が 0.5000000000000002 になるなど）で、誤差幅ちょうどの変化を改善・悪化にしない（lib/action-effect.js と同じ）
const EPS: f64 = 1e-9;
pub const VERDICTS: [&str; 5] = ["improved", "unchanged", "worsened", "pending", "missing"];

fn read(snap: &Value, path: &[&str]) -> Option<f64> {
    let mut v = snap;
    for k in path {
        v = v.get(k)?;
    }
    v.as_f64().filter(|x| x.is_finite())
}

fn median(xs: &[f64]) -> f64 {
    let mut s = xs.to_vec();
    s.sort_by(f64::total_cmp);
    let m = s.len() / 2;
    if s.len() % 2 == 1 { s[m] } else { (s[m - 1] + s[m]) / 2.0 }
}

/// before: 操作前の snapshot（data）、after: 操作後の snapshot の配列、effective: 設定が実効しているか（再起動・再読込待ちなら false）
pub fn judge_effect(before: &Value, after: &[Value], effective: bool) -> Value {
    let samples: Vec<&Value> = after.iter().filter(|s| s.is_object()).collect();
    let mut metrics = Vec::new();
    let mut changes = Vec::new();
    for m in &METRICS {
        let b = if before.is_object() { read(before, m.path) } else { None };
        let xs: Vec<f64> = samples.iter().filter_map(|s| read(s, m.path)).collect();
        let a = (!xs.is_empty()).then(|| median(&xs));
        let (delta, change) = match (b, a) {
            (Some(b), Some(a)) if xs.len() >= MIN_AFTER => {
                let delta = a - b;
                let good = if m.up { delta } else { -delta };
                (
                    Some(delta),
                    if good > m.tol + EPS {
                        "improved"
                    } else if good < -(m.tol + EPS) {
                        "worsened"
                    } else {
                        "unchanged"
                    },
                )
            }
            _ => (None, "missing"),
        };
        changes.push(change);
        let num = |x: Option<f64>| x.map_or(Value::Null, jnum);
        metrics.push(json!({ "key": m.key, "before": num(b), "after": num(a), "samples": xs.len(), "delta": num(delta), "change": change }));
    }
    let has = |c: &str| changes.contains(&c);
    let (verdict, reason) = if !effective {
        ("pending", Value::from("not_effective"))
    } else if samples.len() < MIN_AFTER {
        ("pending", Value::from("settling"))
    } else if changes.iter().all(|c| *c == "missing") {
        ("missing", Value::from("no_comparable_metric"))
    } else if has("worsened") {
        ("worsened", Value::Null)
    } else if has("improved") {
        ("improved", Value::Null)
    } else {
        ("unchanged", Value::Null)
    };
    json!({ "verdict": verdict, "reason": reason, "metrics": metrics })
}

/// 画面の表示（文言, tone）。tone は green / gray / red / orange。lib/action-effect.js の effectLabel と同じ
pub fn effect_label(effect: &Value) -> Option<(&'static str, &'static str)> {
    match effect["verdict"].as_str()? {
        "pending" if effect["reason"] == "not_effective" => Some(("未実効（再起動・再読込待ち）", "orange")),
        "pending" => Some(("効果を測定中", "gray")),
        "improved" => Some(("効果あり", "green")),
        "unchanged" => Some(("変化なし", "gray")),
        "worsened" => Some(("悪化", "red")),
        "missing" => Some(("効果未測定", "gray")),
        _ => None,
    }
}

/// 判定が改善・悪化のとき、改善・悪化した指標だけを「空きメモリ +12pt」の形で並べる。lib/action-effect.js の effectSummary と同じ
pub fn effect_summary(effect: &Value) -> String {
    let mut parts = Vec::new();
    // 実効待ち・測定中の差は、操作の効果としては見せない
    if !matches!(effect["verdict"].as_str(), Some("improved" | "worsened")) {
        return String::new();
    }
    for m in effect["metrics"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(def) = METRICS.iter().find(|d| m["key"] == d.key) else { continue };
        let Some(delta) = m["delta"].as_f64().filter(|x| x.is_finite()) else { continue };
        if !matches!(m["change"].as_str(), Some("improved" | "worsened")) {
            continue;
        }
        let sign = if delta < 0.0 { "-" } else { "+" };
        parts.push(format!("{} {sign}{}{}", def.label, (delta.abs() * 10.0).round() / 10.0, def.unit));
    }
    parts.join("・")
}
