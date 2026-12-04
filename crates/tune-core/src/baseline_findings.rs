//! 保存済みの時間ベースライン（db::baseline）から所見を作る。lib/baseline-findings.js と同じ判定。
//! ベースラインが未成熟・読めない・平常内のときは所見を出さない（誤報を避ける）。
use crate::db::Store;
use serde_json::{Value, json};

pub const METRICS: [&str; 3] = ["cpu", "mem", "commit"];

fn label(metric: &str) -> &'static str {
    match metric {
        "cpu" => "CPU 使用率",
        "mem" => "メモリ使用率",
        _ => "コミット（仮想メモリ）使用率",
    }
}

/// 小数1桁。正の値だけを表示するので、四捨五入の向きは JS と揃う
fn r1(x: f64) -> String {
    format!("{}", (x * 10.0).round() / 10.0)
}

fn count(v: &Value) -> Option<i64> {
    v.as_i64()
        .filter(|x| *x >= 0 && *x <= 9_007_199_254_740_991)
        .or_else(|| v.as_f64().filter(|x| x.fract() == 0.0 && *x >= 0.0 && *x <= 9_007_199_254_740_991.0).map(|x| x as i64))
}

fn finite(v: &Value) -> Option<f64> {
    v.as_f64().filter(|x| x.is_finite())
}

fn from_report(report: &Value) -> Option<Value> {
    let metric = report["metric"].as_str().filter(|m| METRICS.contains(m))?;
    let state = report["state"].as_str().filter(|s| matches!(*s, "elevated" | "rising" | "elevated_and_rising"))?;
    let elevated = state != "rising";
    let rising = state != "elevated";
    let hours = count(&report["evidence"]["elevated_hours"]);
    let trend = &report["evidence"]["trend"];
    let slope = finite(&trend["slope_pp_per_hour"]);
    let change = finite(&trend["change_pp"]);
    let days = count(&report["coverage"]["history_days"])?;
    let history = count(&report["coverage"]["history_hours"])?;
    if elevated && hours.is_none() {
        return None;
    }
    let (slope, change) = if rising {
        match (slope, change) {
            (Some(s), Some(c)) if metric != "cpu" && s > 0.0 && c > 0.0 => (Some(s), Some(c)),
            _ => return None,
        }
    } else {
        (None, None)
    };
    let mut parts = Vec::new();
    if let Some(h) = hours.filter(|_| elevated) {
        parts.push(format!("直近6時間のうち{h}時間が、同じ曜日・時間帯（UTC・4時間枠）の平常の90パーセンタイルより15ポイント以上高い"));
    }
    if let (Some(s), Some(c)) = (slope, change) {
        parts.push(format!("平常の中央値との差が直近24時間で +{} ポイント（傾きの中央値 毎時 +{} ポイント）", r1(c), r1(s)));
    }
    let mut advice = String::new();
    if elevated {
        advice.push_str("いつもと違う処理・更新・常駐が動いていないか、プロセスの上位を確かめる。学習やビルドなど予定した負荷なら問題ない。");
    }
    if rising {
        advice.push_str("使用量の推移も増え続けているならメモリリークの疑いがあるので、増えているプロセスを確かめ、そのアプリの再起動や更新で戻るかを見る（自動では何もしない）。使用量が横ばいなら、いつもは下がる時間帯に下がっていないだけのこともある。");
    }
    let l = label(metric);
    // rising は「平常の中央値との差」の増加。使用量が横ばいでも平常が下がる時間帯なら差は広がるので、使用量の増加とは書かない
    let title = if elevated && rising {
        format!("{l}がいつもより高く、平常との差も広がっている")
    } else if elevated {
        format!("{l}がいつもの同じ時間帯より高い")
    } else {
        format!("{l}の平常との差が1日かけて広がっている")
    };
    // 報告の数値をそのまま写す（JS と同じ JSON 表現にする）
    let num = |x: Option<f64>| x.map_or(Value::Null, crate::js::jnum);
    Some(json!({
        "id": format!("baseline-{metric}"),
        "severity": if rising { "warn" } else { "info" },
        "category": if metric == "cpu" { "cpu" } else { "memory" },
        "title": title,
        "detail": format!("{}。過去{days}日・{history}時間の記録と比べた結果。", parts.join("。")),
        "advice": advice,
        "baseline": {
            "metric": metric, "state": state, "elevated_hours": hours,
            "slope_pp_per_hour": num(slope), "change_pp": num(change),
            "history_days": days, "history_hours": history,
        },
    }))
}

/// reports: metric ごとの metrics_baseline の結果。順序は METRICS に揃える
pub fn findings_from_reports(reports: &[Value]) -> Vec<Value> {
    METRICS.iter().filter_map(|m| reports.iter().find(|r| r["metric"] == *m).and_then(from_report)).collect()
}

/// metrics_baseline で3指標を読み、所見にする。読めない指標は所見を出さない
pub fn baseline_findings(db: &Store, node_id: &str, now: i64) -> Vec<Value> {
    let reports: Vec<Value> = METRICS.iter().filter_map(|m| db.metrics_baseline(node_id, m, now).ok()).collect();
    findings_from_reports(&reports)
}
