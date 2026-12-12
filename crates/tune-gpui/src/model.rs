//! 画面に出す形への変換。Engine が返す JSON（`last` / `status`）を、描画に必要な値だけにする。
//! GPUI に依存しないので、画面なしでテストできる。

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    Warn,
    Info,
}

impl Severity {
    fn parse(s: &str) -> Self {
        match s {
            "critical" => Self::Critical,
            "warn" => Self::Warn,
            _ => Self::Info,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "要対応",
            Self::Warn => "注意",
            Self::Info => "情報",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub advice: String,
    /// 提案された変更操作（tune-core の許可リストの形）と表示名。共用機・保護対象の所見には付かない
    pub action: Option<Value>,
    pub action_label: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct FindingSummary {
    counts: [usize; 3],
    lead: Option<usize>,
}

impl FindingSummary {
    fn new(findings: &[Finding]) -> Self {
        let mut summary = Self::default();
        for (index, finding) in findings.iter().enumerate() {
            summary.counts[finding.severity as usize] += 1;
            if summary.lead.is_none_or(|lead| finding.severity < findings[lead].severity) {
                summary.lead = Some(index);
            }
        }
        summary
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Health {
    /// 台帳で運用対象外。過去の分析と現在の対象範囲を混同しない。
    Excluded(String),
    /// まだ一度も分析していない
    Unobserved,
    /// 直近の分析が失敗した
    Failed(String),
    Scored(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct NodeView {
    pub id: String,
    pub os: String,
    pub role: String,
    pub shared: bool,
    pub health: Health,
    pub at_ms: Option<i64>,
    pub cpu_busy: Option<f64>,
    pub mem_avail_pct: Option<f64>,
    pub uptime_h: Option<f64>,
    pub cache_size: Option<String>,
    pub findings: Vec<Finding>,
    summary: FindingSummary,
    /// 直近の履歴（古い順）。画面の推移グラフ用
    pub score_trend: Vec<f64>,
    pub cpu_trend: Vec<f64>,
    pub mem_trend: Vec<f64>,
}

impl NodeView {
    pub fn count(&self, s: Severity) -> usize {
        self.summary.counts[s as usize]
    }

    pub fn observation_time(&self, now: i64) -> Option<String> {
        let label = match (&self.health, self.at_ms) {
            (Health::Failed(_), Some(t)) if t <= now => format!("最終失敗 {}", ago(now, t)),
            (Health::Failed(_), Some(_)) => "失敗時刻が未来".into(),
            (Health::Failed(_), None) => "失敗時刻不明".into(),
            (Health::Scored(_), Some(t)) if now.saturating_sub(t) > 7_200_000 => format!("古い観測 · {}", ago(now, t)),
            (Health::Scored(_), Some(t)) if t <= now => format!("最終観測 {}", ago(now, t)),
            (Health::Scored(_), Some(_)) => "観測時刻が未来".into(),
            (Health::Scored(_), None) => "観測時刻不明".into(),
            _ => return None,
        };
        Some(label)
    }

    pub fn card_time(&self, now: i64) -> String {
        self.observation_time(now).map_or_else(|| self.os.clone(), |time| format!("{} · {time}", self.os))
    }

    pub fn card_summary(&self) -> &str {
        match &self.health {
            Health::Failed(reason) if reason.is_empty() => "直近の分析に失敗",
            Health::Failed(reason) | Health::Excluded(reason) => reason,
            Health::Unobserved => "分析結果はまだありません",
            Health::Scored(_) => self.summary.lead.map_or("保存した分析に所見なし", |i| self.findings[i].title.as_str()),
        }
    }

    /// 並べ替えの鍵。要対応が多い順、次に注意、次にスコアの低い順
    pub fn urgency(&self) -> (bool, std::cmp::Reverse<usize>, std::cmp::Reverse<usize>, u32) {
        let score = match self.health {
            Health::Scored(s) => s,
            _ => 0,
        };
        (matches!(self.health, Health::Excluded(_)), std::cmp::Reverse(self.count(Severity::Critical)), std::cmp::Reverse(self.count(Severity::Warn)), score)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FleetFilter {
    #[default]
    All,
    Attention,
    Missing,
    Excluded,
}

impl FleetFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Attention, Self::Missing, Self::Excluded];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全体",
            Self::Attention => "要対応・注意",
            Self::Missing => "未観測・失敗",
            Self::Excluded => "運用対象外",
        }
    }

    pub fn matches(self, node: &NodeView) -> bool {
        match self {
            Self::All => true,
            Self::Attention => matches!(node.health, Health::Scored(_)) && node.count(Severity::Critical) + node.count(Severity::Warn) > 0,
            Self::Missing => matches!(node.health, Health::Unobserved | Health::Failed(_)),
            Self::Excluded => matches!(node.health, Health::Excluded(_)),
        }
    }
}

pub struct FleetOverview {
    pub order: Vec<usize>,
    pub node_counts: [usize; 4],
    pub critical: usize,
    pub warn: usize,
}

impl FleetOverview {
    pub fn from_nodes(nodes: &[NodeView]) -> Self {
        let mut order: Vec<_> = (0..nodes.len()).collect();
        order.sort_by_key(|&i| nodes[i].urgency());
        Self {
            order,
            node_counts: FleetFilter::ALL.map(|filter| nodes.iter().filter(|n| filter.matches(n)).count()),
            critical: nodes.iter().map(|n| n.count(Severity::Critical)).sum(),
            warn: nodes.iter().map(|n| n.count(Severity::Warn)).sum(),
        }
    }
}

fn str_of(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

fn finding(v: &Value) -> Finding {
    Finding {
        severity: Severity::parse(v.get("severity").and_then(Value::as_str).unwrap_or("")),
        title: str_of(v.get("title")),
        detail: str_of(v.get("detail")),
        advice: str_of(v.get("advice")),
        action: v.get("action").filter(|a| a.get("type").is_some()).cloned(),
        action_label: str_of(v.get("action").and_then(|a| a.get("label"))),
    }
}

/// `confirm_and_run` / `undo` の結果を一行にする。取り消し・拒否・失敗・成功を取り違えない（取り消しが最優先）
pub fn action_message(node: &str, r: Result<Value, String>) -> String {
    let who = if node.is_empty() { String::new() } else { format!("{node}: ") };
    let one_line = |s: &str| s.lines().next().unwrap_or("").chars().take(200).collect::<String>();
    match r {
        Err(e) => format!("{who}実行できませんでした: {e}"),
        Ok(v) if v.get("cancelled").and_then(Value::as_bool) == Some(true) => format!("{who}取り消しました（何も実行していません）"),
        Ok(v) if v.get("refused").is_some_and(|x| !x.is_null()) => format!("{who}実行しませんでした: {}", str_of(v.get("refused"))),
        Ok(v) if v.get("ok").and_then(Value::as_bool) == Some(true) => {
            let o = str_of(v.get("outcome"));
            format!("{who}{}", if o.is_empty() { "完了しました".to_string() } else { one_line(&o) })
        }
        Ok(v) => format!("{who}失敗しました: {}", one_line(&str_of(v.get("output")))),
    }
}

/// `Engine::config` の機体一覧（台帳）と `Engine::last` の分析結果を、機体ごとの表示値にまとめる。
/// 台帳の順を保ち、まだ分析していない機体も出す。
pub fn build(ledger_nodes: &[Value], last: &[Value]) -> Vec<NodeView> {
    ledger_nodes
        .iter()
        .map(|n| {
            let id = str_of(n.get("id"));
            let r = last.iter().find(|r| r.get("node_id").and_then(Value::as_str) == Some(id.as_str()));
            let state = tune_core::nodes::op_state(n);
            let health = if !state.active {
                Health::Excluded(format!(
                    "{}{}",
                    tune_core::nodes::state_label(&state.state),
                    if state.reason.is_empty() { String::new() } else { format!(": {}", state.reason) }
                ))
            } else {
                match r {
                    None => Health::Unobserved,
                    Some(r) if r.get("ok").and_then(Value::as_bool) != Some(true) => Health::Failed(str_of(r.get("error"))),
                    Some(r) => Health::Scored(r.get("score").and_then(Value::as_u64).map_or(0, |s| s.min(100) as u32)),
                }
            };
            let data = r.filter(|_| matches!(health, Health::Scored(_))).and_then(|r| r.get("data"));
            let findings: Vec<_> = r
                .filter(|_| matches!(health, Health::Scored(_)))
                .and_then(|r| r.get("findings"))
                .and_then(Value::as_array)
                .map(|a| a.iter().map(finding).collect())
                .unwrap_or_default();
            NodeView {
                id,
                os: str_of(n.get("os")),
                shared: n["shared"] == true,
                role: str_of(n.get("role")),
                health,
                at_ms: r.and_then(|r| r.get("at")).and_then(Value::as_i64),
                cpu_busy: data.and_then(|d| d.get("cpu_busy")).and_then(Value::as_f64),
                mem_avail_pct: data.and_then(|d| d.get("memory")).and_then(|m| m.get("available_pct")).and_then(Value::as_f64),
                uptime_h: data.and_then(|d| d.get("host")).and_then(|h| h.get("uptime_h")).and_then(Value::as_f64),
                summary: FindingSummary::new(&findings),
                cache_size: data.filter(|d| d["probe"] == "mac").map(|d| {
                    let row = d["caches"].as_array().and_then(|rows| rows.iter().find(|row| row["path"] == "~/Library/Caches"));
                    let size = match (row.and_then(|r| r["gb"].as_f64()), row.and_then(|r| r["partial_gb"].as_f64())) {
                        (Some(gb), _) => format!("{gb:.2} GiB"),
                        (None, Some(gb)) => format!("部分取得 {:.2} GiB 以上", (gb * 100.0).floor() / 100.0),
                        _ => "未取得".into(),
                    };
                    let meta = &d["cache_measurement"];
                    let source = if meta["reused"] == true { "保存値" } else { "実測" };
                    let when = meta.get("at").or_else(|| r.and_then(|r| r.get("at"))).map(crate::panels::time).unwrap_or_else(|| "時刻不明".into());
                    format!("Library/Caches {size} · {source} {when}")
                }),
                findings,
                score_trend: Vec::new(),
                cpu_trend: Vec::new(),
                mem_trend: Vec::new(),
            }
        })
        .collect()
}

/// 履歴の行（`Store::history`）から 1 つの列を取り出す。値の無い行は飛ばす
pub fn series(rows: &[Value], key: &str) -> Vec<f64> {
    rows.iter().filter_map(|r| r.get(key).and_then(Value::as_f64)).collect()
}

/// 「3 分前」のような相対表示
pub fn ago(now_ms: i64, at_ms: i64) -> String {
    let s = ((now_ms - at_ms) / 1000).max(0);
    match s {
        0..=59 => "たった今".into(),
        60..=3599 => format!("{} 分前", s / 60),
        3600..=86_399 => format!("{} 時間前", s / 3600),
        _ => format!("{} 日前", s / 86_400),
    }
}

pub fn uptime(h: f64) -> String {
    if h >= 48.0 { format!("{:.0} 日", h / 24.0) } else { format!("{h:.0} 時間") }
}

/// ライブ表示で貯める点（直近 3 分 = 1 秒ごとに 180 点）
pub const LIVE_KEEP: usize = 180;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LiveNode {
    /// connecting / live / stopped など（Engine の phase 名）
    pub state: String,
    pub detail: Option<String>,
    pub cpu: Vec<f64>,
    pub mem: Vec<f64>,
    pub latest_cpu: Option<f64>,
    pub latest_mem: Option<f64>,
    pub pressure: Option<String>,
    pub swap_used_gb: Option<f64>,
    pub swap_total_gb: Option<f64>,
    /// GPU 使用率（複数 GPU は最大値）。センサーのない機体では空のまま
    pub gpu: Vec<f64>,
    pub latest_gpu: Option<f64>,
    pub gpu_util_source: Option<&'static str>,
    last_t: Option<i64>,
}

impl LiveNode {
    pub fn phase_detail(&self) -> Option<String> {
        let phase = match self.state.as_str() {
            "connecting" => "接続中…",
            "retrying" => "再接続待ち",
            "stopped" => "停止",
            "" => "開始待ち",
            _ => return None,
        };
        Some(self.detail.as_deref().filter(|s| !s.is_empty()).map_or_else(|| phase.to_owned(), |reason| format!("{phase}　{reason}")))
    }
    pub fn pressure_label(&self) -> &'static str {
        match self.pressure.as_deref() {
            Some("normal") => "正常",
            Some("warn") => "警告",
            Some("critical") => "重大",
            Some("unknown") => "判定不能",
            _ => "欠測",
        }
    }
    pub fn swap_label(&self) -> String {
        let gb = |v: Option<f64>| v.map_or_else(|| "欠測".to_owned(), |n| format!("{n:.2} GB"));
        format!("{} / {}", gb(self.swap_used_gb), gb(self.swap_total_gb))
    }
}

/// `Live` が送るイベント `{ nodes: { id: { state, detail, points: [{t, cpu, mem}] } } }` を貯める。
/// 同じ時刻以前の点は捨て（開始時の全体と差分が重なる）、古い点は LIVE_KEEP を超えたら落とす。
#[derive(Clone, Debug, Default)]
pub struct LiveStore(pub std::collections::HashMap<String, LiveNode>);

impl LiveStore {
    pub fn merge(&mut self, ev: &Value) {
        let Some(nodes) = ev.get("nodes").and_then(Value::as_object) else { return };
        for (id, n) in nodes {
            let s = self.0.entry(id.clone()).or_default();
            if let Some(st) = n.get("state").and_then(Value::as_str) {
                s.state = st.to_string();
            }
            if n.get("detail").is_some() {
                s.detail = n.get("detail").and_then(Value::as_str).map(str::to_string);
            }
            let previous_sample = s.last_t;
            for p in n.get("points").and_then(Value::as_array).into_iter().flatten() {
                let Some(t) = p.get("t").and_then(Value::as_i64) else { continue };
                if s.last_t.is_some_and(|last| t <= last) {
                    continue;
                }
                s.last_t = Some(t);
                s.latest_cpu = p.get("cpu").and_then(Value::as_f64);
                s.latest_mem = p.get("mem").and_then(Value::as_f64);
                s.latest_gpu = p.get("gpu").and_then(Value::as_f64);
                if let Some(cpu) = s.latest_cpu {
                    s.cpu.push(cpu);
                }
                if let Some(mem) = s.latest_mem {
                    s.mem.push(mem);
                }
                if let Some(gpu) = s.latest_gpu {
                    s.gpu.push(gpu);
                }
            }
            if s.last_t != previous_sample {
                // points.gpu is the maximum measured adapter. Use that same adapter's
                // sensor label; a missing sample also clears the previous label.
                s.gpu_util_source = n["gpus"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|g| Some((g["util"].as_f64()?, &g["util_source"])))
                    .max_by(|a, b| a.0.total_cmp(&b.0))
                    .and_then(|(_, source)| match source.as_str()? {
                        "IOKit IOAccelerator Device Utilization %" => Some("IOKit · Device Utilization %"),
                        "macmon gpu_scaled_ratio" => Some("macmon · scaled ratio"),
                        _ => None,
                    })
                    .filter(|_| s.latest_gpu.is_some());
                let mem = &n["mem"];
                s.pressure = mem["pressure"].as_str().map(str::to_owned);
                s.swap_used_gb = mem["swap_used_gb"].as_f64().filter(|v| v.is_finite() && *v >= 0.0);
                s.swap_total_gb = mem["swap_total_gb"].as_f64().filter(|v| v.is_finite() && *v >= 0.0);
            }
            for v in [&mut s.cpu, &mut s.mem, &mut s.gpu] {
                if v.len() > LIVE_KEEP {
                    v.drain(..v.len() - LIVE_KEEP);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn live_gpu_source_matches_highest_reading_and_clears_on_missing() {
        let mut store = LiveStore::default();
        store.merge(&json!({"nodes":{"a":{"points":[{"t":1,"gpu":45}],"gpus":[
            {"util":0,"util_source":"macmon gpu_scaled_ratio"},{"util":45,"util_source":"IOKit IOAccelerator Device Utilization %"}]}}}));
        assert_eq!(store.0["a"].gpu_util_source, Some("IOKit · Device Utilization %"));
        store.merge(&json!({"nodes":{"a":{"points":[{"t":2}]}}}));
        assert_eq!(store.0["a"].gpu_util_source, None);
    }

    #[test]
    fn shared_badge_comes_from_the_ledger_even_without_a_snapshot() {
        let rows = build(&[json!({"id":"team","shared":true}), json!({"id":"personal"})], &[]);
        assert!(rows[0].shared);
        assert!(!rows[1].shared);
    }

    #[test]
    fn partial_cache_display_never_rounds_above_the_observed_subtotal() {
        let nodes = [json!({"id":"mac","os":"macos"})];
        for (subtotal, expected) in [(json!(1.006), "部分取得 1.00 GiB 以上"), (json!(0), "部分取得 0.00 GiB 以上")] {
            let rows = [json!({"node_id":"mac","ok":true,"data":{"probe":"mac","caches":[{"path":"~/Library/Caches","gb":null,"partial_gb":subtotal}]}})];
            assert!(build(&nodes, &rows)[0].cache_size.as_deref().unwrap().contains(expected));
        }
    }

    #[test]
    fn excluded_nodes_do_not_look_unobserved_or_contribute_old_findings() {
        let nodes = vec![json!({"id":"paused","os":"macos","status":"paused","status_reason":"maintenance"})];
        let last = vec![json!({"node_id":"paused","ok":true,"score":100,"findings":[{"severity":"critical","title":"old"}]})];
        let rows = build(&nodes, &last);
        assert_eq!(rows[0].count(Severity::Critical), 0);
        assert!(!matches!(rows[0].health, Health::Scored(_) | Health::Unobserved));
    }

    #[test]
    fn live_missing_metrics_stay_unknown_and_do_not_add_zero_samples() {
        let mut store = LiveStore::default();
        store.merge(&json!({"nodes":{"a":{"points":[{"t":1,"cpu":12,"mem":30},{"t":2,"mem":40}]}}}));
        let a = &store.0["a"];
        assert_eq!(a.cpu, [12.0]);
        assert_eq!(a.mem, [30.0, 40.0]);
        assert_eq!(a.latest_cpu, None);
        assert_eq!(a.latest_mem, Some(40.0));
    }

    #[test]
    fn live_store_ignores_overlap_and_caps_each_available_metric() {
        let mut store = LiveStore::default();
        store.merge(&json!({"nodes":{"a":{"state":"live","points":[{"t":1,"cpu":12}]}}}));
        store.merge(&json!({"nodes":{"a":{"points":[{"t":1,"cpu":99},{"t":2,"cpu":0}]}}}));
        assert_eq!(store.0["a"].cpu, [12.0, 0.0]);
        let points: Vec<_> = (3..303).map(|t| json!({"t":t,"cpu":1})).collect();
        store.merge(&json!({"nodes":{"a":{"points":points}}}));
        assert_eq!(store.0["a"].cpu.len(), LIVE_KEEP);
        assert!(store.0["a"].mem.is_empty());
        assert_eq!(store.0["a"].state, "live");
    }

    #[test]
    fn pressure_only_live_samples_clear_missing_values_and_follow_the_engine_phase() {
        let mut store = LiveStore::default();
        store.merge(&json!({"nodes":{"a":{"state":"running","points":[{"t":1}],"mem":{"pressure":"warn","swap_used_gb":11.12,"swap_total_gb":12}}}}));
        let a = &store.0["a"];
        assert!(a.cpu.is_empty());
        assert!(a.phase_detail().is_none());
        assert_eq!(a.pressure_label(), "警告");
        assert_eq!(a.swap_label(), "11.12 GB / 12.00 GB");
        store.merge(&json!({"nodes":{"a":{"points":[{"t":1}],"mem":{"pressure":"normal"}}}}));
        assert_eq!(store.0["a"].pressure_label(), "警告");
        store.merge(&json!({"nodes":{"a":{"points":[{"t":2}],"mem":{"commit_gb":22,"commit_limit_gb":24}}}}));
        let a = &store.0["a"];
        assert_eq!(a.pressure_label(), "欠測");
        assert_eq!(a.swap_label(), "欠測 / 欠測");
        store.merge(&json!({"nodes":{"a":{"state":"stopped","detail":"終了"}}}));
        assert_eq!(store.0["a"].phase_detail().as_deref(), Some("停止　終了"));
    }

    #[test]
    fn live_gpu_is_kept_only_when_the_sensor_reports_it() {
        let mut store = LiveStore::default();
        store.merge(&json!({"nodes":{"a":{"points":[{"t":1,"cpu":5,"gpu":40},{"t":2,"cpu":6},{"t":3,"cpu":7,"gpu":55}]}}}));
        let a = &store.0["a"];
        assert_eq!(a.gpu, [40.0, 55.0]);
        assert_eq!(a.latest_gpu, Some(55.0));
        store.merge(&json!({"nodes":{"b":{"points":[{"t":1,"cpu":5}]}}}));
        assert!(store.0["b"].gpu.is_empty() && store.0["b"].latest_gpu.is_none());
    }

    fn ledger() -> Vec<Value> {
        vec![json!({"id": "a", "os": "macOS"}), json!({"id": "b", "os": "Windows"}), json!({"id": "c"})]
    }

    #[test]
    fn combines_ledger_and_results_in_ledger_order() {
        let last = vec![
            json!({"node_id": "b", "ok": false, "error": "ssh timeout"}),
            json!({"node_id": "a", "ok": true, "score": 82, "at": 1000,
                   "data": {"cpu_busy": 12.5, "memory": {"available_pct": 40.0}, "host": {"uptime_h": 100.0}},
                   "findings": [{"severity": "warn", "title": "t", "detail": "d", "advice": "x"}, {"severity": "critical", "title": "c"}]}),
        ];
        let v = build(&ledger(), &last);
        assert_eq!(v.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(v[0].health, Health::Scored(82));
        assert_eq!((v[0].count(Severity::Warn), v[0].count(Severity::Critical)), (1, 1));
        assert_eq!(v[0].cpu_busy, Some(12.5));
        assert_eq!(v[0].mem_avail_pct, Some(40.0));
        assert_eq!(v[1].health, Health::Failed("ssh timeout".into()));
        assert_eq!(v[2].health, Health::Unobserved);
    }

    #[test]
    fn score_is_clamped_and_missing_fields_are_empty() {
        let v = build(&[json!({"id": "a"})], &[json!({"node_id": "a", "ok": true, "score": 250})]);
        assert_eq!(v[0].health, Health::Scored(100));
        assert!(v[0].findings.is_empty() && v[0].cpu_busy.is_none());
    }

    #[test]
    fn urgency_puts_critical_first() {
        let observations = [(0, 10), (2, 90), (1, 50)]
            .into_iter()
            .zip(ledger())
            .map(|((count, score), n)| json!({"node_id":n["id"],"ok":true,"score":score,"findings":vec![json!({"severity":"critical"});count]}))
            .collect::<Vec<_>>();
        let nodes = build(&ledger(), &observations);
        let index = FleetOverview::from_nodes(&nodes);
        assert_eq!(index.order, [1, 2, 0]);
        assert_eq!(index.node_counts, [3, 2, 0, 0]);
    }

    #[test]
    fn fleet_filters_show_the_reason_for_every_missing_or_excluded_node() {
        let ledger = [
            json!({"id":"good"}),
            json!({"id":"attention"}),
            json!({"id":"missing"}),
            json!({"id":"failed"}),
            json!({"id":"old","status":"retired","status_reason":"maintenance"}),
        ];
        let old = json!([{"title":"old","severity":"critical"}]);
        let last = [
            json!({"node_id":"good","ok":true,"score":95,"findings":[{"title":"info","severity":"info"}]}),
            json!({"node_id":"attention","ok":true,"score":55,"findings":[
                {"title":"warning","severity":"warn"},{"title":"first critical","severity":"critical"},{"title":"second critical","severity":"critical"}]}),
            json!({"node_id":"failed","ok":false,"error":"unreachable","findings":old,"data":{"cpu_busy":0}}),
            json!({"node_id":"old","ok":true,"score":10,"findings":old}),
        ];
        let nodes = build(&ledger, &last);
        let index = FleetOverview::from_nodes(&nodes);
        assert_eq!(index.node_counts, [5, 1, 2, 1]);
        assert_eq!((index.critical, index.warn), (2, 1));
        assert_eq!(nodes[1].card_summary(), "first critical");
        assert_eq!(nodes[2].card_summary(), "分析結果はまだありません");
        assert_eq!(nodes[3].card_summary(), "unreachable");
        assert!(nodes[3].cpu_busy.is_none());
        assert!(nodes[4].card_summary().contains("maintenance"));
        assert_eq!(FleetOverview::from_nodes(&[]).node_counts, [0; 4]);
    }

    #[test]
    fn saved_card_time_ages_without_reloading_and_failures_keep_their_attempt_time() {
        let ledger = [json!({"id":"node","os":"macos"})];
        let good = build(&ledger, &[json!({"node_id":"node","ok":true,"at":1000})]);
        assert!(good[0].card_time(7_201_000).contains("最終観測"));
        assert!(good[0].card_time(7_201_001).contains("古い観測"));
        let failed = build(&ledger, &[json!({"node_id":"node","ok":false,"at":1000})]);
        assert!(failed[0].card_time(7_201_001).contains("最終失敗"));
        assert!(!failed[0].card_time(7_201_001).contains("観測"));
    }
    #[test]
    fn series_skips_rows_without_the_value() {
        let rows = vec![json!({"score": 80}), json!({"score": null}), json!({"cpu": 3}), json!({"score": 60.5})];
        assert_eq!(series(&rows, "score"), [80.0, 60.5]);
    }

    #[test]
    fn relative_time() {
        assert_eq!(ago(100_000, 99_000), "たった今");
        assert_eq!(ago(1_000_000, 1_000_000 - 180_000), "3 分前");
        assert_eq!(ago(10_000_000, 10_000_000 - 7_200_000), "2 時間前");
        assert_eq!(uptime(100.0), "4 日");
        assert_eq!(uptime(5.0), "5 時間");
    }

    #[test]
    fn findings_carry_actions_only_when_typed() {
        let v = build(
            &[json!({"id": "a"})],
            &[json!({"node_id": "a", "ok": true, "findings": [
                {"severity": "warn", "title": "t", "action": {"type": "kill-process", "label": "止める", "params": {}}},
                {"severity": "warn", "title": "u"},
                {"severity": "warn", "title": "v", "action": {"label": "型なし"}}
            ]})],
        );
        let f = &v[0].findings;
        assert_eq!(f[0].action_label, "止める");
        assert!(f[0].action.is_some() && f[1].action.is_none() && f[2].action.is_none());
    }

    #[test]
    fn action_messages_do_not_confuse_outcomes() {
        assert!(action_message("a", Ok(json!({"cancelled": true}))).contains("取り消しました"));
        assert!(action_message("a", Ok(json!({"refused": "共用機"}))).contains("実行しませんでした: 共用機"));
        assert!(action_message("a", Ok(json!({"ok": true, "outcome": "完了"}))).ends_with("完了"));
        assert!(action_message("a", Ok(json!({"ok": false, "output": "x"}))).contains("失敗しました"));
        assert!(action_message("", Err("e".into())).starts_with("実行できませんでした"));
        assert!(action_message("a", Ok(json!({"ok": true, "cancelled": true}))).contains("取り消しました"), "取り消しが成功より優先される");
    }
}
