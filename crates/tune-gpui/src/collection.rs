//! Explicit collection jobs. Saved-data navigation never starts this worker.
use crate::{
    network,
    panels::{Page, Panel, Row, Tone},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, mpsc};

pub type Progress = Arc<Mutex<Option<Panel>>>;
use tune_core::{engine::Engine, nodes::Node};

pub const PAIR_TITLE: &str = "tune-agent とペアリング";
const MAX_ROWS: usize = 24;
const MAX_DETAIL: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Probe,
    Logs,
    Inventory,
    GpuReading,
    Ai,
    Specs,
    Maintenance,
    Network(bool),
    LinkHello,
    LinkNetwork,
    LinkPair,
}
fn passive_peer_node<'a>(nodes: &'a [Node], key: &str) -> Result<&'a Node, &'static str> {
    let mut matches = nodes.iter().filter(|n| n.get("link_peer_sha256").and_then(Value::as_str) == Some(key));
    let node = matches.next().ok_or("台帳の link_peer_sha256 にこの公開鍵のSHA-256を登録してください")?;
    if matches.next().is_some() {
        return Err("複数の台帳機体に同じ公開鍵が登録されています");
    }
    if node.refusal().is_some() {
        return Err("台帳でこの機体は運用から除外されています");
    }
    if node.get("connectivity") == Some(&Value::Bool(false)) {
        return Err("台帳でこの機体の接続診断が無効です");
    }
    if !node.is_mac() && !node.is_windows() {
        return Err("接続診断はmacOS・Windowsに対応しています");
    }
    Ok(node)
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Probe => "全機分析",
            Self::GpuReading => "GPU の単発計測",
            Self::Logs => "ログ収集",
            Self::Inventory => "道具の棚卸し",
            Self::Ai => "AI取り込み",
            Self::Maintenance => "保守計画の読取",
            Self::Specs => "詳細仕様の収集",
            Self::LinkPair => "tune-agent のペアリング",
            Self::LinkNetwork => "ペア機体の接続設定",
            Self::LinkHello => "tune-agent の応答確認",
            Self::Network(false) => "接続設定の確認",
            Self::Network(true) => "外部到達の診断",
        }
    }
    pub fn for_page(page: Page) -> Option<Self> {
        match page {
            Page::Logs => Some(Self::Logs),
            Page::Tools => Some(Self::Inventory),
            Page::Ai => Some(Self::Ai),
            Page::Specs => Some(Self::Specs),
            _ => None,
        }
    }
}
pub struct Receipt {
    pub hello_at: Option<i64>,
    pub kind: Kind,
    pub maintenance: Option<Panel>,
    pub network: Option<Panel>,
    pub diagnosis_warnings: usize,
    pub complete: usize,
    pub partial: usize,
    pub failed: usize,
    pub skipped: usize,
    pub omitted: usize,
    pub busy: bool,
    pub rows: Vec<Row>,
}
impl Receipt {
    fn from_result(kind: Kind, value: &Value, excluded: Vec<Value>) -> Self {
        let mut out = Self {
            kind,
            hello_at: None,
            maintenance: None,
            network: None,
            diagnosis_warnings: 0,
            complete: 0,
            partial: 0,
            failed: 0,
            skipped: 0,
            omitted: 0,
            busy: value["busy"] == true,
            rows: Vec::new(),
        };
        let mut skipped_ids = std::collections::HashSet::new();
        if problem(&value["error"]) {
            out.add(value, Outcome::Failed, "収集を開始・完了できません");
        } else if !out.busy {
            let key = if kind == Kind::Specs { "nodes" } else { "results" };
            if let Some(rows) = value[key].as_array() {
                for row in rows {
                    let (state, reason) = classify(kind, row);
                    if state == Outcome::Skipped {
                        skipped_ids.insert(row["node_id"].as_str().unwrap_or("").to_owned());
                    }
                    out.add(row, state, &reason);
                }
                if kind == Kind::Probe {
                    // Engine's completed callbacks can omit a panicked task,
                    // while done still counts its fallback result.
                    let missing = value["done"].as_u64().unwrap_or(0).saturating_sub(rows.len() as u64) as usize;
                    let shown = missing.min(MAX_ROWS - out.rows.len());
                    for _ in 0..shown {
                        out.add(&json!({"error":"内部タスクの結果が未報告です"}), Outcome::Failed, "分析の完了件数に対する結果欠落");
                    }
                    out.failed += missing - shown;
                    out.omitted += missing - shown;
                }
            } else {
                out.add(&json!({"error":"収集結果が返されませんでした"}), Outcome::Failed, "結果不明");
            }
        }
        for row in excluded.into_iter().chain(value["skipped"].as_array().into_iter().flatten().cloned()) {
            if skipped_ids.insert(row["node_id"].as_str().unwrap_or("").to_owned()) {
                out.add(&row, Outcome::Skipped, "現在の台帳・収集許可による対象外");
            }
        }
        out
    }
    fn add(&mut self, value: &Value, state: Outcome, reason: &str) {
        match state {
            Outcome::Complete => self.complete += 1,
            Outcome::Partial => self.partial += 1,
            Outcome::Failed => self.failed += 1,
            Outcome::Skipped => self.skipped += 1,
        }
        if self.rows.len() >= MAX_ROWS {
            self.omitted += 1;
            return;
        }
        let (badge, tone) = match state {
            Outcome::Complete => ("成功", Tone::Good),
            Outcome::Partial => ("部分成功・未完了", Tone::Warning),
            Outcome::Failed => ("失敗・結果不明", Tone::Error),
            Outcome::Skipped => ("対象外", Tone::Muted),
        };
        self.rows.push(Row {
            title: bounded(value["node_id"].as_str().unwrap_or("収集全体・未報告の機体"), 128),
            badge: badge.into(),
            tone,
            detail: bounded(&format!("{reason}\n{}", serde_json::to_string_pretty(value).unwrap_or_default()), MAX_DETAIL),
            // 収集の結果の行は元に戻せない（元に戻せるのは実行記録の行だけ）
            agent: None,
            undo: None,
        });
    }
    pub async fn link_pair(dir: &std::path::Path, addr: String, code: tune_link::pair::Code, confirm: tune_core::engine::Confirm) -> Self {
        let mut receipt = Self::from_result(Kind::LinkPair, &json!({"results":[]}), vec![]);
        let endpoint = json!({"node_id":addr});
        if !confirm(PAIR_TITLE.into(), format!("送信先 {addr}。相手機に表示されたコードを使い、双方の機体名と公開鍵をペア登録します。")).await
        {
            receipt.add(&endpoint, Outcome::Skipped, "取り消しました");
            return receipt;
        }
        let name = tune_link::client::console_name(&tune_core::nodes::local_host());
        match tune_link::client::pair(&addr, &code, dir, &name).await {
            Ok(peer) => receipt.add(
                &json!({"node_id":peer.name(),"fingerprint":peer.fingerprint()}),
                Outcome::Complete,
                &format!("ペア登録しました · 指紋 {}", peer.fingerprint()),
            ),
            Err(error) => {
                let reason = match error {
                    tune_link::Error::WrongCode { remaining } => format!("コードが一致しません。あと {remaining} 回"),
                    tune_link::Error::Refused(reason) => reason.to_string(),
                    tune_link::Error::Store(_) => "機体の鍵または台帳を保存できません".into(),
                    tune_link::Error::Timeout => "ペアリングの時間切れです".into(),
                    _ => "指定した相手との接続または認証に失敗しました".into(),
                };
                receipt.add(&endpoint, Outcome::Failed, &reason);
            }
        }
        receipt
    }
    pub async fn link_hello(dir: &std::path::Path, peer: &tune_link::peers::Peer) -> Self {
        let kind = Kind::LinkHello;
        let mut out = Self::from_result(kind, &json!({"results":[]}), vec![]);
        let name = tune_link::client::console_name(&tune_core::nodes::local_host());
        match tune_link::client::hello(peer, dir, &name).await {
            Ok(reading) => {
                out.hello_at = Some(reading.at);
                let reason = format!(
                    "{} · hello RTT {:.2} ms · {} · tune-agent {}",
                    crate::panels::time(&json!(reading.at)),
                    reading.rtt.as_secs_f64() * 1000.,
                    reading.os,
                    reading.version
                );
                out.add(&json!({"node_id":peer.name(),"fingerprint":peer.fingerprint(),"at":reading.at}), Outcome::Complete, &reason);
            }
            Err(error) => {
                let at = tune_link::now_ms();
                out.hello_at = Some(at);
                let reason = match error {
                    tune_link::Error::Timeout => "接続または応答がタイムアウトしました",
                    tune_link::Error::Unpaired => "ペア登録が変わりました。再読込してください",
                    tune_link::Error::Store(_) => "登録済みの鍵・台帳を読み込めません",
                    tune_link::Error::Io(_) => "接続または応答の読み取りに失敗しました",
                    _ => "相手の認証または hello 応答の検証に失敗しました",
                };
                out.add(
                    &json!({"node_id":peer.name(),"fingerprint":peer.fingerprint(),"at":at}),
                    Outcome::Failed,
                    &format!("{} · {reason}", crate::panels::time(&json!(at))),
                );
            }
        }
        out
    }

    pub async fn link_network(engine: &Engine, peer: &tune_link::peers::Peer) -> Self {
        Self::link_network_in(engine, peer, &tune_link::console_dir(engine.data_dir())).await
    }

    async fn link_network_in(engine: &Engine, peer: &tune_link::peers::Peer, dir: &std::path::Path) -> Self {
        let kind = Kind::LinkNetwork;
        let reading = async {
            let registered = tune_link::peers::PeerStore::new(dir).list().map_err(|_| "ペア登録を読み込めません")?;
            if peer.role != tune_link::peers::Role::Agent || !registered.contains(peer) {
                return Err("登録が変わりました。機体を選び直してください");
            }
            let key = peer.verified().map_err(|_| "相手の署名を確認できません")?.identity_sha256();
            let cfg = tune_core::nodes::load_config(engine.config_path()).map_err(|_| "機体台帳を読み込めません")?;
            let node = passive_peer_node(&cfg.nodes, &key)?;
            let name = tune_link::client::console_name(&tune_core::nodes::local_host());
            let began = std::time::Instant::now();
            let report = tune_link::client::call(peer, dir, &name, tune_link::proto::op::NETWORK_PASSIVE, json!({}), std::time::Duration::from_secs(30))
                .await
                .map_err(|e| match e {
                    tune_link::Error::Protocol(reason) if reason == "知らない操作" || reason == "このOSは受動確認に未対応です" => {
                        "相手の tune-agent またはOSが受動確認に未対応です"
                    }
                    tune_link::Error::Protocol(reason) if reason == "別の診断が実行中です" => "相手で別の診断が実行中です",
                    tune_link::Error::Timeout => "応答がタイムアウトしました",
                    _ => "ペア機体の接続・認証または応答に失敗しました",
                })?;
            let data = tune_core::network::sanitize(&report, node, false).ok_or("受動確認の形式または台帳のOSが一致しません")?;
            Ok(json!({"node_id":node.id,"ok":true,"at":tune_link::now_ms(),"wall_s":began.elapsed().as_secs_f64(),"implementation":"rust","data":data}))
        }
        .await;
        match reading {
            Ok(row) => {
                let mut receipt = Self::network_result(&[row], false, 1);
                receipt.kind = kind;
                receipt.network = None;
                receipt
            }
            Err(reason) => {
                let mut receipt = Self::from_result(kind, &json!({"results":[]}), vec![]);
                receipt.add(&json!({"node_id":peer.name()}), Outcome::Failed, reason);
                receipt
            }
        }
    }

    fn network_result(rows: &[Value], active: bool, total: usize) -> Self {
        let mut result = Self {
            kind: Kind::Network(active),
            hello_at: None,
            maintenance: None,
            network: Some(network::panel(rows, active, total, false)),
            diagnosis_warnings: 0,
            complete: 0,
            partial: 0,
            failed: 0,
            skipped: 0,
            omitted: rows.len().saturating_sub(MAX_ROWS),
            busy: false,
            rows: vec![],
        };
        for value in rows {
            if value["skipped"] == true {
                result.skipped += 1;
            } else if value["ok"] == true {
                result.complete += 1;
            } else {
                result.failed += 1;
            }
            result.diagnosis_warnings += usize::from(network::warnings(value));
            if result.rows.len() < MAX_ROWS {
                result.rows.push(network::row(value, active));
            }
        }
        result
    }
    pub fn summary(&self) -> String {
        if let Some(at) = self.hello_at {
            return format!("{} · 最終試行 {}", self.kind.label(), crate::model::ago(tune_link::now_ms(), at));
        }
        if matches!(self.kind, Kind::Network(_) | Kind::LinkNetwork) {
            return format!(
                "{}: report取得成功 {} · 取得失敗 {} · 対象外 {} · 診断の注意・欠測 {}（成功の内数） · 表示省略 {}",
                self.kind.label(),
                self.complete,
                self.failed,
                self.skipped,
                self.diagnosis_warnings,
                self.omitted
            );
        }
        if self.busy {
            return format!("{}: 別の収集が実行中のため開始されませんでした", self.kind.label());
        }
        format!(
            "{}: 成功 {} · 部分 {} · 失敗 {} · 対象外 {} · 表示省略 {}",
            self.kind.label(),
            self.complete,
            self.partial,
            self.failed,
            self.skipped,
            self.omitted
        )
    }
    pub fn copy_text(&self) -> String {
        std::iter::once(self.summary()).chain(self.rows.iter().map(|r| format!("{} · {}\n{}", r.title, r.badge, r.detail))).collect::<Vec<_>>().join("\n\n")
    }
    pub fn error(kind: Kind, error: &str) -> Self {
        if let Kind::Network(active) = kind {
            return Self::network_result(&[json!({"ok":false,"error":"request_failed"})], active, 1);
        }
        Self::from_result(kind, &json!({"error":error}), vec![])
    }
}
#[derive(Default)]
pub struct Job {
    pub running: Option<Kind>,
    pub result: Option<Receipt>,
    pub network: Option<Panel>,
    pub maintenance_target: Option<String>,
    pub maintenance: std::collections::HashMap<String, Result<Panel, String>>,
    pub progress: Progress,
    receiver: Option<mpsc::Receiver<Receipt>>,
}
impl Job {
    pub fn restore_network(&self, page: Page, loaded: Option<Result<Panel, String>>) -> Option<Result<Panel, String>> {
        if page == Page::Network { self.network.clone().map(Ok).or(loaded) } else { loaded }
    }

    pub fn begin(&mut self, kind: Kind) -> Option<mpsc::Sender<Receipt>> {
        if self.running.is_some() {
            return None;
        }
        let (sender, receiver) = mpsc::channel();
        self.progress.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        self.receiver = Some(receiver);
        self.running = Some(kind);
        Some(sender)
    }
    pub fn poll(&mut self) -> bool {
        let changed = if let Some(panel) = self.progress.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            self.network = Some(panel);
            true
        } else {
            false
        };
        let Some(receiver) = &self.receiver else {
            return changed;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return changed,
            Err(mpsc::TryRecvError::Disconnected) => Receipt::error(self.running.unwrap_or(Kind::Probe), "収集タスクが停止しました"),
        };
        if let Some(panel) = &result.network {
            self.network = Some(panel.clone());
        }
        if let Some(id) = self.maintenance_target.take() {
            self.maintenance.insert(id, result.maintenance.clone().ok_or_else(|| result.copy_text()));
        }
        self.result = Some(result);
        self.running = None;
        self.receiver = None;
        true
    }
}

#[derive(PartialEq)]
enum Outcome {
    Complete,
    Partial,
    Failed,
    Skipped,
}
fn bounded(text: &str, limit: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() { format!("{prefix}\n（以降省略）") } else { prefix }
}
fn problem(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(v) => v.as_f64().is_some_and(|n| n != 0.),
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    }
}
/// The privacy-filtered probe contains nested per-provider diagnostics. Do not
/// infer success from its top-level ok alone, or expose a raw database snapshot.
fn diagnostics(value: &Value, depth: usize, issues: &mut Vec<String>) {
    if depth > 8 || issues.len() >= 16 {
        return;
    }
    match value {
        Value::Object(fields) => {
            for key in ["error", "errors"] {
                if problem(&value[key]) {
                    issues.push(format!("{key}: {}", bounded(&value[key].to_string(), 180)));
                }
            }
            for (key, item) in fields {
                if ["error", "errors"].contains(&key.as_str()) {
                    continue;
                }
                if (key == "status" && matches!(item.as_str(), Some("partial" | "error" | "failed")))
                    || (key.ends_with("availability") && matches!(item.as_str(), Some("partial" | "unavailable" | "missing")))
                {
                    issues.push(format!("{key}: {item}"));
                }
                diagnostics(item, depth + 1, issues);
            }
        }
        Value::Array(items) => {
            for item in items {
                diagnostics(item, depth + 1, issues);
            }
        }
        _ => {}
    }
}
fn classify(kind: Kind, row: &Value) -> (Outcome, String) {
    if !row.is_object() {
        return (Outcome::Failed, "収集タスクの結果がありません".into());
    }
    if row["skipped"] == true {
        return (Outcome::Skipped, "収集せず対象外".into());
    }
    if problem(&row["error"]) {
        return (Outcome::Failed, bounded(&row["error"].to_string(), 400));
    }
    if kind == Kind::Logs {
        let Some(sources) = row["sources"].as_object().filter(|s| !s.is_empty()) else {
            return (Outcome::Failed, "収集元の結果がありません".into());
        };
        let errors: Vec<_> =
            sources.iter().filter(|(_, v)| problem(&v["error"])).map(|(name, v)| format!("{name}: {}", bounded(&v["error"].to_string(), 180))).collect();
        if !errors.is_empty() {
            return (if errors.len() == sources.len() { Outcome::Failed } else { Outcome::Partial }, bounded(&errors.join(" / "), 500));
        }
        return (Outcome::Complete, "収集元の取り込み成功（0件や未検出のnoteは詳細参照）".into());
    }
    if kind == Kind::Specs {
        if row["last_attempt"]["ok"] != true {
            return (Outcome::Failed, format!("今回の仕様収集は失敗・未報告。前回成功とは別です: {}", bounded(&row["last_attempt"].to_string(), 400)));
        }
        if row["report"]["ok"] != true {
            return (Outcome::Failed, "今回の有効な仕様reportがありません".into());
        }
        let partial =
            row["report"]["sections"].as_object().is_some_and(|s| s.values().any(|v| !matches!(v["status"].as_str(), Some("ok" | "empty" | "unsupported"))));
        return (
            if partial { Outcome::Partial } else { Outcome::Complete },
            "詳細仕様の今回の試行。非対応・正常な空結果は失敗に数えません。取得元と欠測は詳細参照".into(),
        );
    }
    if row["ok"] != true {
        return (Outcome::Failed, "成功を確認できません".into());
    }
    if kind == Kind::GpuReading {
        let Some(cards) = row["gpus"].as_array().filter(|cards| !cards.is_empty()) else {
            return (Outcome::Failed, "GPU 計測値がありません".into());
        };
        let mut partial = false;
        let mut labels = Vec::new();
        for card in cards {
            let mut measured = |key: &str, unit: &str| {
                card[key].as_u64().map(|v| format!("{v}{unit}")).unwrap_or_else(|| {
                    partial = true;
                    "未取得".into()
                })
            };
            labels.push(format!(
                "GPU {} · 使用率 {} · 温度 {} · 電力 {}",
                card["index"],
                measured("util_pct", "%"),
                measured("temp_c", "℃"),
                measured("power_w", " W")
            ));
        }
        return (if partial { Outcome::Partial } else { Outcome::Complete }, format!("{} · {}", crate::panels::time(&row["at"]), labels.join(" / ")));
    }
    let mut issues = Vec::new();
    match kind {
        Kind::Probe => {
            if row["diagnostics_unavailable"] == true {
                issues.push(format!(
                    "今回の保存済み詳細と照合できません: {}",
                    row["diagnostics_error"].as_str().unwrap_or("実行ID・時刻に一致する結果がありません")
                ));
            }
            diagnostics(&row["data"], 0, &mut issues);
        }
        Kind::Maintenance => {
            if row["data"]["inventory_status"] != "ok" {
                issues.push("機器情報に欠測があります".into());
            }
            if row["data"]["capabilities"]["secure_boot_read"]["support"] != "observed" {
                issues.push("Secure Bootの状態は未確認です".into());
            }
        }
        Kind::Inventory => {
            for key in ["skipped", "failedSources", "errors"] {
                if problem(&row[key]) {
                    issues.push(format!("{key}: {}", bounded(&row[key].to_string(), 300)));
                }
            }
        }
        Kind::Ai => {
            for key in ["truncated", "errors", "rejected"] {
                if problem(&row[key]) {
                    issues.push(format!("{key}: {}", bounded(&row[key].to_string(), 200)));
                }
            }
            if matches!(row["limits"].as_str(), Some("error" | "no_python")) {
                issues.push(format!("残り枠の取得失敗: {}", row["limits"]));
            }
        }
        _ => {}
    }
    (
        if issues.is_empty() { Outcome::Complete } else { Outcome::Partial },
        if issues.is_empty() { "今回の収集・保存が成功しました".into() } else { bounded(&issues.join(" / "), 600) },
    )
}

fn select(kind: Kind, nodes: &[Node], ids: Option<&[String]>) -> Result<(Vec<Node>, Vec<Value>), String> {
    if ids.is_some_and(|ids| ids.iter().any(|id| !nodes.iter().any(|n| &n.id == id))) {
        return Err("未知の機体です".into());
    }
    let mut targets = Vec::new();
    let mut excluded = Vec::new();
    for node in nodes.iter().filter(|n| ids.is_none_or(|ids| ids.is_empty() || ids.contains(&n.id))) {
        let reason = node.refusal().or_else(|| match kind {
            Kind::Ai if !tune_core::ai_sessions::enabled(node) => Some("現在の台帳でAI取り込みが許可されていません（共用機は明示opt-inが必要）".into()),
            Kind::Network(_) => tune_core::network::select(std::slice::from_ref(node), std::slice::from_ref(&node.id)).err(),
            Kind::Specs => tune_core::specs::select(std::slice::from_ref(node), std::slice::from_ref(&node.id)).err(),
            _ => None,
        });
        if let Some(reason) = reason {
            excluded.push(json!({"node_id":node.id,"reason":reason}));
        } else {
            targets.push(node.clone());
        }
    }
    Ok((targets, excluded))
}

/// Called on the job's background thread, never from navigation or rendering.
pub async fn run(engine: Arc<Engine>, kind: Kind, ids: Option<Vec<String>>, progress: Progress) -> Receipt {
    if matches!(kind, Kind::LinkHello | Kind::LinkPair | Kind::LinkNetwork) {
        return Receipt::error(kind, "ペア済みの機体を1台選択してください");
    }
    let cfg = engine.reload_config();
    if let Some(error) = engine.config_error() {
        return Receipt::error(kind, &error);
    }
    if kind == Kind::GpuReading && ids.as_ref().map(Vec::len) != Some(1) {
        return Receipt::error(kind, "GPU の単発計測は1台のみ選択できます");
    }
    if kind == Kind::Maintenance {
        let Some([id]) = ids.as_deref() else {
            return Receipt::error(kind, "読み取る機体を1台指定してください");
        };
        let selected = match tune_core::capabilities::select(&cfg.nodes, std::slice::from_ref(id)) {
            Ok(selected) if selected.len() == 1 => selected,
            Ok(_) => return Receipt::error(kind, "機体IDが台帳内で重複しています。対象を1台に特定できません"),
            Err(error) => return Receipt::error(kind, &error),
        };
        return match tune_core::capabilities::check(&selected).await {
            Ok(evidence) => {
                let mut receipt = Receipt::from_result(kind, &json!({"results":evidence["nodes"]}), vec![]);
                receipt.maintenance = Some(crate::maintenance::panel(&tune_core::capabilities::maintenance_plan(&evidence)));
                receipt
            }
            Err(error) => Receipt::error(kind, &error),
        };
    }
    let (targets, excluded) = match select(kind, &cfg.nodes, ids.as_deref()) {
        Ok(v) => v,
        Err(error) => return Receipt::error(kind, &error),
    };
    if let Kind::Network(active) = kind {
        let ids = targets.iter().map(|n| n.id.clone()).chain(excluded.iter().filter_map(|v| v["node_id"].as_str().map(str::to_owned))).collect();
        return run_network(ids, active, progress, move |id, active| {
            let engine = engine.clone();
            let skipped = excluded.iter().any(|v| v["node_id"] == id);
            async move {
                if skipped {
                    return Ok(json!({"nodes":[{"node_id":id,"ok":false,"skipped":true,"error":"policy_refused"}]}));
                }
                // The core API reads the ledger again immediately before every
                // node; one error never suppresses the remaining targets.
                engine.network_check(&[id], active).await
            }
        })
        .await;
    }
    if targets.is_empty() {
        return Receipt::from_result(kind, &json!({if kind == Kind::Specs { "nodes" } else { "results" }: []}), excluded);
    }
    let mut value = match kind {
        Kind::LinkHello | Kind::LinkPair | Kind::LinkNetwork => unreachable!("hello requires a selected peer"),
        Kind::Maintenance | Kind::Network(_) => unreachable!("network jobs return through the sequential worker"),
        Kind::GpuReading => {
            let node = &targets[0];
            let row = tune_core::gpu_reading::read(node).await.unwrap_or_else(|error| json!({"node_id":node.id,"error":error}));
            json!({"results":[row]})
        }
        Kind::Probe => engine.run_probe(ids, false).await,
        Kind::Logs => engine.sync_logs(targets.clone()).await,
        Kind::Inventory => engine.run_inventory(ids).await,
        Kind::Ai => engine.ai_sync(ids).await,
        Kind::Specs => match engine.specs_refresh(targets.iter().map(|n| n.id.clone()).collect()).await {
            Ok(value) => value,
            Err(error) => return Receipt::error(kind, &error),
        },
    };
    if kind == Kind::Probe
        && let Some(results) = value["results"].as_array_mut()
    {
        // Exact attempt matching prevents an old successful snapshot from hiding
        // a new failed/partial run. Engine.last applies current privacy policy.
        let saved = engine.last();
        for result in results.iter_mut().filter(|r| r["ok"] == true) {
            if let Some(current) = saved.as_ref().ok().and_then(|rows| rows.iter().find(|r| r["node_id"] == result["node_id"] && r["at"] == result["at"])) {
                result["data"] = current["data"].clone();
            } else {
                result["diagnostics_unavailable"] = json!(true);
                if let Err(error) = &saved {
                    result["diagnostics_error"] = json!(bounded(error, 400));
                }
            }
        }
    }
    if kind == Kind::Specs
        && let Some(rows) = value["nodes"].as_array_mut()
    {
        rows.retain(|row| targets.iter().any(|node| row["node_id"] == node.id));
    }
    Receipt::from_result(kind, &value, excluded)
}

pub(crate) async fn run_network<F, Fut>(ids: Vec<String>, active: bool, progress: Progress, mut check: F) -> Receipt
where
    F: FnMut(String, bool) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    let total = ids.len();
    let mut rows = Vec::new();
    for id in ids {
        let value = match check(id.clone(), active).await {
            Ok(value) => value["nodes"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["node_id"] == id))
                .cloned()
                .unwrap_or_else(|| json!({"node_id":id,"ok":false,"error":"invalid_report"})),
            Err(_) => json!({"node_id":id,"at":tune_core::db::now_ms(),"ok":false,"error":"request_failed"}),
        };
        rows.push(value);
        // A single replaceable slot bounds pending UI work even for slow frames.
        *progress.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(network::panel(&rows, active, total, true));
    }
    Receipt::network_result(&rows, active, total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tune_core::engine::NoHost;

    #[tokio::test]
    async fn manual_pair_waits_for_confirmation_and_only_registers_the_approved_peer_in_this_profile() {
        use std::time::{Duration, Instant};
        use tokio::net::TcpListener;
        use tune_link::{
            frame::Framed,
            keys::DeviceKeys,
            pair::{self, Code, PairWindow},
            peers::{Peer, PeerStore, Role},
        };

        let root = std::env::temp_dir().join(format!("gpui-pair-{}-{}", std::process::id(), tune_link::now_ms()));
        let console = root.join("preview").join("link");
        let other = root.join("other").join("link");
        let agent_dir = root.join("agent");
        let keys = DeviceKeys::generate().unwrap();
        let fingerprint = keys.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut window = PairWindow::new(Code::generate().unwrap(), Instant::now());

        for approve in [false, true] {
            let gate = crate::gate::Gate::new(|| {});
            let confirm = gate.confirm();
            let code = Code::parse(&window.code().grouped()).unwrap();
            let active_dir = console.clone();
            let endpoint = addr.clone();
            let request = tokio::spawn(async move { Receipt::link_pair(&active_dir, endpoint, code, confirm).await });
            tokio::time::timeout(Duration::from_secs(2), async {
                while gate.pending().is_none() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let shown = gate.pending().unwrap();
            assert!(shown.detail.contains(&addr));
            assert!(!shown.detail.contains(window.code().grouped().as_str()));
            assert!(!console.exists());
            assert!(tokio::time::timeout(Duration::from_millis(20), listener.accept()).await.is_err());
            gate.answer(approve);
            if approve {
                let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
                pair::respond(&mut Framed::new(socket), &mut window, &keys, "fixture-agent", 47231, |_, card| {
                    PeerStore::new(&agent_dir).add(Peer { role: Role::Console, card: card.clone(), paired_at: tune_link::now_ms(), addr: None })
                })
                .await
                .unwrap();
            }
            let receipt = request.await.unwrap();
            assert_eq!((receipt.complete, receipt.skipped), (usize::from(approve), usize::from(!approve)));
            assert!(!receipt.copy_text().contains(window.code().grouped().as_str()));
            if approve {
                assert!(receipt.copy_text().contains(&fingerprint));
            }
            assert_eq!(PeerStore::new(&console).list().unwrap().len(), usize::from(approve));
            assert_eq!(PeerStore::new(&agent_dir).list().unwrap().len(), usize::from(approve));
            assert!(!other.exists());
        }
        drop(listener);
        let failed = Receipt::link_pair(&console, addr, Code::generate().unwrap(), Box::new(|_, _| Box::pin(async { true }))).await;
        assert_eq!(failed.failed, 1);
        assert_eq!(PeerStore::new(&console).list().unwrap().len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_shot_gpu_receipt_shows_each_counter_and_missing_values() {
        let r = Receipt::from_result(
            Kind::GpuReading,
            &json!({"results":[{"node_id":"fixture","ok":true,"at":86400000,"gpus":[{"index":0,"util_pct":0,"temp_c":null,"power_w":18}]}]}),
            vec![],
        );
        assert_eq!((r.complete, r.partial), (0, 1));
        let label = r.rows[0].detail.lines().next().unwrap();
        assert!(label.contains("使用率 0%") && label.contains("温度 未取得") && label.contains("電力 18 W"));
    }

    #[test]
    fn source_errors_and_null_slots_are_not_complete_log_results() {
        let r = Receipt::from_result(
            Kind::Logs,
            &json!({"results":[
                {"node_id":"empty","sources":{"kernel":{"fetched":0,"inserted":0}}},
                {"node_id":"partial","sources":{"kernel":{"inserted":2},"auth":{"error":"no-permission"}}},
                {"node_id":"failed","error":"synthetic failed","sources":{}},
                null,
                {"node_id":"paused","skipped":true,"reason":"paused","sources":{}}
            ]}),
            vec![],
        );
        assert_eq!((r.complete, r.partial, r.failed, r.skipped), (1, 1, 2, 1));
        assert!(r.copy_text().contains("no-permission"));
    }
    #[test]
    fn inventory_failed_sources_and_ai_limits_failures_stay_partial() {
        let inventory = Receipt::from_result(
            Kind::Inventory,
            &json!({"results":[{"node_id":"example","ok":true,"total":4,"skipped":["brew"],"errors":["synthetic provider failure"]}]}),
            vec![],
        );
        assert_eq!((inventory.complete, inventory.partial, inventory.failed), (0, 1, 0));
        let ai = Receipt::from_result(
            Kind::Ai,
            &json!({"results":[
                {"node_id":"truncated","ok":true,"sessions":3,"truncated":true,"errors":1,"rejected":1,"limits":null},
                {"node_id":"limits-failed","ok":true,"sessions":0,"errors":0,"limits":"error"},
                {"node_id":"empty","ok":true,"sessions":0,"errors":0,"limits":"empty"}, null
            ]}),
            vec![],
        );
        assert_eq!((ai.complete, ai.partial, ai.failed), (1, 2, 1));
    }
    #[test]
    fn previous_spec_success_cannot_hide_the_latest_failed_attempt() {
        let r = Receipt::from_result(
            Kind::Specs,
            &json!({"nodes":[
                {"node_id":"old","report":{"ok":true,"at":1},"last_attempt":{"ok":false,"at":2,"error":"synthetic timeout"}},
                {"node_id":"partial","report":{"ok":true,"sections":{"cpu":{"status":"partial","components":[{}]}}},"last_attempt":{"ok":true}},
                {"node_id":"missing","report":null,"last_attempt":null}
            ]}),
            vec![],
        );
        assert_eq!((r.complete, r.partial, r.failed), (0, 1, 2));
        assert!(r.copy_text().contains("synthetic timeout"));
    }
    #[test]
    fn uncollected_spec_sections_remain_missing_in_the_collection_result() {
        let r = Receipt::from_result(
            Kind::Specs,
            &json!({"nodes":[
                {"node_id":"example","report":{"ok":true,"sections":{"cpu":{"status":"ok"},"firmware":{"status":"not_collected"}}},"last_attempt":{"ok":true}},
                {"node_id":"unsupported-empty","report":{"ok":true,"sections":{"cpu":{"status":"ok"},"firmware":{"status":"unsupported"},"battery":{"status":"empty"}}},"last_attempt":{"ok":true}}
            ]}),
            vec![],
        );
        assert_eq!((r.complete, r.partial, r.failed), (1, 1, 0));
    }
    #[test]
    fn probe_source_failure_and_incomplete_diagnostics_do_not_count_as_complete() {
        let r = Receipt::from_result(
            Kind::Probe,
            &json!({"results":[
                {"node_id":"partial","ok":true,"data":{"netsec":{"errors":{"listen":"synthetic denied"}}}},
                {"node_id":"cpu-missing","ok":true,"data":{"cpu_busy":null,"cpu_busy_availability":"unavailable"}},
                {"node_id":"no-detail","ok":true,"diagnostics_unavailable":true},
                {"node_id":"complete","ok":true,"data":{"netsec":{"errors":{}}}}
            ]}),
            vec![],
        );
        assert_eq!((r.complete, r.partial, r.failed), (1, 3, 0));
    }
    #[test]
    fn completed_probe_count_does_not_hide_missing_internal_task_results() {
        let r = Receipt::from_result(Kind::Probe, &json!({"done":2,"results":[{"node_id":"reported","ok":true,"data":{}}]}), vec![]);
        assert_eq!((r.complete, r.failed), (1, 1));
        assert!(r.copy_text().contains("未報告"));
        let bounded = Receipt::from_result(Kind::Probe, &json!({"done":1000,"results":[]}), vec![]);
        assert_eq!((bounded.failed, bounded.rows.len(), bounded.omitted), (1000, 24, 976));
    }
    #[test]
    fn result_rows_and_copy_are_bounded_without_hiding_failure_counts() {
        let rows: Vec<_> = (0..100).map(|i| json!({"node_id":format!("example-{i}"),"ok":false,"error":"日".repeat(20_000)})).collect();
        let r = Receipt::from_result(Kind::Probe, &json!({"results":rows}), vec![]);
        assert_eq!((r.failed, r.rows.len(), r.omitted), (100, 24, 76));
        assert!(r.copy_text().len() < 256_000);
        assert!(r.copy_text().contains("省略"));
    }
    #[test]
    fn one_job_rejects_double_click_and_retains_the_previous_receipt() {
        let mut job = Job::default();
        let first = job.begin(Kind::Logs).expect("first click starts");
        assert!(job.begin(Kind::Ai).is_none());
        first.send(Receipt::from_result(Kind::Logs, &json!({"results":[{"node_id":"example","error":"synthetic failure"}]}), vec![])).ok().unwrap();
        assert!(job.poll());
        assert_eq!(job.running, None);
        assert_eq!(job.result.as_ref().unwrap().failed, 1);
        let next = job.begin(Kind::Inventory).expect("next explicit click starts");
        assert_eq!(job.result.as_ref().unwrap().kind, Kind::Logs);
        drop(next);
        assert!(job.poll());
        assert_eq!(job.running, None);
        assert_eq!(job.result.as_ref().unwrap().failed, 1);
    }
    fn node(value: Value) -> Node {
        Node::from_value(&value, "synthetic-host")
    }
    #[tokio::test]
    async fn passive_binding_reads_only_the_selected_registered_peer() {
        use std::time::Duration;
        use tokio::net::TcpListener;
        use tune_link::{
            channel,
            frame::Framed,
            keys::DeviceKeys,
            peers::{Peer, PeerStore, Role},
            proto::{Response, op},
        };

        let fixture = Fixture(std::env::temp_dir().join(format!("tune-passive-peer-{}-{}", std::process::id(), tune_link::now_ms())));
        std::fs::create_dir_all(&fixture.0).unwrap();
        let config = fixture.0.join("nodes.json");
        let data = fixture.0.join("profile");
        let dir = data.join("link");
        let (console, _) = DeviceKeys::load_or_create(&dir).unwrap();
        let console_identity = console.card("console").verify().unwrap();
        let agent = DeviceKeys::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Peer { role: Role::Agent, card: agent.card("agent"), paired_at: 1, addr: Some(listener.local_addr().unwrap().to_string()) };
        let store = PeerStore::new(&dir);
        store.add(peer.clone()).unwrap();
        let key = peer.verified().unwrap().identity_sha256();
        let mut ledger = json!({"nodes":[{"id":"desk","alias":"unrelated-alias","os":"macos","link_peer_sha256":key,"connectivity":false}]});
        std::fs::write(&config, ledger.to_string()).unwrap();
        let engine = Engine::open(config.clone(), data, Arc::new(NoHost)).unwrap();
        assert_eq!(Receipt::link_network_in(&engine, &peer, &dir).await.failed, 1);
        assert!(tokio::time::timeout(Duration::from_millis(40), listener.accept()).await.is_err());
        ledger["nodes"][0]["connectivity"] = json!(true);
        std::fs::write(&config, ledger.to_string()).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut link =
                channel::accept(Framed::new(stream), &agent, "agent", |k| (*k == console_identity.static_key).then_some(console_identity)).await.unwrap();
            let req = link.next_request().await.unwrap();
            assert_eq!(req.op, op::NETWORK_PASSIVE);
            assert_eq!(req.args, json!({}));
            let result = json!({"schema":"katala_network_check.v1","platform":"darwin","active_probes":false,"default_route_present":true,"unexpected":"private-fixture"});
            link.reply(&Response::ok(req.id, result)).await.unwrap();
        });
        let receipt = Receipt::link_network_in(&engine, &peer, &dir).await;
        server.await.unwrap();
        assert_eq!((receipt.complete, receipt.failed, receipt.diagnosis_warnings), (1, 0, 1));
        let text = receipt.copy_text();
        for expected in ["desk", "Rust", "未取得", "HTTPS未実行"] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(!text.contains("private-fixture"));
        store.remove(&peer.fingerprint()).unwrap();
        assert!(Receipt::link_network_in(&engine, &peer, &dir).await.copy_text().contains("選び直して"));
    }
    #[test]
    fn passive_binding_requires_one_enabled_matching_identity() {
        let key = "ab".repeat(32);
        let base = json!({"id":"ledger-name","alias":"ssh-alias","os":"macos","link_peer_sha256":key});
        assert_eq!(passive_peer_node(&[node(base.clone())], &key).unwrap().id, "ledger-name");
        assert!(passive_peer_node(&[node(base.clone())], "other").is_err());
        for (field, value) in [("status", json!("paused")), ("connectivity", json!(false)), ("os", json!("linux"))] {
            let mut denied = base.clone();
            denied[field] = value;
            assert!(passive_peer_node(&[node(denied.clone())], &key).is_err());
            assert!(passive_peer_node(&[node(base.clone()), node(denied)], &key).is_err());
        }
    }
    #[test]
    fn current_policy_excludes_paused_and_non_opted_in_shared_nodes() {
        let nodes = vec![
            node(json!({"id":"paused","os":"macos","status":"paused"})),
            node(json!({"id":"shared","alias":"synthetic","os":"macos","shared":true})),
            node(json!({"id":"opted-in","alias":"synthetic","os":"macos","shared":true,"ai_sessions":true,"specs":true})),
        ];
        let (ai, skipped) = select(Kind::Ai, &nodes, None).unwrap();
        assert_eq!(ai.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["opted-in"]);
        assert_eq!(skipped.len(), 2);
        let (specs, _) = select(Kind::Specs, &nodes, None).unwrap();
        assert_eq!(specs.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["opted-in"]);
        assert!(select(Kind::Logs, &nodes, Some(&["unknown".into()])).is_err());
    }
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[tokio::test]
    async fn worker_reloads_and_refuses_invalid_or_unknown_config_without_attempt_markers() {
        let f = Fixture(std::env::temp_dir().join(format!("tune-ui-collection-{}-{}", std::process::id(), tune_core::db::now_ms())));
        std::fs::create_dir_all(&f.0).unwrap();
        let config = f.0.join("nodes.json");
        std::fs::write(&config, json!({"nodes":[{"id":"paused","os":"macos","status":"paused"}]}).to_string()).unwrap();
        let engine = Engine::open(config.clone(), f.0.join("data"), Arc::new(NoHost)).unwrap();
        let unknown = run(engine.clone(), Kind::Logs, Some(vec!["unknown".into()]), Progress::default()).await;
        assert_eq!(unknown.failed, 1);
        for kind in [Kind::Probe, Kind::Logs, Kind::Inventory, Kind::Ai, Kind::Specs] {
            let r = run(engine.clone(), kind, None, Progress::default()).await;
            assert_eq!((r.complete, r.failed, r.skipped), (0, 0, 1), "excluded nodes must not start {kind:?}");
        }
        std::fs::write(&config, "{broken synthetic ledger").unwrap();
        for kind in [Kind::Probe, Kind::Logs, Kind::Inventory, Kind::Ai, Kind::Specs] {
            let r = run(engine.clone(), kind, None, Progress::default()).await;
            assert_eq!(r.failed, 1, "must fail closed for {kind:?}");
            assert_eq!(r.complete, 0);
        }
        for marker in ["lastProbeAt", "lastLogsAt", "lastInventoryAt", "lastAiAt"] {
            assert_eq!(engine.with_db(|d| d.get_meta(marker)).unwrap(), None);
        }
    }
    #[tokio::test]
    async fn maintenance_requires_exactly_one_currently_permitted_node() {
        let f = Fixture(std::env::temp_dir().join(format!("tune-ui-maintenance-{}-{}", std::process::id(), tune_core::db::now_ms())));
        std::fs::create_dir_all(&f.0).unwrap();
        let config = f.0.join("nodes.json");
        std::fs::write(&config, json!({"nodes":[{"id":"fixture","os":"macos","alias":"fixture.invalid"}]}).to_string()).unwrap();
        let engine = Engine::open(config.clone(), f.0.join("data"), Arc::new(NoHost)).unwrap();
        std::fs::write(&config, json!({"nodes":[{"id":"fixture","os":"macos","alias":"fixture.invalid","capabilities":false}]}).to_string()).unwrap();
        for ids in [None, Some(vec![]), Some(vec!["fixture".into(), "other".into()]), Some(vec!["unknown".into()])] {
            let result = run(engine.clone(), Kind::Maintenance, ids, Progress::default()).await;
            assert_eq!(result.failed, 1);
            assert!(result.maintenance.is_none());
        }
        let denied = run(engine.clone(), Kind::Maintenance, Some(vec!["fixture".into()]), Progress::default()).await;
        assert!(denied.copy_text().contains("台帳で firmware 調査を停止しています"));
        std::fs::write(
            &config,
            json!({"nodes":[{"id":"dup","os":"macos","alias":"first.invalid"},{"id":"dup","os":"windows","alias":"second.invalid"}]}).to_string(),
        )
        .unwrap();
        let ambiguous = run(engine, Kind::Maintenance, Some(vec!["dup".into()]), Progress::default()).await;
        assert!(ambiguous.copy_text().contains("機体IDが台帳内で重複"));
        assert!(ambiguous.maintenance.is_none());
    }
    struct NetworkFake;
    impl tune_core::collect::Runner for NetworkFake {
        fn run<'a>(&'a self, _cmd: &'a str, args: &'a [String], _input: Option<&'a [u8]>, _timeout: std::time::Duration) -> tune_core::collect::RunFuture<'a> {
            let active = args.iter().any(|a| a == "--probe");
            Box::pin(async move {
                tune_core::collect::RunResult {
                    code: Some(0),
                    err: "fixture-private-body".into(),
                    out: json!({
                        "schema":"katala_network_check.v1","platform":"darwin","active_probes":active,
                        "default_route_present":true,"ip_address_present":true,"dns_configured":true,"interface_up":true,"link_active":true,
                        "https":{"named":{"state":"reachable","http_status":403,"timings":{"total_ms":12.5}},"fixed_ip":{"state":"tls_failed"}},
                        "private_ip":"192.0.2.33","body":"fixture-private-body"
                    })
                    .to_string(),
                }
            })
        }
    }
    #[tokio::test]
    async fn network_worker_continues_after_request_failure_and_preserves_active_choice() {
        for active in [false, true] {
            let progress = Progress::default();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let observed = calls.clone();
            let result = run_network(vec!["first".into(), "second".into(), "third".into()], active, progress.clone(), move |id, requested_active| {
                observed.lock().unwrap().push((id.clone(), requested_active));
                async move {
                    if id == "first" {
                        return Err("192.0.2.33 fixture-private-body".into());
                    }
                    let node = Node::from_value(&json!({"id":id,"os":"macos","local_hostname":"synthetic","shared":true,"network":false}), "synthetic");
                    Ok(json!({"nodes":[tune_core::network::check_one(&NetworkFake,&node,requested_active).await]}))
                }
            })
            .await;
            assert_eq!(*calls.lock().unwrap(), [("first".into(), active), ("second".into(), active), ("third".into(), active)]);
            assert_eq!((result.complete, result.failed, result.diagnosis_warnings), (2, 1, if active { 2 } else { 0 }));
            assert!(!result.copy_text().contains("fixture-private") && !result.copy_text().contains("192.0.2.33"));
            let page = result.network.unwrap();
            assert_eq!(page.rows.len(), 3);
            assert!(page.rows[1].detail.contains(if active { "HTTP 403" } else { "HTTPS未実行" }));
            assert_eq!(progress.lock().unwrap().as_ref().unwrap().rows.len(), 3);
        }
    }
    #[test]
    fn network_cache_survives_other_jobs_and_progress_is_coalesced() {
        let mut job = Job::default();
        let sender = job.begin(Kind::Network(false)).unwrap();
        assert!(job.begin(Kind::Probe).is_none());
        for i in 1..=100 {
            *job.progress.lock().unwrap() = Some(network::panel(&[json!({"node_id":format!("example-{i}"),"ok":false})], false, 100, true));
        }
        assert!(job.poll());
        assert_eq!(job.network.as_ref().unwrap().rows[0].title, "example-100");
        assert!(job.progress.lock().unwrap().is_none());
        let mut result = Receipt::from_result(Kind::Network(false), &json!({"results":[]}), vec![]);
        result.network = job.network.clone();
        sender.send(result).ok().unwrap();
        assert!(job.poll());
        let sender = job.begin(Kind::Logs).unwrap();
        sender.send(Receipt::error(Kind::Logs, "synthetic failure")).ok().unwrap();
        assert!(job.poll());
        assert_eq!(job.result.as_ref().unwrap().kind, Kind::Logs);
        assert_eq!(job.network.as_ref().unwrap().rows[0].title, "example-100");
        assert!(job.restore_network(Page::Logs, None).is_none());
        let restored = job.restore_network(Page::Network, Some(Ok(network::initial(&[])))).unwrap().unwrap();
        assert_eq!(restored.rows[0].title, "example-100");
        let offline = job.restore_network(Page::Network, Some(Err("synthetic unavailable ledger".into()))).unwrap().unwrap();
        assert_eq!(offline.rows[0].title, "example-100");
    }

    #[test]
    fn network_selection_uses_connectivity_independently_of_shared_and_network() {
        let nodes = vec![
            node(json!({"id":"shared","os":"macos","shared":true,"network":false})),
            node(json!({"id":"disabled","os":"macos","connectivity":false})),
            node(json!({"id":"paused","os":"macos","status":"paused"})),
            node(json!({"id":"unsupported","os":"linux"})),
        ];
        let (targets, excluded) = select(Kind::Network(false), &nodes, None).unwrap();
        assert_eq!(targets.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(), ["shared"]);
        assert_eq!(excluded.len(), 3);
        assert!(select(Kind::Network(true), &nodes, Some(&["unknown".into()])).is_err());
    }
    #[tokio::test]
    async fn network_engine_and_worker_recheck_latest_ledger_and_fail_closed() {
        let f = Fixture(std::env::temp_dir().join(format!("tune-ui-network-{}-{}", std::process::id(), tune_core::db::now_ms())));
        std::fs::create_dir_all(&f.0).unwrap();
        let config = f.0.join("nodes.json");
        std::fs::write(&config, json!({"nodes":[{"id":"example","os":"macos","connectivity":false}]}).to_string()).unwrap();
        let engine = Engine::open(config.clone(), f.0.join("data"), Arc::new(NoHost)).unwrap();
        for active in [false, true] {
            assert!(engine.network_check(&["unknown".into()], active).await.is_err());
            assert!(engine.network_check(&["example".into()], active).await.is_err());
            let result = run(engine.clone(), Kind::Network(active), None, Progress::default()).await;
            assert_eq!((result.complete, result.failed, result.skipped), (0, 0, 1));
        }
        std::fs::write(&config, json!({"nodes":[{"id":"example","os":"macos","status":"paused"}]}).to_string()).unwrap();
        assert!(engine.network_check(&["example".into()], true).await.is_err());
        std::fs::write(&config, "{broken synthetic ledger").unwrap();
        assert!(engine.network_check(&["example".into()], false).await.is_err());
        let result = run(engine.clone(), Kind::Network(false), None, Progress::default()).await;
        assert_eq!((result.complete, result.failed), (0, 1));
        assert!(engine.config_error().is_some());
        assert!(!result.copy_text().contains("nodes.json"));
    }
    /// この機体だけを対象に、実際に受動の到達性確認を走らせる（手動: `cargo test -p tune-gpui -- --ignored network_runs`）。
    /// 外部へは何も送らず、結果は真偽だけ。CI では走らせない（ネットワークの状態に依存するため）。
    #[tokio::test]
    #[ignore = "この機体の実ネットワークを読む。手動で走らせる"]
    async fn network_runs_a_real_passive_check_on_this_machine() {
        let host = String::from_utf8(std::process::Command::new("hostname").output().unwrap().stdout).unwrap().trim().to_owned();
        let os = if cfg!(target_os = "macos") { "macos" } else { "windows" };
        let f = Fixture(std::env::temp_dir().join(format!("tune-ui-net-{}-{}", std::process::id(), tune_core::db::now_ms())));
        std::fs::create_dir_all(&f.0).unwrap();
        let config = f.0.join("nodes.json");
        std::fs::write(&config, json!({"nodes":[{"id":"this-machine","os":os,"local_hostname":host}]}).to_string()).unwrap();
        let engine = Engine::open(config, f.0.join("data"), Arc::new(NoHost)).unwrap();
        let r = run(engine, Kind::Network(false), None, Progress::default()).await;
        eprintln!("{}", r.copy_text());
        assert_eq!((r.failed, r.skipped), (0, 0));
        assert_eq!(r.complete + r.partial, 1);
        assert!(!r.copy_text().contains(&host));
    }
}
