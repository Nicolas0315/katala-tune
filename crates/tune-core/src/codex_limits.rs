//! Codex の残り枠。各機体の Rust コレクターから Codex 自身の `codex app-server` に JSON-RPC の
//! `account/rateLimits/read` を問い合わせる。受け取るのは窓の長さ（分）・使用率・リセット時刻だけ。
//! 認証は Codex が持ち、Tune は Cookie・トークン・auth.json を読まない。
//!
//! - 呼ぶのは AI の取り込みのときだけ（既定 30 分ごと）。続きを読むための 2 分ごとの取り込みでは呼ばない（[`MIN_INTERVAL_MINUTES`]）
//! - 共用機（shared）では呼ばない。台帳の機体に `"codex_limits": true / false` と書けば、それに従う
//! - 窓は長さで見分ける（5 時間 = 300 分、7 日 = 10080 分）。報告に無い窓は「未報告」（無制限とは扱わない）
//! - 起動の直後は窓が空で返ることがあるので、コレクターが2秒待って 1 回だけ読み直す。それでも空なら empty

use std::time::Duration;

use serde_json::Value;

use crate::ai_sessions;
use crate::collect;
use crate::db::LimitWindow;
use crate::nodes::Node;
pub async fn local_report() -> Value {
    tune_codex_limits::collect(&collect::PATH).await
}

/// 同じ機体に問い合わせる間隔の下限（分）。取り込み（既定 30 分ごと）のたびに 1 回で、続きの取り込みでは呼ばない
pub const MIN_INTERVAL_MINUTES: i64 = 25;
/// 画面に並べる窓（長さ（分）, 名前）
pub const KNOWN_WINDOWS: [(i64, &str); 2] = [(300, "5 時間"), (10080, "7 日")];
const TIMEOUT: Duration = Duration::from_secs(60);

/// 問い合わせる機体か。台帳の "codex_limits" が true / false ならそれに従う。
/// 書いていなければ、AI の取り込みをする機体で、共用機でないもの
pub fn enabled(node: &Node) -> bool {
    node.is_active()
        && match node.get("codex_limits") {
            Some(Value::Bool(b)) => *b,
            _ => ai_sessions::enabled(node) && !node.shared,
        }
}

/// 問い合わせの結果
#[derive(Clone, Debug, PartialEq)]
pub enum Limits {
    /// 読めた（窓が空なら empty）
    Ok {
        windows: Vec<LimitWindow>,
        empty: bool,
        version: String,
    },
    NoCodex(String),
    Error {
        message: String,
        version: Option<String>,
    },
}

impl Limits {
    fn error(reason: &str) -> Self {
        Self::Error { message: reason.into(), version: None }
    }
    /// 保存する状態の名前（ai_limits_status.state）
    pub fn state(&self) -> &'static str {
        match self {
            Limits::Ok { empty: true, .. } => "empty",
            Limits::Ok { .. } => "ok",
            Limits::NoCodex(_) => "no_codex",
            Limits::Error { .. } => "error",
        }
    }
}

/// 出力を結果にする。窓は長さ・使用率・リセット時刻だけを取り出す（ほかの項目があっても使わない）
fn parse(v: &Value) -> Limits {
    let invalid = || Limits::error("invalid_native_limits_report");
    let Some(version) = v["version"].as_str().filter(|v| !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)))
    else {
        return invalid();
    };
    if v["schema"] != "katala_codex_limits.v1" || v["implementation"] != "rust" {
        return invalid();
    }
    let (Some(codex), Some(empty), Some(window_rows)) = (v["codex"].as_bool(), v["empty"].as_bool(), v["windows"].as_array()) else { return invalid() };
    if window_rows.len() > 2 {
        return invalid();
    }
    if let Some(error) = v["error"].as_str() {
        if !codex || empty || !window_rows.is_empty() || !tune_codex_limits::ERRORS.contains(&error) {
            return invalid();
        }
        return Limits::Error { message: error.into(), version: Some(version.into()) };
    }
    if !v["error"].is_null() || empty != (codex && window_rows.is_empty()) {
        return invalid();
    }
    if !codex {
        return if window_rows.is_empty() { Limits::NoCodex(version.into()) } else { invalid() };
    }
    let mut windows = Vec::new();
    for w in window_rows {
        let (Some(used), Some(mins), Some(reset)) = (w["used_pct"].as_f64().filter(|n| n.is_finite()), w.get("mins"), w.get("resets_at")) else {
            return invalid();
        };
        if !(mins.is_null() || mins.is_i64()) || !(reset.is_null() || reset.is_i64()) {
            return invalid();
        }
        windows.push(LimitWindow { mins: mins.as_i64().filter(|m| *m > 0), used_pct: used.clamp(0.0, 1000.0), resets_at: reset.as_i64().filter(|t| *t > 0) });
    }
    Limits::Ok { windows, empty, version: version.into() }
}

/// The normal scheduling gate is shared by manual and periodic entry points.
pub async fn fetch(node: &Node) -> Limits {
    if !enabled(node) {
        return Limits::error("limits_collection_disabled");
    }
    if node.local {
        return parse(&local_report().await);
    }
    let remote = if node.is_mac() {
        "exec ~/.katala-tune/bin/tune codex-limits-local".into()
    } else if collect::remote_shell(node) == collect::RemoteShell::PowerShell {
        let script = r#"$p=Join-Path $env:USERPROFILE '.katala-tune/bin/tune-agent.exe'; if (!(Test-Path -LiteralPath $p -PathType Leaf)) {exit 127}; & $p codex-limits; exit $LASTEXITCODE"#;
        let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}", crate::logs::base64(&bytes))
    } else {
        format!("exec {} codex-limits", crate::live::NATIVE_REMOTE)
    };
    if let Some(refusal) = collect::remote_command_refusal(node, &remote) {
        return Limits::error(refusal.token());
    }
    let result = collect::run_bounded("ssh", &collect::node_ssh_args(node, &remote), b"", TIMEOUT, 64 * 1024, 16 * 1024).await;
    if result.timed_out || result.output_limited {
        return Limits::error("limits_transport_failed");
    }
    let output = String::from_utf8(result.stdout).unwrap_or_default();
    let error = String::from_utf8(result.stderr).unwrap_or_default();
    if matches!(result.code, Some(2 | 126 | 127)) || (output.trim().is_empty() && error.trim_start().starts_with("使い方: tune")) {
        return Limits::error("native_limits_update_required");
    }
    if result.code != Some(0) {
        return Limits::error("limits_transport_failed");
    }
    collect::last_json_line(&output).as_ref().map(parse).unwrap_or_else(|| Limits::error("invalid_native_limits_report"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_unknown_errors_and_malformed_windows() {
        let mut v = json!({"schema":"katala_codex_limits.v1","implementation":"rust","version":"fixture","codex":true,"empty":false,"windows":[{"used_pct":22.5,"mins":300,"resets_at":null}],"error":null});
        assert_eq!(parse(&v).state(), "ok");
        v["windows"][0]["used_pct"] = json!("invalid");
        assert_eq!(parse(&v).state(), "error");
        v["windows"] = json!([]);
        v["error"] = json!("fixture private details");
        assert_eq!(parse(&v), Limits::error("invalid_native_limits_report"));
        v["error"] = Value::Null;
        v["empty"] = json!(true);
        assert_eq!(parse(&v).state(), "empty");
        v["codex"] = json!(false);
        v["empty"] = json!(false);
        assert_eq!(parse(&v).state(), "no_codex");
    }

    #[test]
    fn shared_nodes_are_not_asked() {
        let n = |v: Value| Node::from_value(&v, "other-host");
        assert!(enabled(&n(json!({ "id": "a", "alias": "a", "os": "macos" }))));
        // 共用機は AI の取り込みを明示しても、残り枠は呼ばない（呼ぶなら codex_limits: true）
        assert!(!enabled(&n(json!({ "id": "s", "alias": "s", "os": "windows", "shared": true, "ai_sessions": true }))));
        assert!(enabled(&n(json!({ "id": "s", "alias": "s", "os": "windows", "shared": true, "codex_limits": true }))));
        assert!(!enabled(&n(json!({ "id": "a", "alias": "a", "os": "macos", "ai_sessions": false }))));
        assert!(!enabled(&n(json!({ "id": "a", "alias": "a", "os": "macos", "codex_limits": false }))));
    }
}
