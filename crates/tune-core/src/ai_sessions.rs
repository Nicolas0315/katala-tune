//! Incremental, metadata-only Claude and Codex accounting through a local or managed Rust collector.
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::collect;
use crate::nodes::Node;
use serde_json::{Value, json};
pub use tune_ai_sessions::from_stdin as local_from_stdin;
pub const AI_PROBE_NAME: &str = "crates/tune-ai-sessions/src/lib.rs";

/// 既定の取り込みの間隔（分）。日ごとの集計には 30 分の鮮度で足り、各機体のファイルを全部 stat する負荷を抑える。
/// 初回など続きがあるとき（25 秒で区切った）は [`CATCH_UP_MINUTES`] で続きを読む
pub const DEFAULT_AI_MINUTES: i64 = 30;
pub const CATCH_UP_MINUTES: i64 = 2;
const TIMEOUT: Duration = Duration::from_secs(150);

pub fn probe_meta() -> &'static (String, Option<String>) {
    static META: LazyLock<(String, Option<String>)> = LazyLock::new(|| (tune_ai_sessions::digest().into(), Some(tune_ai_sessions::VERSION.into())));
    &META
}

/// 出どころの台帳に書く、AI の取り込み 1 回の見出し（実行 ID・調査スクリプトの版と SHA-256・Tune の版・開始と終了）
pub fn run_meta(node_id: &str, started_at: i64, finished_at: i64) -> crate::db::RunMeta {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let (sha, ver) = probe_meta();
    crate::db::RunMeta {
        run_id: format!("ai-{started_at}-{}-{node_id}", SEQ.fetch_add(1, Ordering::SeqCst)),
        kind: "ai_sessions".into(),
        node_id: node_id.into(),
        probe: AI_PROBE_NAME.into(),
        probe_version: ver.clone(),
        probe_sha256: sha.clone(),
        tune_version: env!("CARGO_PKG_VERSION").into(),
        started_at,
        finished_at,
    }
}

#[derive(Debug, Clone)]
pub enum Fetched {
    Ok(Value),
    Error(String),
}

async fn observe(node: &Node, request: Value) -> Result<Value, String> {
    if let Some(reason) = node.refusal() {
        return Err(reason);
    }
    if !enabled(node) {
        return Err("AI セッションは台帳で対象外です".into());
    }
    if node.local {
        return tokio::task::spawn_blocking(move || tune_ai_sessions::local(&request))
            .await
            .map_err(|_| "AI session worker unavailable")?
            .map_err(String::from);
    }
    if let Some(reason) = collect::fixed_command_refusal(node) {
        return Err(reason.token().into());
    }
    let remote = if node.is_mac() {
        "exec ~/.katala-tune/bin/tune ai-sessions-local".into()
    } else if collect::remote_shell(node) == collect::RemoteShell::PowerShell {
        let script = r#"$p=Join-Path $env:USERPROFILE '.katala-tune/bin/tune-agent.exe'; [Console]::InputEncoding=[Text.UTF8Encoding]::new($false); [Console]::OutputEncoding=[Console]::InputEncoding; $OutputEncoding=[Console]::InputEncoding; [Console]::In.ReadToEnd() | & $p ai-sessions; exit $LASTEXITCODE"#;
        let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}", crate::logs::base64(&bytes))
    } else {
        format!("exec {} ai-sessions", crate::live::NATIVE_REMOTE)
    };
    let input = serde_json::to_vec(&request).map_err(|_| "invalid AI cursor request")?;
    let result = collect::run_bounded("ssh", &collect::node_ssh_args(node, &remote), &input, TIMEOUT, 32 * 1024 * 1024, 4096).await;
    if result.timed_out || result.code.is_none() {
        return Err("AI session collector unreachable".into());
    }
    if result.output_limited || result.code != Some(0) {
        return Err("AI session collector unavailable".into());
    }
    let report: Value = serde_json::from_slice(&result.stdout).map_err(|_| "invalid AI session collector response")?;
    if report["collector_sha256"] != tune_ai_sessions::digest() || report["version"] != tune_ai_sessions::VERSION || report["implementation"] != "rust" {
        return Err("AI session collector update required".into());
    }
    Ok(report)
}

fn valid_collection(v: &Value) -> bool {
    let key = |s: &str| {
        s.split_once(':').is_some_and(|(tool, path)| {
            matches!(tool, "claude" | "codex") && !path.is_empty() && !path.starts_with('/') && !path.split('/').any(|part| matches!(part, "." | ".."))
        })
    };
    let valid_session = |row: &Value| {
        let file = row["file"].as_str().unwrap_or("");
        key(file)
            && row["tool"].as_str() == file.split_once(':').map(|(tool, _)| tool)
            && matches!(row["mode"].as_str(), Some("add" | "replace"))
            && crate::db::provenance::SpanIn::from_probe(file, row.get("span")).is_some()
            && ["session_id", "parent_id", "cwd", "version", "origin", "model"].iter().all(|k| row[k].is_null() || row[k].is_string())
            && matches!(row["tokens_mode"].as_str(), Some("add" | "max"))
            && ["prompts", "assistant_msgs", "tool_calls", "tool_errors", "turn_errors", "hook_errors", "api_errors"].iter().all(|k| row[k].is_u64())
            && ["in", "out", "cache_read", "cache_write", "reasoning"].iter().all(|k| row["tokens"][k].is_u64())
            && ["first_ts", "last_ts"].iter().all(|k| row.get(k).is_some_and(|v| v.is_null() || v.is_i64()))
            && ["tool_counts", "tool_error_counts"].iter().all(|k| row[k].as_object().is_some_and(|m| m.values().all(Value::is_u64)))
            && row["hours"].as_object().is_some_and(|m| m.values().all(|b| b.as_array().is_some_and(|a| a.len() == 7 && a.iter().all(Value::is_u64))))
            && row["prs"].as_array().is_some_and(|a| a.iter().all(Value::is_string))
    };
    let error = |msg: &Value| {
        msg.as_str().and_then(|s| s.rsplit_once(": ")).is_some_and(|(file, reason)| {
            (matches!(file, "claude" | "codex") && reason == "directory unavailable")
                || (key(file)
                    && (matches!(reason, "file unavailable" | "file metadata unavailable" | "metadata event budget exceeded; metadata unavailable")
                        || reason.split_once(' ').is_some_and(|(n, reason)| {
                            n.parse::<u64>().is_ok()
                                && matches!(reason, "invalid metadata field(s); metadata unavailable" | "line(s) exceeds 1048576 bytes; metadata unavailable")
                        })))
        })
    };
    ["files_total", "files_changed", "bytes_pending", "bytes_read"].iter().all(|k| v[k].is_u64())
        && v["truncated"].is_boolean()
        && v["elapsed_s"].is_number()
        && v["sessions"].as_array().is_some_and(|a| a.iter().all(valid_session))
        && v["gone"].as_array().is_some_and(|a| a.iter().all(|s| s.as_str().is_some_and(key)))
        && v["errors"].as_array().is_some_and(|a| a.iter().all(error))
        && v["cursors"].as_object().is_some_and(|m| m.iter().all(|(k, off)| key(k) && off.is_u64()))
        && ["claude_usage", "claude_tools", "claude_errors"].iter().all(|k| {
            v[k].as_array().is_some_and(|a| {
                a.iter().all(|e| {
                    e["file"].as_str().is_some_and(key)
                        && e["id"].is_string()
                        && (e["hour"].is_null() || e["hour"].is_i64())
                        && match *k {
                            "claude_usage" => {
                                e["cw1h"].is_u64()
                                    && (e["model"].is_null() || e["model"].is_string())
                                    && e["usage"].as_array().is_some_and(|nums| nums.len() == 5 && nums.iter().all(Value::is_u64))
                            }
                            "claude_tools" => e["name"].is_string(),
                            _ => true,
                        }
                })
            })
        })
}

pub async fn fetch(node: &Node, state: &Value) -> (Fetched, f64) {
    let started = Instant::now();
    let result = match observe(node, json!({"op":"collect","state":state})).await {
        Ok(v) if valid_collection(&v) => Fetched::Ok(v),
        Ok(_) => Fetched::Error("invalid AI session collector response".into()),
        Err(e) => Fetched::Error(e),
    };
    (result, started.elapsed().as_secs_f64())
}

pub async fn verify(node: &Node, items: &[(String, i64, i64)]) -> Result<Vec<Value>, String> {
    let items = &items[..items.len().min(50)];
    let report = observe(node, json!({"op":"verify","items":items})).await?;
    let rows = report["verify"].as_array().ok_or("invalid AI verification response")?;
    if rows.len() != items.len()
        || !rows.iter().zip(items).all(|(r, (key, start, end))| {
            r["file"] == key.as_str()
                && r["start"] == *start
                && r["end"] == *end
                && match r["state"].as_str() {
                    Some("gone" | "short") => true,
                    Some("ok") => r["sha256"].as_str().is_some_and(|h| crate::db::is_lower_hex(h, 64)) && r["lines"].is_u64(),
                    _ => false,
                }
        })
    {
        return Err("invalid AI verification response".into());
    }
    Ok(rows.clone())
}

/// AI セッションを取り込む機体か。台帳の "ai_sessions" が true / false ならそれに従う。
/// 書いていなければ、共用機（shared）は取り込まない（他の人のセッションの cwd や PR を集めないため）。それ以外は取り込む
pub fn enabled(node: &Node) -> bool {
    node.is_active()
        && match node.get("ai_sessions") {
            Some(Value::Bool(b)) => *b,
            _ => !node.shared,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_remote_results_do_not_replace_previous_accounting() {
        let mut report = json!({"files_total":0,"files_changed":0,"bytes_pending":0,"bytes_read":0,"truncated":false,
            "elapsed_s":0.0,"sessions":[],"gone":[],"errors":[],"cursors":{},"claude_usage":[],"claude_tools":[],"claude_errors":[]});
        assert!(valid_collection(&report));
        let row = json!({"tool":"claude","file":"claude:a.jsonl","mode":"replace","span":{"start":0,"end":3,"lines":1,"used":1,"skipped":0,"sha256":"a".repeat(64)},"tokens_mode":"add","tokens":{"in":3,"out":0,"cache_read":0,"cache_write":0,"reasoning":0},"prompts":0,"assistant_msgs":1,"tool_calls":0,"tool_errors":0,"turn_errors":0,"hook_errors":0,"api_errors":0,"tool_counts":{},"tool_error_counts":{},"first_ts":null,"last_ts":null,"hours":{},"prs":[]});
        report["sessions"] = json!([row]);
        assert!(valid_collection(&report));
        for field in
            ["tokens_mode", "prompts", "assistant_msgs", "tool_calls", "tool_errors", "turn_errors", "hook_errors", "api_errors", "first_ts", "last_ts"]
        {
            let mut malformed = report.clone();
            malformed["sessions"][0].as_object_mut().unwrap().remove(field);
            assert!(!valid_collection(&malformed), "{field}");
        }
        for field in ["in", "out", "cache_read", "cache_write", "reasoning"] {
            let mut malformed = report.clone();
            malformed["sessions"][0]["tokens"].as_object_mut().unwrap().remove(field);
            assert!(!valid_collection(&malformed), "{field}");
        }
        report["sessions"] = json!([]);
        for (field, value) in [
            ("sessions", json!([null])),
            ("errors", json!([{"message":"private fixture"}])),
            ("errors", json!(["raw stderr from unrelated command"])),
            ("cursors", json!({"unknown:field":1})),
            ("claude_usage", json!([{"file":"claude:f.jsonl","id":"r","usage":["wrong"]}])),
        ] {
            let previous = report[field].clone();
            report[field] = value;
            assert!(!valid_collection(&report));
            report[field] = previous;
        }
    }

    #[test]
    fn shared_nodes_are_off_unless_opted_in() {
        let n = |v: Value| crate::nodes::Node::from_value(&v, "other-host");
        assert!(enabled(&n(json!({ "id": "a", "alias": "a", "os": "macos" }))));
        assert!(!enabled(&n(json!({ "id": "a", "alias": "a", "os": "macos", "ai_sessions": false }))));
        assert!(!enabled(&n(json!({ "id": "s", "alias": "s", "os": "windows", "shared": true }))));
        assert!(enabled(&n(json!({ "id": "s", "alias": "s", "os": "windows", "shared": true, "ai_sessions": true }))));
    }
}
