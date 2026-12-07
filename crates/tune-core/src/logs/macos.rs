//! Target-local macOS collectors. Only the projected, redacted report crosses SSH.
use chrono::{Local, NaiveDateTime, TimeZone};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;

const LIMIT: usize = 300;
const KERNEL: &str = r#"messageType == error AND (process == "kernel" OR subsystem BEGINSWITH "com.apple.kernel") AND NOT (sender == "Sandbox")"#;
const AUTH: &str = r#"process BEGINSWITH "sshd" AND eventMessage BEGINSWITH "Failed ""#;
static REPORT_DATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_]\d{4}-\d{2}-\d{2}").unwrap());
static FAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^Failed (\S+) for (?:invalid user )?(.*?) from (\S+) port (\d+)").unwrap());

fn finish(mut rows: Vec<Value>, cursor: i64) -> Value {
    rows.sort_by_key(|r| r["ts"].as_i64());
    let cut = rows.len().saturating_sub(LIMIT);
    let dropped: u64 = rows.drain(..cut).map(|r| r["count"].as_u64().unwrap_or(1)).sum();
    json!({"rows":rows,"cursor":cursor.to_string(),"dropped":dropped})
}

fn diag(dirs: &[PathBuf], cursor: i64, now: i64) -> Value {
    let floor = if cursor == 0 { (now - 7 * 86400) * 1000 } else { cursor };
    let mut newest = cursor;
    let mut rows = Vec::new();
    for directory in dirs {
        let Ok(entries) = fs::read_dir(directory) else { continue };
        for entry in entries {
            let Ok(entry) = entry else { return json!({"error":"diagnostic directory read failed"}) };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("SFA-") {
                continue;
            }
            let Ok(meta) = fs::metadata(entry.path()) else { continue };
            if !meta.is_file() {
                continue;
            }
            let Some(ms) = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64) else { continue };
            if ms < floor.saturating_sub(1000) {
                continue;
            }
            newest = newest.max(ms);
            let mut provider = REPORT_DATE.split(&name).next().unwrap_or(&name).to_owned();
            let (mut kind, mut level) = [
                (".panic", "kernel panic", "critical"),
                (".crash", "crash", "error"),
                (".hang", "hang", "warn"),
                (".spin", "spin", "warn"),
                ("cpu_resource", "CPU resource limit", "info"),
                ("diskwrites_resource", "disk writes limit", "info"),
                ("wakeups_resource", "wakeups limit", "info"),
                ("ExcUserFault", "crash", "error"),
                (".diag", "diagnostic", "info"),
            ]
            .into_iter()
            .find(|(suffix, _, _)| name.contains(suffix))
            .map(|(_, k, l)| (k, l))
            .unwrap_or(("report", "info"));
            if name.ends_with(".ips")
                && let Ok(file) = fs::File::open(entry.path())
            {
                let mut header = Vec::new();
                if BufReader::new(file.take(65537)).read_until(b'\n', &mut header).is_ok()
                    && header.len() <= 65536
                    && let Ok(v) = serde_json::from_slice::<Value>(&header)
                {
                    if let Some(p) = ["app_name", "name"].into_iter().find_map(|k| v[k].as_str().filter(|s| !s.is_empty())) {
                        provider = p.into();
                    }
                    (kind, level) = match v["bug_type"].as_str().map(str::to_owned).unwrap_or_else(|| v["bug_type"].to_string()).as_str() {
                        "309" | "109" | "409" => ("crash", "error"),
                        "210" => ("kernel panic", "critical"),
                        "288" => ("stackshot", "warn"),
                        "298" => ("jetsam (memory)", "warn"),
                        "211" => ("analytics", "info"),
                        "313" => ("hang", "warn"),
                        _ => ("report", "info"),
                    };
                }
            }
            // Preserve legacy identifiers for ordinary files; never transport a secret-bearing name.
            let uid = if super::redact(&name) == name { name } else { format!("diag:sha256:{}", crate::db::sha256_hex(name.as_bytes())) };
            rows.push(json!({"uid":uid,"ts":ms,"level":level,"provider":super::redact(&provider),"event_id":kind,"message":super::redact(&format!("{provider}: {kind}"))}));
        }
    }
    finish(rows, newest)
}

fn stamp(ts: &str) -> Option<f64> {
    let date = NaiveDateTime::parse_from_str(ts.get(..19)?, "%Y-%m-%d %H:%M:%S").ok()?;
    let seconds = Local.from_local_datetime(&date).earliest()?.timestamp();
    let fraction = ts.get(19..).unwrap_or("").chars().take(7).collect::<String>();
    Some(seconds as f64 + format!("0{fraction}").parse::<f64>().ok()?)
}

fn id_part(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn project(bytes: &[u8], auth: bool, start: i64, now: i64) -> Value {
    let mut seen = HashSet::new();
    let mut groups = HashMap::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut newest = start;
    let mut events = 0u64;
    for line in bytes.split(|&b| b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else { continue };
        let Some(t) = v["timestamp"].as_str().and_then(stamp) else { continue };
        let ms = (t * 1000.0) as i64;
        let raw = v["eventMessage"].as_str().unwrap_or("");
        if auth {
            let Some(m) = FAIL.captures(raw) else { continue };
            let ip = super::redact(&m[3]);
            let uid = format!("ssh:{ip}:{}:{}:{}", &m[4], (t * 1_000_000.0) as i64, &crate::db::sha256_hex(raw.as_bytes())[..12]);
            if seen.insert(uid.clone()) {
                let account = if m[2].is_empty() { "?".into() } else { super::redact(&m[2]).chars().take(64).collect::<String>() };
                let method: String = super::redact(&m[1]).chars().take(40).collect();
                rows.push(json!({"uid":uid,"ts":ms,"level":"warn","provider":ip.chars().take(120).collect::<String>(),"event_id":"ssh-fail",
                    "message":super::redact(&format!("ssh login failed: account {account}, from {ip}, {method}"))}));
            }
        } else {
            let basename = |k: &str| v[k].as_str().and_then(|p| p.rsplit('/').next()).filter(|s| !s.is_empty());
            let provider = super::redact(basename("senderImagePath").or_else(|| basename("processImagePath")).unwrap_or("kernel"));
            let subsystem = v["subsystem"].as_str().filter(|s| !s.is_empty()).map(super::redact);
            let message = super::redact(raw);
            let key = (provider.clone(), subsystem.clone(), tune_log_text::normalized_message(&message));
            if let Some(&idx) = groups.get(&key) {
                let row: &mut Value = &mut rows[idx];
                row["ts"] = json!(ms.max(row["ts"].as_i64().unwrap()));
                row["count"] = json!(row["count"].as_u64().unwrap() + 1);
            } else {
                groups.insert(key, rows.len());
                let uid = format!("{}-{}", id_part(v.get("machTimestamp")), id_part(v.get("threadID")));
                rows.push(json!({"uid":uid,"ts":ms,"provider":provider,"event_id":subsystem,"message":message,"level":"error","count":1}));
            }
            events += 1;
        }
        newest = newest.max(t as i64);
    }
    let next = newest.saturating_add(1);
    let mut out = finish(rows, if auth { next.max(now - 60) } else { next });
    if !auth {
        out["events"] = json!(events);
    }
    out
}

async fn unified(auth: bool, cursor: i64, now: i64) -> Value {
    let (initial, window, timeout, predicate) = if auth { (86400, 7 * 86400, 30, AUTH) } else { (7200, 43200, 40, KERNEL) };
    let start = if cursor == 0 { now - initial } else { cursor }.max(now - window);
    let Some(since) = Local.timestamp_opt(start, 0).single() else { return json!({"error":"invalid log cursor"}) };
    let since = since.format("%Y-%m-%d %H:%M:%S").to_string();
    let mut command = crate::collect::command("/usr/bin/log");
    command
        .args(["show", "--style", "ndjson", "--start", &since, "--predicate", predicate])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = command.spawn() else { return json!({"error":"log show unavailable"}) };
    const MAX: usize = 32 * 1024 * 1024;
    let work = async {
        let mut bytes = Vec::new();
        child.stdout.take()?.take((MAX + 1) as u64).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > MAX || !child.wait().await.ok()?.success() {
            return None;
        }
        Some(project(&bytes, auth, start, now))
    };
    match tokio::time::timeout(Duration::from_secs(timeout), work).await {
        Ok(Some(report)) => report,
        _ => {
            let _ = child.kill().await;
            json!({"error":"log show failed or exceeded collection limits"})
        }
    }
}

pub async fn local_report(cursors: [i64; 3], auth: bool) -> Result<Value, String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "clock unavailable")?.as_secs() as i64;
    let home = dirs::home_dir().ok_or("home directory unavailable")?;
    // One slow directory must not occupy the application runtime or accumulate workers.
    static DIAG_WORKER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let diagnostic = async {
        let permit = DIAG_WORKER.acquire().await.ok()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("mac-log-diag".into())
            .spawn(move || {
                let _permit = permit;
                let _ = tx.send(diag(&[home.join("Library/Logs/DiagnosticReports"), PathBuf::from("/Library/Logs/DiagnosticReports")], cursors[0], now));
            })
            .ok()?;
        rx.await.ok()
    };
    let (d, k, a) = tokio::join!(tokio::time::timeout(Duration::from_secs(50), diagnostic), unified(false, cursors[1], now), async {
        if auth { Some(unified(true, cursors[2], now).await) } else { None }
    });
    let mut sources = json!({"mac_diag":d.ok().flatten().unwrap_or_else(||json!({"error":"diagnostic reader unavailable"})),"mac_kernel":k});
    if let Some(a) = a {
        sources["mac_auth"] = a;
    }
    Ok(json!({"schema":"katala_mac_logs.v1","probe":"mac_logs","implementation":"rust","sources":sources}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(ts: &str, message: &str, id: i64) -> String {
        json!({"timestamp":ts,"eventMessage":message,"machTimestamp":id,"threadID":3,"senderImagePath":"/fixture/kernel","subsystem":"com.apple.kernel.fixture"}).to_string()
    }

    #[test]
    fn kernel_groups_before_limiting_and_preserves_events_during_collection() {
        let first = "2026-01-15 12:00:00.123456";
        let now = stamp("2026-01-15 12:00:02").unwrap() as i64;
        let raw = [
            event(first, "disk 5 token=fixture_one", 1),
            event("2026-01-15 12:00:01.234567", "disk 7 token=fixture_two", 2),
            event("2026-01-15 12:00:02.000001", "still being written", 3),
        ]
        .join("\n");
        let report = project(raw.as_bytes(), false, now - 3, now);
        assert_eq!(report["cursor"], (now + 1).to_string());
        assert_eq!(report["events"], 3);
        assert_eq!(report["rows"][0]["count"], 2);
        assert_eq!(report["rows"][0]["uid"], "1-3");
        assert_eq!(report["rows"][0]["message"], "disk 5 token=<redacted>");
        assert_eq!(report["rows"][0]["ts"], ((stamp("2026-01-15 12:00:01.234567").unwrap() * 1000.0) as i64));
        assert_eq!(report["rows"][1]["uid"], "3-3");
        let rows = (0..302).map(|n| json!({"ts":n,"count":3})).collect();
        let cut = finish(rows, now);
        assert_eq!(cut["dropped"], 6);
        assert_eq!(cut["rows"].as_array().unwrap().len(), 300);
    }

    #[test]
    fn auth_uids_match_legacy_and_attempt_details_are_projected() {
        let ts = "2026-01-15 12:00:00.123456";
        let t = stamp(ts).unwrap();
        let raw = "Failed password for invalid user fixture from 192.0.2.4 port 4400 ssh2 extra-body";
        let e = event(ts, raw, 1);
        let text = [e.clone(), e, event(ts, "Invalid user fixture from 192.0.2.4", 3)].join("\n");
        let report = project(text.as_bytes(), true, t as i64 - 1000, t as i64 + 200);
        assert_eq!(report["rows"].as_array().unwrap().len(), 1);
        let row = &report["rows"][0];
        assert_eq!(row["uid"], format!("ssh:192.0.2.4:4400:{}:{}", (t * 1_000_000.0) as i64, &crate::db::sha256_hex(raw.as_bytes())[..12]));
        assert_eq!(row["message"], "ssh login failed: account fixture, from 192.0.2.4, password");
        assert!(!report.to_string().contains("extra-body"));
        assert_eq!(report["cursor"], (t as i64 + 140).to_string());
    }

    #[test]
    fn redacts_before_field_limits_and_hashes_only_sensitive_filenames() {
        let token = format!("ghp_{}", "B".repeat(30));
        let ts = "2026-01-15 12:00:00.123456";
        let now = stamp(ts).unwrap() as i64;
        let kernel = project(event(ts, &format!("{} {token}", "x".repeat(990)), 1).as_bytes(), false, now - 1, now);
        assert!(!kernel.to_string().contains("ghp_"));
        let auth = project(
            event(ts, &format!("Failed {}{token} for {} {token} from 192.0.2.1 port 80", "x-".repeat(17), "x".repeat(55)), 2).as_bytes(),
            true,
            now - 1,
            now,
        );
        assert!(!auth.to_string().contains("ghp_"));
        let dir = tempfile::tempdir().unwrap();
        let name = format!("App-2026-01-15-secret={token}.crash");
        fs::write(dir.path().join(&name), "ignored").unwrap();
        let result = diag(&[dir.path().into()], 1, now);
        assert_eq!(result["rows"][0]["uid"], format!("diag:sha256:{}", crate::db::sha256_hex(name.as_bytes())));
        assert!(!result.to_string().contains(&token));
    }

    #[test]
    fn fixed_input_matches_the_previous_collector() {
        use std::io::Write;
        let ts = "2026-01-15 12:00:00.123456";
        let second = stamp(ts).unwrap() as i64;
        let raw = [
            event(ts, "fixture device 12", 1),
            event("2026-01-15 12:00:01.000001", "fixture device 13", 2),
            event(ts, "Failed publickey for invalid user fixture from 192.0.2.5 port 4444 ssh2", 3),
            event(ts, "Failed publickey for invalid user fixture from 192.0.2.5 port 4444 ssh2", 3),
        ]
        .join("\n");
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/reference/mac_logs.py");
        let mut oracle = std::process::Command::new("python3")
            .arg("-B")
            .arg("-c")
            .arg(
                r#"
import json, runpy, sys
m = runpy.run_path(sys.argv[1])
text = sys.stdin.read()
rows, ts = m['parse_kernel'](text, 0)
rows, dropped, events = m['aggregate'](rows)
auth, _ = m['parse_auth'](text)
print(json.dumps([dict(cursor=str(int(ts)+1), rows=rows, dropped=dropped, events=events), auth]))
"#,
            )
            .arg(source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        oracle.stdin.take().unwrap().write_all(raw.as_bytes()).unwrap();
        let out = oracle.wait_with_output().unwrap();
        assert!(out.status.success());
        let expected: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(project(raw.as_bytes(), false, second - 100, second + 15), expected[0]);
        assert_eq!(project(raw.as_bytes(), true, second - 100, second + 15)["rows"], expected[1]);
    }

    #[test]
    fn diagnostics_use_only_the_header_and_replay_one_second() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Fixture-2026-01-15.ips");
        fs::write(&path, "{\"app_name\":\"fixture\",\"bug_type\":\"210\"}\nprivate stack body").unwrap();
        fs::write(dir.path().join("SFA-hidden.ips"), "body").unwrap();
        let ms = fs::metadata(&path).unwrap().modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let dirs = [dir.path().to_owned()];
        let result = diag(&dirs, ms + 1000, ms / 1000);
        assert_eq!(result["rows"].as_array().unwrap().len(), 1);
        assert_eq!(result["rows"][0]["message"], "fixture: kernel panic");
        assert_eq!(result["rows"][0]["level"], "critical");
        assert!(!result.to_string().contains("stack body"));
        assert_eq!(diag(&dirs, ms + 1001, ms / 1000)["rows"], json!([]));
    }
}
