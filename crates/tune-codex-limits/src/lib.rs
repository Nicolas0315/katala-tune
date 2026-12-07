//! Read only the two rate windows through Codex's own authenticated app-server.
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};

pub const VERSION: &str = "2026-12-07.1";
pub const SOURCE: &str = include_str!("lib.rs");
pub const ERRORS: &[&str] = &[
    "app-server write failed",
    "app-server read failed",
    "app-server ended before its response",
    "app-server response limit exceeded",
    "authentication required to read rate limits",
    "app-server rejected the request",
    "app-server response missing result",
    "app-server response missing rate limits",
    "codex app-server could not start",
    "app-server input unavailable",
    "app-server output unavailable",
    "app-server response timeout",
];
const MAX_LINE: usize = 1024 * 1024;
const MAX_TOTAL: usize = 4 * 1024 * 1024;

fn executable(p: &Path) -> bool {
    let Ok(meta) = p.metadata() else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file()
}

fn find_codex(path: &std::ffi::OsStr) -> Option<PathBuf> {
    let mut paths = Vec::new();
    for dir in std::env::split_paths(path).filter(|p| p.is_absolute()) {
        #[cfg(windows)]
        for name in ["codex.exe", "codex.cmd", "codex.bat"] {
            paths.push(dir.join(name));
        }
        #[cfg(not(windows))]
        paths.push(dir.join("codex"));
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    if let Some(home) = home {
        #[cfg(windows)]
        {
            let app = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home.join("AppData/Roaming"));
            paths.extend([app.join("npm/codex.cmd"), home.join(".local/bin/codex.exe"), home.join("scoop/shims/codex.exe")]);
        }
        paths.extend([
            home.join(".local/bin/codex"),
            PathBuf::from("/opt/homebrew/bin/codex"),
            PathBuf::from("/usr/local/bin/codex"),
            home.join(".npm-global/bin/codex"),
            home.join(".bun/bin/codex"),
        ]);
    }
    paths.into_iter().find(|p| executable(p))
}

async fn send(stdin: &mut ChildStdin, v: Value) -> Result<(), &'static str> {
    let mut data = v.to_string().into_bytes();
    data.push(b'\n');
    stdin.write_all(&data).await.map_err(|_| "app-server write failed")?;
    stdin.flush().await.map_err(|_| "app-server write failed")
}

async fn reply(reader: &mut (impl AsyncBufRead + Unpin), id: u64, budget: &mut usize) -> Result<Value, &'static str> {
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf().await.map_err(|_| "app-server read failed")?;
        if chunk.is_empty() {
            return Err("app-server ended before its response");
        }
        let next = chunk.iter().position(|&b| b == b'\n').map(|n| n + 1);
        let n = next.unwrap_or(chunk.len());
        if n > *budget || n > MAX_LINE - line.len() {
            return Err("app-server response limit exceeded");
        }
        *budget -= n;
        line.extend_from_slice(&chunk[..n]);
        reader.consume(n);
        if next.is_none() {
            continue;
        }
        let msg = serde_json::from_slice::<Value>(&line);
        line.clear();
        let Ok(mut msg) = msg else { continue };
        if msg.get("method").is_some() || msg["id"].as_u64() != Some(id) {
            continue;
        }
        if !msg["error"].is_null() {
            let message = msg["error"]["message"].as_str().unwrap_or("").to_ascii_lowercase();
            return Err(if message.contains("authentication") || message.contains("unauthorized") {
                "authentication required to read rate limits"
            } else {
                "app-server rejected the request"
            });
        }
        return msg.get_mut("result").map(Value::take).ok_or("app-server response missing result");
    }
}

fn project(result: &Value) -> Result<Vec<Value>, &'static str> {
    if result["rateLimits"].is_null() {
        return Ok(Vec::new());
    }
    let limits = result["rateLimits"].as_object().ok_or("app-server response missing rate limits")?;
    Ok(["primary", "secondary"]
        .into_iter()
        .filter_map(|k| {
            let w = limits.get(k)?;
            let used = w.get("usedPercent")?.as_number()?;
            Some(json!({"mins":w["windowDurationMins"].as_i64(),"used_pct":used,"resets_at":w["resetsAt"].as_i64()}))
        })
        .collect())
}

async fn query(exe: &Path, path: &std::ffi::OsStr) -> Result<Vec<Value>, &'static str> {
    let mut cmd = Command::new(exe);
    cmd.env("PATH", path).arg("app-server").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let mut child = cmd.spawn().map_err(|_| "codex app-server could not start")?;
    let mut stdin = child.stdin.take().ok_or("app-server input unavailable")?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("app-server output unavailable")?);
    let exchange = async {
        let mut budget = MAX_TOTAL;
        send(&mut stdin, json!({"id":0,"method":"initialize","params":{"clientInfo":{"name":"katala_tune","title":"Katala Tune","version":VERSION}}})).await?;
        reply(&mut reader, 0, &mut budget).await?;
        send(&mut stdin, json!({"method":"initialized"})).await?;
        for id in 1..=2 {
            send(&mut stdin, json!({"id":id,"method":"account/rateLimits/read"})).await?;
            let windows = project(&reply(&mut reader, id, &mut budget).await?)?;
            if id == 2 || !windows.is_empty() {
                return Ok(windows);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        unreachable!()
    };
    let result = tokio::time::timeout(Duration::from_secs(25), exchange).await.unwrap_or(Err("app-server response timeout"));
    drop(stdin);
    drop(reader);
    if !matches!(tokio::time::timeout(Duration::from_secs(5), child.wait()).await, Ok(Ok(_))) {
        let _ = child.kill().await;
    }
    result
}

pub async fn collect(path: &std::ffi::OsStr) -> Value {
    let start = Instant::now();
    let exe = find_codex(path);
    let result = match &exe {
        Some(exe) => query(exe, path).await,
        None => Ok(vec![]),
    };
    let (windows, error) = match result {
        Ok(w) => (w, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    json!({"schema":"katala_codex_limits.v1","implementation":"rust","version":VERSION,"codex":exe.is_some(),"empty":exe.is_some() && error.is_none() && windows.is_empty(),
        "windows":windows,"error":error,"elapsed_s":(start.elapsed().as_secs_f64()*100.0).round()/100.0})
}

#[cfg(test)]
mod tests;
