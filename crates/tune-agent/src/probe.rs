//! 読み取り専用のOS別スナップショットと、時間制限付きの子プロセス実行。

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

#[cfg(target_os = "macos")]
#[path = "snapshot_mac.rs"]
pub mod snapshot_mac;

#[cfg(test)]
pub const MAC_PROBE: &str = include_str!("../../../test/fixtures/mac_probe.py");
/// PS 5.1 のため BOM 付き ASCII。バイトのまま渡す
#[cfg(any(not(target_os = "macos"), test))]
pub const WIN_PROBE: &[u8] = include_bytes!("../../../probes/win_probe.ps1");
/// Windows の調査には 1 スレッドの計測が入っていないので、python があれば足す（tune-core の collect.rs の BENCH_PY と同じ）
#[cfg(not(target_os = "macos"))]
const BENCH_PY: &str = "import time,json,statistics as s\nr=[]\nfor _ in range(5):\n t=time.perf_counter();sum(i*i for i in range(3000000));r.append(round((time.perf_counter()-t)*1000,1))\nprint(json.dumps({'runs_ms':r,'median_ms':s.median(r)}))";

/// Finder・launchd から起動すると PATH が最小なので、python3 が見えるよう足す（collect.rs と同じ）
pub fn path_env() -> std::ffi::OsString {
    let mut paths: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if !cfg!(windows) {
        for p in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
            paths.push(PathBuf::from(p));
        }
        if let Some(h) = std::env::home_dir() {
            paths.push(h.join(".local/bin"));
        }
    }
    std::env::join_paths(paths).unwrap_or_default()
}

struct Out {
    #[cfg(target_os = "macos")]
    started: bool,
    #[cfg(target_os = "macos")]
    code: Option<i32>,
    #[cfg(target_os = "macos")]
    timed_out: bool,
    ok: bool,
    out: String,
    err: String,
}

async fn run(cmd: impl AsRef<std::ffi::OsStr>, args: &[&str], input: Option<&[u8]>, limit: Duration) -> Out {
    run_os(cmd, args, input, limit).await
}

async fn run_os<I, S>(cmd: impl AsRef<std::ffi::OsStr>, args: I, input: Option<&[u8]>, limit: Duration) -> Out
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let cmd = cmd.as_ref();
    let mut c = Command::new(cmd);
    c.args(args).env("PATH", path_env()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return Out {
                #[cfg(target_os = "macos")]
                started: false,
                #[cfg(target_os = "macos")]
                code: None,
                #[cfg(target_os = "macos")]
                timed_out: false,
                ok: false,
                out: String::new(),
                err: format!("{} を起動できない: {e}", cmd.to_string_lossy()),
            };
        }
    };
    let mut stdin = child.stdin.take();
    let input = input.map(<[u8]>::to_vec).unwrap_or_default();
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let io = async move {
        let w = async {
            if let Some(si) = stdin.as_mut() {
                let _ = si.write_all(&input).await;
                let _ = si.shutdown().await;
            }
            drop(stdin);
        };
        let r = async {
            let mut b = Vec::new();
            if let Some(s) = so.as_mut() {
                let _ = s.read_to_end(&mut b).await;
            }
            b
        };
        let e = async {
            let mut b = Vec::new();
            if let Some(s) = se.as_mut() {
                let _ = s.read_to_end(&mut b).await;
            }
            b
        };
        let ((), o, e) = tokio::join!(w, r, e);
        (o, e)
    };
    match tokio::time::timeout(limit, async { tokio::join!(io, child.wait()) }).await {
        Ok(((o, e), st)) => Out {
            #[cfg(target_os = "macos")]
            started: true,
            #[cfg(target_os = "macos")]
            code: st.as_ref().ok().and_then(|s| s.code()),
            #[cfg(target_os = "macos")]
            timed_out: false,
            ok: st.map(|s| s.success()).unwrap_or(false),
            out: String::from_utf8_lossy(&o).into_owned(),
            err: String::from_utf8_lossy(&e).chars().rev().take(800).collect::<Vec<_>>().into_iter().rev().collect(),
        },
        Err(_) => Out {
            #[cfg(target_os = "macos")]
            started: true,
            #[cfg(target_os = "macos")]
            code: None,
            #[cfg(target_os = "macos")]
            timed_out: true,
            ok: false,
            out: String::new(),
            err: format!("{}秒で打ち切った", limit.as_secs()),
        },
    }
}

/// 出力の最後の JSON 行（collect.rs の last_json_line と同じ）
#[cfg(any(not(target_os = "macos"), test))]
pub fn last_json_line(text: &str) -> Option<Value> {
    text.lines().map(str::trim).filter(|l| l.starts_with('{')).collect::<Vec<_>>().into_iter().rev().find_map(|l| serde_json::from_str(l).ok())
}

/// 調べて、(probe の JSON, かかった秒)
pub async fn probe() -> Result<(Value, f64), String> {
    let started = Instant::now();
    #[cfg(target_os = "macos")]
    let data = snapshot_mac::snapshot(true, true, false).await?;
    #[cfg(not(target_os = "macos"))]
    let data = if cfg!(windows) { windows_probe().await? } else { return Err("この OS の調査はまだ無い（macOS と Windows だけ）".into()) };
    Ok((data, started.elapsed().as_secs_f64()))
}

#[cfg(not(target_os = "macos"))]
async fn windows_probe() -> Result<Value, String> {
    let started = Instant::now();
    let dir = std::env::temp_dir().join("katala-tune");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let f = dir.join(format!("agent-probe-{}-{}.ps1", std::process::id(), tune_link::now_ms()));
    let script = std::str::from_utf8(WIN_PROBE).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let physical = tune_windows_metrics::physical_memory();
    #[cfg(not(windows))]
    let physical = None;
    let body = tune_windows_metrics::bind_physical_memory(script, physical).ok_or("invalid embedded Windows probe")?;
    #[cfg(windows)]
    let mut volumes =
        tokio::task::spawn_blocking(move || tune_windows_metrics::snapshot_wmi::collect(Duration::from_secs(120).saturating_sub(started.elapsed())))
            .await
            .map_err(|_| "volume worker unavailable")?;
    #[cfg(not(windows))]
    let mut volumes = tune_windows_metrics::snapshot_wmi::Report::default();
    let body = volumes.bind(&body).ok_or("invalid embedded Windows volume section")?;
    std::fs::write(&f, body).map_err(|e| e.to_string())?;
    let path = f.to_string_lossy().into_owned();
    let r = run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", &path],
        None,
        Duration::from_secs(120).saturating_sub(started.elapsed()),
    )
    .await;
    let _ = std::fs::remove_file(&f);
    let mut data = last_json_line(&r.out).ok_or_else(|| match (r.err.is_empty(), r.ok) {
        (false, _) => r.err,
        (true, false) => "Windows の調査に失敗した".to_string(),
        (true, true) => "調査の結果が無い".to_string(),
    })?;
    volumes.add_services(&mut data);
    volumes.add_defender(&mut data);
    volumes.add_power_plan(&mut data);
    volumes.add_startup(&mut data);
    if data.get("bench").is_none_or(Value::is_null) {
        let b = run("python", &["-c", BENCH_PY], None, Duration::from_secs(60)).await;
        if let (Some(bj), Value::Object(m)) = (last_json_line(&b.out), &mut data) {
            m.insert("bench".into(), bj);
        }
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_probes_are_the_repository_ones() {
        assert!(MAC_PROBE.contains("読み取り専用"));
        assert_eq!(&WIN_PROBE[..3], &[0xEF, 0xBB, 0xBF], "PS 5.1 のため BOM 付き");
    }

    #[test]
    fn last_json_line_skips_noise() {
        assert_eq!(last_json_line("noise\n{\"a\":1}\r\n{broken\n"), Some(serde_json::json!({ "a": 1 })));
        assert_eq!(last_json_line("nothing"), None);
    }

    #[tokio::test]
    async fn run_times_out_and_reports_missing_commands() {
        if cfg!(windows) {
            return;
        }
        let r = run("/bin/sh", &["-c", "cat"], Some(b"hello"), Duration::from_secs(5)).await;
        assert!(r.ok && r.out == "hello");
        let t = run("/bin/sh", &["-c", "sleep 5"], None, Duration::from_millis(200)).await;
        assert!(!t.ok && t.err.contains("打ち切った"));
        assert!(!run("/nonexistent/cmd", &[], None, Duration::from_secs(1)).await.ok);
    }
}
