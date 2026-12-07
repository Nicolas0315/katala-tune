//! 各機体で調査スクリプトを走らせ、snapshot を返す（lib/collect.js と同じやり方）。WSL 内観測は台帳の `wsl: true` でのみ有効だが、停止との競合で起動する可能性がある。
//! macOS は固定の Rust サンプラーをローカルまたは SSH で実行する。
//! Windows: ssh（既定シェルは Git Bash）で ~/.katala-tune/ に置いて PowerShell 5.1 で実行。この機体が Windows ならローカルで実行。

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::db::now_ms;
use crate::js;
use crate::nodes::Node;

/// PS 5.1 のため BOM 付き ASCII。バイトのまま渡す
pub const WIN_PROBE: &[u8] = include_bytes!("../../../probes/win_probe.ps1");
#[cfg(test)]
pub const WIN_LOGS: &[u8] = include_bytes!("../../../test/fixtures/reference/win_logs.ps1");
/// ログオンの記録（win_security）。win_logs.ps1 と合わせると取り込みのコマンド行（8191 バイト）に収まらないので別にする
#[cfg(test)]
pub const WIN_LOGONS: &[u8] = include_bytes!("../../../test/fixtures/reference/win_logons.ps1");

pub const SSH_OPTS: [&str; 11] =
    ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ControlMaster=no", "-o", "ControlPath=none"];
pub const BENCH_PY: &str = "import time,json,statistics as s\nr=[]\nfor _ in range(5):\n t=time.perf_counter();sum(i*i for i in range(3000000));r.append(round((time.perf_counter()-t)*1000,1))\nprint(json.dumps({'runs_ms':r,'median_ms':s.median(r)}))";
pub const BENCH_MARK: &str = "@@KATALA_TUNE_BENCH@@";

/// Finder・スタートメニューから起動すると PATH が最小なので、ssh・op-agent・python が見えるよう足す（main.js と同じ）
pub static PATH: LazyLock<std::ffi::OsString> = LazyLock::new(|| {
    let mut paths: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        paths.push(root.join("System32").join("OpenSSH"));
    } else {
        let home = crate::nodes::home();
        for p in ["/opt/homebrew/bin", "/usr/local/bin"] {
            paths.push(PathBuf::from(p));
        }
        paths.push(home.join(".local/bin"));
        paths.push(PathBuf::from("/usr/bin"));
        paths.push(PathBuf::from("/bin"));
    }
    std::env::join_paths(paths).unwrap_or_default()
});

/// 子プロセスを作る（PATH を足し、Windows ではコンソール窓を出さない）
pub fn command(cmd: &str) -> Command {
    // Git Bash を既定シェルにする機体では、標準 OpenSSH と Git 同梱版で
    // 非対話パイプの挙動が異なる。GUI と CLI で同じ実体を選ぶ。
    #[cfg(windows)]
    let cmd = if cmd == "ssh" {
        windows_ssh_program(std::env::var_os("ProgramFiles").as_deref(), std::env::var_os("SystemRoot").as_deref(), |p| p.is_file())
    } else {
        cmd.into()
    };
    let mut c = Command::new(cmd);
    c.env("PATH", &*PATH);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c
}

#[cfg(any(windows, test))]
fn windows_ssh_program(
    program_files: Option<&std::ffi::OsStr>,
    system_root: Option<&std::ffi::OsStr>,
    exists: impl Fn(&std::path::Path) -> bool,
) -> std::ffi::OsString {
    if let Some(dir) = program_files {
        let git = PathBuf::from(dir).join("Git").join("usr").join("bin").join("ssh.exe");
        if exists(&git) {
            return git.into_os_string();
        }
    }
    let native = system_root.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows")).join("System32").join("OpenSSH").join("ssh.exe");
    if exists(&native) { native.into_os_string() } else { "ssh".into() }
}

#[derive(Clone, Debug, Default)]
pub struct RunResult {
    /// 終了コード（シグナルで終わった・起動できなかったときは None。JS の null）
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

impl RunResult {
    pub fn code_str(&self) -> String {
        self.code.map_or_else(|| "null".into(), |c| c.to_string())
    }
}

/// 日本語版 Windows のコマンド（powercfg など）は CP932 で出力する。UTF-8 として読めなければ Shift_JIS で読む
pub fn decode(buf: &[u8]) -> String {
    match std::str::from_utf8(buf) {
        // TextDecoder('utf-8') と同じく先頭の BOM は落とす
        Ok(s) => s.strip_prefix('\u{FEFF}').unwrap_or(s).to_string(),
        Err(_) => encoding_rs::SHIFT_JIS.decode_without_bom_handling(buf).0.into_owned(),
    }
}

/// コマンドを実行し、標準入力に input を渡す。timeout を過ぎたら強制終了して `timeout <ms>ms` を err に足す
pub async fn run(cmd: &str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> RunResult {
    let mut c = command(cmd);
    c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return RunResult { code: None, out: String::new(), err: format!("Error: spawn {cmd} {e}") },
    };
    let mut stdin = child.stdin.take();
    let input = input.map(<[u8]>::to_vec).unwrap_or_default();
    let writer = tokio::spawn(async move {
        if let Some(si) = stdin.as_mut() {
            let _ = si.write_all(&input).await;
            let _ = si.shutdown().await;
        }
        drop(stdin);
    });
    let (out, read_out) = read_into_buffer(child.stdout.take());
    let (err, read_err) = read_into_buffer(child.stderr.take());
    let mut extra = String::new();
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(st) => st.ok(),
        Err(_) => {
            let _ = child.start_kill();
            extra.push_str(&format!("\ntimeout {}ms", timeout.as_millis()));
            child.wait().await.ok()
        }
    };
    // 孫プロセスがパイプを握り続けても止まらないよう、子が終わってから待つのは PIPE_GRACE まで。
    // 過ぎたら読み取り（と書き込み）を止め、それまでに読んだ分を返す
    let deadline = tokio::time::Instant::now() + PIPE_GRACE;
    for mut task in [writer, read_out, read_err] {
        if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
    let out = std::mem::take(&mut *lock_buf(&out));
    let err = std::mem::take(&mut *lock_buf(&err));
    RunResult { code: status.and_then(|s| s.code()), out: decode(&out), err: decode(&err) + &extra }
}

mod bounded;
pub use bounded::{BoundedResult, ProcessIdentity, ProcessReceipt, ProcessStop};
#[cfg(windows)]
mod windows;
#[cfg(any(windows, test))]
mod windows_pid_list;
#[cfg(windows)]
mod windows_pin;
#[cfg(windows)]
mod windows_quiescence;
#[cfg(windows)]
pub use windows::OwnedWindowsCompletion;
#[cfg(all(test, windows))]
pub(crate) use windows::windows_io_diagnostic as windows_test_io;
#[cfg(windows)]
pub use windows_pin::PinnedWindowsExecutable;

/// Read-only facts for this process; these diagnostics cannot issue an OS witness.
#[cfg(windows)]
pub fn current_windows_process_identity() -> std::io::Result<ProcessIdentity> {
    windows::current_process_identity()
}

/// Explicit process environment for a bounded transport invocation.
pub struct BoundedEnvironment<'a> {
    pub set: &'a [(&'a str, &'a str)],
    pub remove: &'a [&'a str],
}

pub async fn run_bounded(cmd: &str, args: &[String], input: &[u8], timeout: Duration, stdout_limit: usize, stderr_limit: usize) -> BoundedResult {
    run_bounded_with_env(cmd, args, input, timeout, stdout_limit, stderr_limit, &[]).await
}

pub async fn run_bounded_with_env(
    cmd: &str,
    args: &[String],
    input: &[u8],
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
    env: &[(&str, &str)],
) -> BoundedResult {
    run_bounded_with_env_clean(cmd, args, input, timeout, stdout_limit, stderr_limit, BoundedEnvironment { set: env, remove: &[] }).await
}

/// Run with explicit values while removing inherited variables that could alter
/// the target selected by a read-only collector.
pub async fn run_bounded_with_env_clean(
    cmd: &str,
    args: &[String],
    input: &[u8],
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
    environment: BoundedEnvironment<'_>,
) -> BoundedResult {
    let mut command = command(cmd);
    command.envs(environment.set.iter().copied());
    for key in environment.remove {
        command.env_remove(key);
    }
    command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    run_bounded_portable(command, input, timeout, stdout_limit, stderr_limit).await
}

/// Complete child environment for the standalone Windows backend. Nothing is
/// inherited implicitly; omit a key to remove it. Validation occurs before spawn.
#[cfg(windows)]
pub struct StandaloneWindowsEnvironment<'a> {
    entries: &'a [(std::ffi::OsString, std::ffi::OsString)],
}

#[cfg(windows)]
impl<'a> StandaloneWindowsEnvironment<'a> {
    pub fn new(entries: &'a [(std::ffi::OsString, std::ffi::OsString)]) -> Self {
        Self { entries }
    }
}

/// Native Windows diagnostic backend for an isolated single-spawner helper.
///
/// The caller must run before GUI/background initialization in its own process,
/// with no concurrent std/Tokio process launches. This function does not establish
/// that isolation and returns no acceptance witness. A receipt is diagnostic data.
/// The absolute deadline is preserved through setup and payload admission.
/// Command supplies only program, regular arguments and current directory. Any
/// Command environment set/remove entry is rejected; env_clear alone is allowed.
/// The mandatory complete environment is authoritative even with env_clear.
/// Stdio and process creation options belong to the backend.
#[cfg(windows)]
pub async fn run_standalone_windows_bounded(
    command: &std::process::Command,
    environment: StandaloneWindowsEnvironment<'_>,
    input: &[u8],
    deadline: Instant,
    stdout_limit: usize,
    stderr_limit: usize,
) -> BoundedResult {
    windows::run(command, environment.entries, input, deadline, stdout_limit, stderr_limit).await
}

/// Observe one pinned child tree from a dedicated single-spawner supervisor.
///
/// Command's program must exactly equal `pin.executable()`; the pin is the only
/// executable authority. Success retains the lease and actual Job/process handles
/// until its bound output is consumed. A serialized receipt cannot construct it.
/// The absolute deadline may shorten the pin's original deadline, never extend it.
/// This API does not establish caller isolation: use only before background/GUI
/// initialization in an independent supervisor observing the reader as its root.
/// Failure or cancellation requests owned-Job termination but cannot retain this
/// lease beyond the future if exit is unconfirmed. The independent outer owner
/// must retain its own lease through actual helper exit and its fixed deadline.
#[cfg(windows)]
#[allow(clippy::result_large_err)] // Preserve the complete diagnostic result on failure without an extra boxed transport type.
pub async fn run_owned_standalone_windows_bounded(
    pin: PinnedWindowsExecutable,
    command: &std::process::Command,
    environment: StandaloneWindowsEnvironment<'_>,
    input: &[u8],
    deadline: Instant,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<OwnedWindowsCompletion, BoundedResult> {
    windows::run_owned(pin, command, environment.entries, input, deadline, stdout_limit, stderr_limit).await
}

/// Metadata status policy, selected by the fixed Git operation rather than input.
#[cfg(windows)]
pub(crate) enum WindowsMetadataExitPolicy {
    ZeroOnly,
    MissingOrigin,
}

/// Reuse one retained artifact lease for all queries in an isolated native reader.
/// Each invocation still verifies its actual suspended image and owns its Job.
#[cfg(windows)]
#[allow(clippy::too_many_arguments, clippy::result_large_err)] // Existing bounded arguments plus the narrow metadata exit policy; preserve full diagnostics.
pub(crate) async fn run_shared_pinned_windows_metadata_bounded(
    pin: std::sync::Arc<PinnedWindowsExecutable>,
    command: &std::process::Command,
    environment: StandaloneWindowsEnvironment<'_>,
    input: &[u8],
    deadline: Instant,
    stdout_limit: usize,
    stderr_limit: usize,
    exit_policy: WindowsMetadataExitPolicy,
) -> Result<OwnedWindowsCompletion, BoundedResult> {
    windows::run_owned_shared(pin, command, environment.entries, input, deadline, stdout_limit, stderr_limit, exit_policy).await
}

pub(crate) async fn run_bounded_portable(mut command: Command, input: &[u8], timeout: Duration, stdout_limit: usize, stderr_limit: usize) -> BoundedResult {
    let Ok(mut child) = command.spawn() else {
        return BoundedResult { spawn_failed: true, ..Default::default() };
    };
    let input = input.to_vec();
    let mut stdin = child.stdin.take();
    let writer = tokio::spawn(async move {
        if let Some(pipe) = stdin.as_mut() {
            let _ = pipe.write_all(&input).await;
            let _ = pipe.shutdown().await;
        }
    });
    let (signal, mut exceeded) = tokio::sync::mpsc::channel(2);
    let (stdout, read_out) = read_bounded(child.stdout.take(), stdout_limit, signal.clone());
    let (stderr, read_err) = read_bounded(child.stderr.take(), stderr_limit, signal);
    let mut answer = BoundedResult::default();
    let status = tokio::select! {
        status = child.wait() => status.ok(),
        _ = tokio::time::sleep(timeout) => { answer.timed_out = true; let _ = child.start_kill(); child.wait().await.ok() },
        Some(()) = exceeded.recv() => { answer.output_limited = true; let _ = child.start_kill(); child.wait().await.ok() },
    };
    let deadline = tokio::time::Instant::now() + PIPE_GRACE;
    for mut task in [writer, read_out, read_err] {
        if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
    answer.output_limited |= exceeded.try_recv().is_ok();
    answer.code = status.and_then(|status| status.code());
    answer.stdout = std::mem::take(&mut *lock_buf(&stdout));
    answer.stderr = std::mem::take(&mut *lock_buf(&stderr));
    answer
}

fn read_bounded<R: AsyncRead + Unpin + Send + 'static>(pipe: Option<R>, limit: usize, signal: tokio::sync::mpsc::Sender<()>) -> (SharedBuf, JoinHandle<()>) {
    let output = Arc::new(Mutex::new(Vec::new()));
    let buffer = Arc::clone(&output);
    let task = tokio::spawn(async move {
        let Some(mut pipe) = pipe else {
            return;
        };
        let mut chunk = [0u8; 8192];
        while let Ok(count) = pipe.read(&mut chunk).await {
            if count == 0 {
                break;
            }
            let overflow = {
                let mut bytes = lock_buf(&buffer);
                let room = limit.saturating_sub(bytes.len());
                bytes.extend_from_slice(&chunk[..count.min(room)]);
                count > room
            };
            if overflow {
                let _ = signal.try_send(());
                break;
            }
        }
    });
    (output, task)
}

pub type RunFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = RunResult> + Send + 'a>>;

/// 子プロセスの実行口。本物は [`System`]、テストは偽の ssh に差し替える（呼び出しを数え、台本どおりの結果を返す）
///
/// この機体（local）での実行も同じ口を通す。既定の実装は `run` に `local:script` などの名前で渡すので、
/// 偽の実行器は本物のローカル実行に迂回されず、呼び出しを数えられる。[`System`] だけが本物のローカル実行をする
pub trait Runner: Send + Sync {
    fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, timeout: Duration) -> RunFuture<'a>;

    /// ローカルの短いスクリプト（actions 用）
    fn local_script<'a>(&'a self, text: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(async move { self.run("local:script", &[text.to_string()], None, timeout).await })
    }
    /// ローカルで PowerShell スクリプトを実行する（Windows のローカル調査）
    fn local_powershell_file<'a>(&'a self, script: &'a [u8], params: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(async move { self.run("local:powershell", &[params.to_string()], Some(script), timeout).await })
    }
    /// ローカルで python を実行する（Windows のローカル調査のベンチ）
    fn local_python<'a>(&'a self, code: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(async move { self.run("local:python", &[code.to_string()], None, timeout).await })
    }
    fn action_exchange<'a>(&'a self, _node: &'a Node, _helper_sha256: &'a str, _body: &'a [u8], _timeout: Duration) -> RunFuture<'a> {
        Box::pin(async { RunResult { code: Some(9), out: String::new(), err: "KT2 action exchange is unavailable; operation refused".into() } })
    }
    /// Windows probe は固定 helper 専用の有限 transport だけを通す。
    fn probe_exchange<'a>(&'a self, _node: &'a Node, _helper_sha256: &'a str, _benchmark: bool, _network: bool, _observe_wsl: bool) -> RunFuture<'a> {
        Box::pin(async { RunResult { code: Some(9), out: String::new(), err: "Windows probe exchange is unavailable; collection refused".into() } })
    }
}

/// 本物の子プロセスを起こす
pub struct System;

impl Runner for System {
    fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, timeout: Duration) -> RunFuture<'a> {
        Box::pin(run(cmd, args, input, timeout))
    }
    fn local_script<'a>(&'a self, text: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(local::script(text, timeout))
    }
    fn local_powershell_file<'a>(&'a self, script: &'a [u8], params: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(local::powershell_file(script, params, timeout))
    }
    fn local_python<'a>(&'a self, code: &'a str, timeout: Duration) -> RunFuture<'a> {
        Box::pin(local::python(code, timeout))
    }
    fn action_exchange<'a>(&'a self, node: &'a Node, helper_sha256: &'a str, body: &'a [u8], timeout: Duration) -> RunFuture<'a> {
        Box::pin(action_exchange_system(node, helper_sha256, body, timeout))
    }
    fn probe_exchange<'a>(&'a self, node: &'a Node, helper_sha256: &'a str, benchmark: bool, network: bool, observe_wsl: bool) -> RunFuture<'a> {
        Box::pin(probe_exchange_system(node, helper_sha256, benchmark, network, observe_wsl))
    }
}

#[cfg(any(windows, test))]
fn windows_probe_args(helper_sha256: &str, benchmark: bool, network: bool, observe_wsl: bool) -> Vec<String> {
    vec![
        "windows-probe-v1".into(),
        "--helper-sha256".into(),
        helper_sha256.into(),
        "--benchmark".into(),
        u8::from(benchmark).to_string(),
        "--network".into(),
        u8::from(network).to_string(),
        "--observe-wsl".into(),
        u8::from(observe_wsl).to_string(),
        "--budget-ms".into(),
        "120000".into(),
    ]
}

#[cfg(any(windows, test))]
fn local_probe_path(bin: &std::path::Path) -> Result<PathBuf, &'static str> {
    if !bin.is_absolute() || bin.components().any(|part| matches!(part, std::path::Component::CurDir | std::path::Component::ParentDir)) {
        return Err("Windows probe helper path is invalid; collection refused");
    }
    Ok(bin.join("tune.exe"))
}

async fn probe_exchange_system(node: &Node, helper_sha256: &str, benchmark: bool, network: bool, observe_wsl: bool) -> RunResult {
    if node.refusal().is_some() || !crate::db::is_lower_hex(helper_sha256, 64) {
        return RunResult { code: Some(9), out: String::new(), err: "Windows probe request is invalid; collection refused".into() };
    }
    if node.local {
        #[cfg(windows)]
        {
            let args = windows_probe_args(helper_sha256, benchmark, network, observe_wsl);
            let helper = match local_probe_path(&crate::helpers::bin_dir()) {
                Ok(helper) => helper,
                Err(error) => return RunResult { code: Some(9), out: String::new(), err: error.into() },
            };
            let Some(helper) = helper.to_str() else {
                return RunResult { code: Some(9), out: String::new(), err: "Windows probe helper path is invalid; collection refused".into() };
            };
            return probe_exchange_command(command(helper), &args).await;
        }
        #[cfg(not(windows))]
        return RunResult { code: Some(9), out: String::new(), err: "Windows probe is unavailable on this platform".into() };
    }
    let remote = format!(
        r#"exec "$HOME/.katala-tune/bin/tune.exe" windows-probe-v1 --helper-sha256 {helper_sha256} --benchmark {} --network {} --observe-wsl {} --budget-ms 120000"#,
        u8::from(benchmark),
        u8::from(network),
        u8::from(observe_wsl)
    );
    if let Some(refusal) = remote_command_refusal(node, &remote) {
        let err = format!("Windows probe reason={}: {}; collection refused", refusal.token(), refusal.describe());
        return RunResult { code: Some(9), out: String::new(), err };
    }
    let mut command = command("ssh");
    command.args(node_ssh_args(node, &remote));
    probe_exchange_command(command, &[]).await
}

async fn probe_exchange_command(mut command: Command, args: &[String]) -> RunResult {
    command.args(args);
    probe_exchange_command_until(command, tokio::time::Instant::now() + Duration::from_secs(135)).await
}

/// Fixed Windows probe transport.  Unlike generic `run_bounded_portable`, a
/// probe is successful only when its own child has exited zero *and* stdin,
/// stdout and stderr have all completed before one monotonic deadline.
async fn probe_exchange_command_until(mut command: Command, deadline: tokio::time::Instant) -> RunResult {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    // Leave a bounded cleanup interval inside the one absolute deadline.  A
    // failed root must be killed and reaped; expiry may never add grace after
    // the 135-second contract.
    let now = tokio::time::Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    let cleanup = (remaining / 4).min(Duration::from_secs(1));
    let work_deadline = deadline.checked_sub(cleanup).unwrap_or(deadline);
    let Ok(mut child) = command.spawn() else {
        return RunResult { code: Some(9), out: String::new(), err: "Windows probe transport outcome unverified".into() };
    };
    let stdin = child.stdin.take();
    let stdin_ok = tokio::time::timeout_at(work_deadline, async move {
        if let Some(mut pipe) = stdin {
            pipe.shutdown().await.map_err(|_| ())?;
        }
        Ok::<(), ()>(())
    })
    .await
    .ok()
    .and_then(Result::ok)
    .is_some();
    let mut stdout_task = tokio::spawn(read_probe_pipe(child.stdout.take(), 1_048_576));
    let mut stderr_task = tokio::spawn(read_probe_pipe(child.stderr.take(), 65_536));
    let waited = tokio::time::timeout_at(work_deadline, child.wait()).await;
    let out_read = tokio::time::timeout_at(work_deadline, &mut stdout_task).await;
    let err_read = tokio::time::timeout_at(work_deadline, &mut stderr_task).await;
    let expired = waited.is_err() || out_read.is_err() || err_read.is_err();
    let pipe_failed = matches!(&out_read, Ok(Err(_) | Ok(Err(())))) || matches!(&err_read, Ok(Err(_) | Ok(Err(()))));
    let status = waited.ok().and_then(Result::ok);
    let stdout = out_read.ok().and_then(Result::ok).and_then(Result::ok);
    let stderr = err_read.ok().and_then(Result::ok).and_then(Result::ok);
    if !stdin_ok || status.as_ref().and_then(|value| value.code()) != Some(0) || stdout.is_none() || stderr.is_none() {
        stdout_task.abort();
        stderr_task.abort();
        let _ = child.start_kill();
        let _ = tokio::time::timeout_at(deadline, child.wait()).await;
        // Classify only complete, bounded SSH diagnostics; raw host/user/path
        // strings never leave this failure path.
        let kind = if pipe_failed {
            "error"
        } else if expired {
            "timeout"
        } else if status.as_ref().and_then(|v| v.code()) == Some(255)
            && stdout.is_some()
            && let Some(stderr) = stderr.as_ref()
        {
            classify_failure(&RunResult { code: Some(255), out: String::new(), err: decode(stderr) })
        } else {
            "error"
        };
        return RunResult { code: Some(9), out: String::new(), err: format!("Windows probe failure={kind}") };
    }
    RunResult { code: Some(0), out: decode(&stdout.unwrap()), err: decode(&stderr.unwrap()) }
}

/// EOF is part of the proof: a missing pipe, I/O error, or `limit + 1` byte
/// invalidates the entire exchange and callers discard even valid JSON prefixes.
async fn read_probe_pipe<R: AsyncRead + Unpin>(pipe: Option<R>, limit: usize) -> Result<Vec<u8>, ()> {
    let Some(mut pipe) = pipe else { return Err(()) };
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = pipe.read(&mut chunk).await.map_err(|_| ())?;
        if count == 0 {
            return Ok(output);
        }
        if output.len().checked_add(count).is_none_or(|size| size > limit) {
            return Err(());
        }
        output.extend_from_slice(&chunk[..count]);
    }
}

async fn action_exchange_system(node: &Node, helper_sha256: &str, body: &[u8], timeout: Duration) -> RunResult {
    if let Some(err) = node.refusal() {
        return RunResult { code: Some(9), out: String::new(), err };
    }
    if body.is_empty() || body.len() > 65_536 || !crate::db::is_lower_hex(helper_sha256, 64) {
        return RunResult { code: Some(9), out: String::new(), err: "KT2 action request is invalid; operation refused".into() };
    }
    if node.local {
        #[cfg(windows)]
        {
            let helper = match local_probe_path(&crate::helpers::bin_dir()) {
                Ok(helper) => helper,
                Err(error) => return RunResult { code: Some(9), out: String::new(), err: error.into() },
            };
            let Some(helper) = helper.to_str() else {
                return RunResult { code: Some(9), out: String::new(), err: "Windows action helper path is invalid; operation refused".into() };
            };
            let mut c = command(helper);
            c.args(["windows-action-receiver-v2", "--helper-sha256", helper_sha256, "--budget-ms", "25000"]);
            return action_exchange_command(c, body, timeout).await;
        }
        #[cfg(not(windows))]
        return RunResult { code: Some(9), out: String::new(), err: "Windows action receiver is unavailable on this platform".into() };
    }
    let remote_command = format!(r#"exec "$HOME/.katala-tune/bin/tune.exe" windows-action-receiver-v2 --helper-sha256 {helper_sha256} --budget-ms 25000"#);
    if let Some(refusal) = remote_command_refusal(node, &remote_command) {
        let err = format!("KT2 action reason={}: {}; operation refused", refusal.token(), refusal.describe());
        return RunResult { code: Some(9), out: String::new(), err };
    }
    let mut c = command("ssh");
    c.args(node_ssh_args(node, &remote_command));
    action_exchange_command(c, body, timeout).await
}

fn canonical_usize(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed = value.parse::<usize>().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionStderrError {
    Missing,
    Io,
    Limit,
    Task,
}

/// Unlike the generic collector, KT2 requires a real EOF, not just a stopped
/// reader. Keep this proof separate so other collection policies stay unchanged.
struct ActionStderr {
    task: Option<JoinHandle<Result<(), ActionStderrError>>>,
    result: Option<Result<(), ActionStderrError>>,
}

impl ActionStderr {
    fn new<R: AsyncRead + Unpin + Send + 'static>(pipe: Option<R>) -> Self {
        let task = tokio::spawn(async move {
            let Some(mut pipe) = pipe else { return Err(ActionStderrError::Missing) };
            let mut count = 0usize;
            let mut chunk = [0u8; 8192];
            loop {
                let size = pipe.read(&mut chunk).await.map_err(|_| ActionStderrError::Io)?;
                if size == 0 {
                    return Ok(());
                }
                count += size;
                if count > 65_536 {
                    return Err(ActionStderrError::Limit);
                }
            }
        });
        Self { task: Some(task), result: None }
    }

    /// Poll stderr failure before each protocol operation, including the first
    /// REQUEST write. Successful EOF may arrive before READY and is retained.
    async fn guard<F: std::future::Future>(&mut self, operation: F) -> Result<F::Output, ActionStderrError> {
        tokio::pin!(operation);
        if let Some(task) = self.task.as_mut() {
            tokio::select! {
                biased;
                result = task => {
                    self.task = None;
                    self.result = Some(result.map_err(|_| ActionStderrError::Task).and_then(|result| result));
                }
                result = &mut operation => return Ok(result),
            }
        }
        self.result.unwrap_or(Ok(()))?;
        Ok(operation.await)
    }

    async fn finish(&mut self) -> Result<(), ActionStderrError> {
        if let Some(task) = self.task.as_mut() {
            let result = task.await;
            self.task = None;
            self.result = Some(result.map_err(|_| ActionStderrError::Task).and_then(|result| result));
        }
        self.result.unwrap_or(Err(ActionStderrError::Task))
    }

    async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for ActionStderr {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn action_exchange_failure(child: &mut tokio::process::Child, read_err: &mut ActionStderr, committed: bool, message: &str) -> RunResult {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(PIPE_GRACE, child.wait()).await;
    read_err.stop().await;
    RunResult { code: Some(if committed { 7 } else { 9 }), out: String::new(), err: message.into() }
}

/// Finite KT2 controller exchange. This is intentionally separate from `run`:
/// generic commands can write stdin eagerly, while this transport must wait for READY.
async fn action_exchange_command(mut c: Command, body: &[u8], timeout: Duration) -> RunResult {
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = match c.spawn() {
        Ok(v) => v,
        Err(e) => return RunResult { code: Some(9), out: String::new(), err: format!("KT2 spawn failed: {e}") },
    };
    let start = tokio::time::Instant::now();
    let end = start + timeout.min(Duration::from_secs(40));
    let ready_end = (start + Duration::from_secs(15)).min(end);
    let Some(mut stdin) = child.stdin.take() else {
        return RunResult { code: Some(9), out: String::new(), err: "KT2 stdin unavailable; operation refused".into() };
    };
    let Some(mut stdout) = child.stdout.take() else {
        return RunResult { code: Some(9), out: String::new(), err: "KT2 stdout unavailable; operation refused".into() };
    };
    let mut read_err = ActionStderr::new(child.stderr.take());
    let mut header = Vec::new();
    let mut one = [0u8; 1];
    let ready = async {
        while header.len() < 256 {
            if stdout.read_exact(&mut one).await.is_err() {
                return None;
            }
            if one[0] == b'\n' {
                return std::str::from_utf8(&header).ok().map(str::to_owned);
            }
            if !one[0].is_ascii() || one[0] == b'\r' {
                return None;
            }
            header.push(one[0]);
        }
        None
    };
    let ready = match tokio::time::timeout_at(ready_end, read_err.guard(ready)).await.ok().and_then(Result::ok).flatten() {
        Some(v) => v,
        None => {
            return action_exchange_failure(&mut child, &mut read_err, false, "KT2 READY unavailable; operation refused").await;
        }
    };
    let Some(nonce) = ready.strip_prefix("KT2 READY ").filter(|v| crate::db::is_lower_hex(v, 64)) else {
        return action_exchange_failure(&mut child, &mut read_err, false, "KT2 READY invalid; operation refused").await;
    };
    let hash = crate::db::sha256_hex(body);
    let request = format!("KT2 REQUEST {nonce} {} {hash}\n", body.len());
    // The remote receiver can observe any part of this frame. From this point on,
    // a local transport failure cannot prove that the action did not run.
    let mut committed = false;
    if !matches!(
        tokio::time::timeout_at(
            end,
            read_err.guard(async {
                committed = true;
                stdin.write_all(request.as_bytes()).await?;
                stdin.write_all(body).await?;
                stdin.shutdown().await
            })
        )
        .await,
        Ok(Ok(Ok(())))
    ) {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 request outcome unverified").await;
    }
    drop(stdin);
    let mut result_header = Vec::new();
    let read_result_header = async {
        while result_header.len() < 256 {
            stdout.read_exact(&mut one).await?;
            if one[0] == b'\n' {
                return Ok::<(), std::io::Error>(());
            }
            if !one[0].is_ascii() || one[0] == b'\r' {
                return Err(std::io::Error::other("bad header"));
            }
            result_header.push(one[0]);
        }
        Err(std::io::Error::other("long header"))
    };
    if !matches!(tokio::time::timeout_at(end, read_err.guard(read_result_header)).await, Ok(Ok(Ok(())))) {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result outcome unverified").await;
    }
    let Ok(result_header) = std::str::from_utf8(&result_header) else {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result invalid").await;
    };
    let fields: Vec<_> = result_header.split(' ').collect();
    if fields.len() != 7 || fields[0] != "KT2" || fields[1] != "RESULT" || fields[2] != nonce || fields[3] != hash {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result invalid").await;
    }
    let code = fields[4].parse::<i32>().ok().filter(|v| fields[4] == v.to_string() && matches!(*v, 0 | 3 | 4 | 5 | 6 | 7 | 8 | 9));
    let a = canonical_usize(fields[5]);
    let b = canonical_usize(fields[6]);
    let (Some(code), Some(a), Some(b)) = (code, a, b) else { return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result invalid").await };
    if a > 65536 || b > 65536 {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result invalid").await;
    }
    let mut payload = vec![0; a + b];
    let mut trailing = [0u8; 1];
    let complete = async {
        stdout.read_exact(&mut payload).await?;
        let n = stdout.read(&mut trailing).await?;
        if n == 0 { Ok(()) } else { Err(std::io::Error::other("surplus")) }
    };
    if !matches!(tokio::time::timeout_at(end, read_err.guard(complete)).await, Ok(Ok(Ok(())))) {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 result outcome unverified").await;
    }
    let status = tokio::time::timeout_at(end, read_err.guard(child.wait())).await.ok().and_then(Result::ok).and_then(Result::ok);
    let stderr_complete = matches!(tokio::time::timeout_at(end, read_err.finish()).await, Ok(Ok(())));
    if !status.is_some_and(|s| s.code() == Some(0)) || !stderr_complete {
        return action_exchange_failure(&mut child, &mut read_err, committed, "KT2 ssh closure unverified").await;
    }
    RunResult { code: Some(code), out: decode(&payload[..a]), err: decode(&payload[a..]) }
}

/// 失敗の理由を、画面と判定が使える種類に分ける（lib/collect.js の classifyFailure と同じ）。
/// timeout: 接続はできたが、こちらの打ち切り（run が足す `timeout <ms>ms`）まで終わらなかった。
/// unreachable: ssh が相手に届かない（名前が引けない・拒否・経路なし・接続の時間切れ）。auth: 鍵・ホスト鍵で入れない。error: それ以外
pub fn classify_failure(res: &RunResult) -> &'static str {
    match res.err.as_str() {
        "Windows probe failure=timeout" => return "timeout",
        "Windows probe failure=unreachable" => return "unreachable",
        "Windows probe failure=auth" => return "auth",
        "Windows probe failure=error" => return "error",
        _ => {}
    }
    static TIMEOUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"timeout \d+ms\s*$").expect("TIMEOUT"));
    static AUTH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)Permission denied|Host key verification failed|Authentication failed|Too many authentication failures").expect("AUTH")
    });
    static UNREACHABLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)Could not resolve hostname|Name or service not known|Connection refused|No route to host|Network is unreachable|Connection timed out|Operation timed out|Host is down|Connection reset|Connection closed by|kex_exchange_identification|banner exchange",
        )
        .expect("UNREACHABLE")
    });
    let text = format!("{}\n{}", res.err, res.out);
    if TIMEOUT.is_match(&res.err) {
        "timeout"
    } else if AUTH.is_match(&text) {
        "auth"
    } else if UNREACHABLE.is_match(&text) {
        "unreachable"
    } else {
        "error"
    }
}

/// 失敗の種類の、画面に出す文言
pub fn reason_text(kind: &str) -> &'static str {
    match kind {
        "timeout" => "時間切れ（接続後に応答が返らなかった）",
        "unreachable" => "接続できない（電源・ネットワーク・Host 名）",
        "auth" => "認証できない（鍵・ホスト鍵）",
        _ => "調査の失敗",
    }
}

/// 子が終わった後、孫プロセスが標準出力・標準エラーを握っていても待つ時間。
/// lib/collect.js が 'exit' から 'close' を待つ 500ms と揃える（同じコマンドなら Electron 版と Tauri 版で同じ出力を返す）。
/// 子が書いた分はパイプに残っていて終了の直後に読み切れるので、ここで切れるのは孫が後から書く分だけ
const PIPE_GRACE: Duration = Duration::from_millis(500);

type SharedBuf = Arc<Mutex<Vec<u8>>>;

fn lock_buf(b: &SharedBuf) -> std::sync::MutexGuard<'_, Vec<u8>> {
    b.lock().unwrap_or_else(PoisonError::into_inner)
}

/// パイプを読み終わるまで共有のバッファへ貯めるタスク。止めても、それまでに読んだ分はバッファに残る
fn read_into_buffer<R: AsyncRead + Unpin + Send + 'static>(pipe: Option<R>) -> (SharedBuf, JoinHandle<()>) {
    let buf = SharedBuf::default();
    let b = buf.clone();
    let task = tokio::spawn(async move {
        let Some(mut p) = pipe else { return };
        let mut chunk = vec![0u8; 16 * 1024];
        while let Ok(n) = p.read(&mut chunk).await
            && n > 0
        {
            lock_buf(&b).extend_from_slice(&chunk[..n]);
        }
    });
    (buf, task)
}

/// 出力の最後の JSON 行（`{` で始まる行を後ろから読めるまで）
pub fn last_json_line(text: &str) -> Option<Value> {
    let lines: Vec<&str> = text.split('\n').map(|l| js::trim(l.strip_suffix('\r').unwrap_or(l))).filter(|l| l.starts_with('{')).collect();
    lines.iter().rev().find_map(|l| serde_json::from_str(l).ok())
}

/// この機体（アプリを動かしている機体）でのコマンド実行
pub mod local {
    use super::*;

    /// PowerShell スクリプトを一時ファイルに置いて実行する（Windows のローカル実行）
    pub async fn powershell_file(script: &[u8], params: &str, timeout: Duration) -> RunResult {
        let dir = std::env::temp_dir().join("katala-tune");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return RunResult { code: None, out: String::new(), err: e.to_string() };
        }
        let f = match write_unique(&dir, script) {
            Ok(f) => f,
            Err(e) => return RunResult { code: None, out: String::new(), err: e.to_string() },
        };
        let mut args: Vec<String> = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"].iter().map(|s| s.to_string()).collect();
        args.push(f.to_string_lossy().into_owned());
        args.extend(params.split(' ').filter(|s| !s.is_empty()).map(str::to_string));
        let r = run("powershell.exe", &args, None, timeout).await;
        let _ = std::fs::remove_file(&f);
        r
    }

    /// 一時ファイルを、同時に走る他の実行と重ならない名前で新しく作る（分析とログ取り込みは並行して動く）
    pub(crate) fn write_unique(dir: &std::path::Path, script: &[u8]) -> std::io::Result<PathBuf> {
        use std::io::Write;
        static SEQ: AtomicU64 = AtomicU64::new(0);
        for _ in 0..16 {
            let f = dir.join(format!("p-{}-{}-{}.ps1", std::process::id(), now_ms(), SEQ.fetch_add(1, Ordering::Relaxed)));
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&f) {
                Ok(mut h) => {
                    h.write_all(script)?;
                    return Ok(f);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "一時ファイルの名前を作れない"))
    }

    pub async fn python(code: &str, timeout: Duration) -> RunResult {
        if cfg!(windows) {
            run("python", &["-c".into(), code.into()], None, timeout).await
        } else {
            run("/usr/bin/env", &["python3".into(), "-c".into(), code.into()], None, timeout).await
        }
    }

    /// ローカルの短いスクリプト（actions 用）。macOS は sh、Windows は PowerShell
    pub async fn script(text: &str, timeout: Duration) -> RunResult {
        if cfg!(windows) {
            run("powershell.exe", &["-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), text.into()], None, timeout).await
        } else {
            run("/bin/sh", &["-c".into(), text.into()], None, timeout).await
        }
    }
}

pub fn ssh_args(alias: &str, remote: &str) -> Vec<String> {
    let mut a: Vec<String> = SSH_OPTS.iter().map(|s| s.to_string()).collect();
    a.push(alias.into());
    a.push(remote.into());
    a
}

/// 機体の台帳設定に合わせてリモートコマンドを包んだ ssh の引数
pub fn node_ssh_args(node: &Node, remote: &str) -> Vec<String> {
    ssh_args(&node.alias, &remote_command(node, remote))
}

pub(crate) fn strict_node_ssh_args(node: &Node, remote: &str) -> Vec<String> {
    let mut args = node_ssh_args(node, remote);
    args.insert(args.len() - 2, "--".into());
    args.splice(
        0..0,
        ["-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no"].map(String::from),
    );
    args
}

/// Windows の OpenSSH の既定シェル（台帳の `ssh_shell`）。省略時は Git Bash とみなす
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteShell {
    Bash,
    PowerShell,
    Cmd,
}

pub fn remote_shell(node: &Node) -> RemoteShell {
    if !node.is_windows() {
        return RemoteShell::Bash;
    }
    match node.get("ssh_shell").and_then(Value::as_str).map(str::to_ascii_lowercase).as_deref() {
        Some("powershell") => RemoteShell::PowerShell,
        Some("cmd") => RemoteShell::Cmd,
        _ => RemoteShell::Bash,
    }
}

fn is_shell_neutral_command(remote: &str) -> bool {
    remote.bytes().all(|b| b.is_ascii_alphanumeric() || b" .-_=+/".contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCommandRefusal {
    CmdNonNeutralCommand,
}

impl RemoteCommandRefusal {
    pub fn token(self) -> &'static str {
        match self {
            Self::CmdNonNeutralCommand => "cmd-non-neutral-command",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::CmdNonNeutralCommand => "the node's configured shell is cmd, which cannot deliver non-neutral commands",
        }
    }
}

/// Call at remote execution boundaries with the original, unwrapped command.
pub fn remote_command_refusal(node: &Node, remote: &str) -> Option<RemoteCommandRefusal> {
    (remote_shell(node) == RemoteShell::Cmd && !is_shell_neutral_command(remote)).then_some(RemoteCommandRefusal::CmdNonNeutralCommand)
}

/// For call sites whose remote command is non-neutral by construction
/// (fixed templates): the refusal remote_command_refusal would return
/// for any such command on this node.
pub fn fixed_command_refusal(node: &Node) -> Option<RemoteCommandRefusal> {
    (remote_shell(node) == RemoteShell::Cmd).then_some(RemoteCommandRefusal::CmdNonNeutralCommand)
}

const GIT_BASH: &str = r"C:\Program Files\Git\bin\bash.exe";

/// 送るコマンドは Git Bash の構文で書いている。既定シェルが PowerShell / cmd の Windows 機では、
/// 本文を base64 にして Git Bash へ渡す。標準入出力はバイト列のまま子へ継承させる（PowerShell の
/// パイプラインを通すと出力が文字列に変換されるので、Start-Process -NoNewWindow で継承させる）。
/// どのシェルでも同じ意味になる文字だけのコマンド（`powershell.exe … -EncodedCommand …` など）は包まない
pub fn remote_command(node: &Node, remote: &str) -> String {
    let shell = remote_shell(node);
    if shell == RemoteShell::Bash || is_shell_neutral_command(remote) {
        return remote.to_string();
    }
    let b64 = crate::logs::base64(remote.as_bytes());
    match shell {
        RemoteShell::PowerShell => format!(
            "$p=Start-Process -FilePath '{GIT_BASH}' -ArgumentList '-c \"source <(echo {b64}|base64 -d)\"' -NoNewWindow -Wait -PassThru; exit $p.ExitCode"
        ),
        RemoteShell::Cmd => format!("\"{GIT_BASH}\" -c \"source <(echo {b64}|base64 -d)\""),
        RemoteShell::Bash => unreachable!(),
    }
}

/// 調査スクリプトへの印。benchmark = false（台帳の "benchmark": false）でベンチマークを省き、
/// network = false（台帳の "network": false）でネットワークとセキュリティ（netsec）を集めない（lib/collect.js と同じ）
fn mac_probe_flags(benchmark: bool, network: bool) -> Vec<String> {
    let mut f = Vec::new();
    if !benchmark {
        f.push("--skip-benchmark".to_string());
    }
    if !network {
        f.push("nonet".to_string());
    }
    f
}

#[cfg(test)]
fn windows_ssh_command(benchmark: bool, network: bool, observe_wsl: bool) -> String {
    let hash = "a".repeat(64);
    format!(
        r#"exec "$HOME/.katala-tune/bin/tune.exe" windows-probe-v1 --helper-sha256 {hash} --benchmark {} --network {} --observe-wsl {} --budget-ms 120000"#,
        u8::from(benchmark),
        u8::from(network),
        u8::from(observe_wsl)
    )
}

/// 1台を調べる。戻り値は `{ node_id, ok, data | error, wall_s, at }`（collect.js と同じ形）。失敗には reason・reason_text が付く
pub async fn probe_node(node: &Node) -> Value {
    probe_node_with(&System, node).await
}

/// `probe_node` の子プロセスの実行口を差し替えられる版（テストは偽の ssh を渡す）
pub async fn probe_node_with(runner: &dyn Runner, node: &Node) -> Value {
    probe_with_cache(runner, node, None).await
}

#[derive(Clone)]
pub(crate) struct MeasuredCaches {
    at: i64,
    rows: Value,
}

impl MeasuredCaches {
    pub(crate) fn recent(node: &Node, data: &Value, snapshot_at: i64, now: i64) -> Option<Self> {
        let meta = &data["cache_measurement"];
        let at = meta["at"].as_i64()?;
        if data["cache_sizes_can_skip"] != true
            || meta["alias"] != node.alias
            || meta["local"] != node.local
            || at <= 0
            || snapshot_at > now
            || !(0..900_000).contains(&now.checked_sub(at)?)
        {
            return None;
        }
        let rows = data["caches"].as_array()?;
        rows.iter().any(|r| r["gb"].as_f64().is_some_and(|gb| gb >= 0.0)).then(|| Self { at, rows: data["caches"].clone() })
    }
}

// A remote login wrapper can return SSH status zero even after its child exited nonzero.
// Read the status on the machine which actually ran the sampler before accepting its JSON.
async fn remote_mac_snapshot(runner: &dyn Runner, node: &Node, program: &str, flags: &[String], limit: Duration) -> RunResult {
    let cmd = format!(r#"{program} {}; s=$?; printf '\nKT_MAC_SNAPSHOT_EXIT=%s\n' "$s" >&2; exit "$s""#, flags.join(" "));
    let mut result = runner.run("ssh", &node_ssh_args(node, &cmd), None, limit).await;
    if result.code == Some(0) {
        let marker = result.err.trim_end().rsplit_once('\n').map(|(_, last)| last).unwrap_or(result.err.trim_end());
        match marker.strip_prefix("KT_MAC_SNAPSHOT_EXIT=").and_then(|n| n.parse::<u8>().ok()) {
            Some(code) => result.code = Some(i32::from(code)),
            None => {
                result.code = Some(1);
                result.err.push_str("\nMac snapshot SSH completion status is missing");
            }
        }
    }
    result
}

async fn mac_snapshot(runner: &dyn Runner, node: &Node, flags: &[String], limit: Duration) -> RunResult {
    let started = Instant::now();
    let helper = node.local.then(crate::live::local_native_command);
    let mut options = Vec::new();
    if node.local
        && let Some(bin) = crate::helpers::bound_bin_dir()
    {
        options.extend(["--sensor-dir".into(), bin.to_string_lossy().into_owned()]);
    }
    options.extend_from_slice(flags);
    let unavailable = |r: &RunResult| matches!(r.code, Some(2 | 126 | 127));
    let mut result = if let Some(path) = &helper {
        let mut args = vec!["snapshot-native".into()];
        args.extend_from_slice(&options);
        runner.run(&path.to_string_lossy(), &args, None, limit).await
    } else {
        remote_mac_snapshot(runner, node, "~/.katala-tune/bin/tune-agent snapshot-native", flags, limit).await
    };
    if unavailable(&result) || (result.code.is_none() && helper.as_deref().is_some_and(crate::live::unavailable_native)) {
        let remaining = limit.saturating_sub(started.elapsed());
        if node.local {
            if let Ok(exe) = std::env::current_exe() {
                let mut args = vec!["--local-mac-snapshot".into()];
                args.extend(options);
                result = runner.run(&exe.to_string_lossy(), &args, None, remaining).await;
            }
        } else {
            result = remote_mac_snapshot(runner, node, "~/.katala-tune/bin/tune --local-mac-snapshot", flags, remaining).await;
        }
        if unavailable(&result) {
            result.err = "Mac snapshot requires a current Rust sampler. Install the macOS artifact with tune agent-push for this node, then retry.".into();
        }
    }
    result
}

async fn probe_with_cache(runner: &dyn Runner, node: &Node, cached: Option<MeasuredCaches>) -> Value {
    // 運用対象でない機体（retired など）には ssh も probe も実行しない。失敗ではなく「対象外」として返す
    if let Some(refused) = node.refusal() {
        return json!({ "node_id": node.id, "ok": false, "skipped": true, "reason": "excluded", "reason_text": refused, "error": refused, "at": now_ms() });
    }
    let started = Instant::now();
    let network = crate::netsec::enabled(&node.raw);
    let benchmark = node.get("benchmark") != Some(&Value::Bool(false));
    let observe_wsl = node.is_windows() && node.get("wsl") == Some(&Value::Bool(true));
    let res = if node.is_mac() {
        let deadline = Duration::from_secs(90);
        let mut flags = mac_probe_flags(benchmark, network);
        if cached.is_some() {
            flags.push("--skip-cache-sizes".into());
        }
        mac_snapshot(runner, node, &flags, deadline).await
    } else {
        match crate::actions::action_helper(node) {
            Ok(helper) => runner.probe_exchange(node, &helper, benchmark, network, observe_wsl).await,
            Err(error) => RunResult { code: Some(9), out: String::new(), err: error },
        }
    };
    let wall_s = started.elapsed().as_secs_f64();
    let (main, bench) = match res.out.split_once(&format!("\n{BENCH_MARK}\r\n")).or_else(|| res.out.split_once(&format!("\n{BENCH_MARK}\n"))) {
        Some((m, b)) => (m, Some(b)),
        None => (res.out.as_str(), None),
    };
    let Some(mut data) = (res.code == Some(0)).then(|| last_json_line(main)).flatten().filter(|data| data.as_object().is_some_and(|object| !object.is_empty()))
    else {
        let e = if !res.err.is_empty() {
            res.err.clone()
        } else if !res.out.is_empty() {
            res.out.clone()
        } else {
            format!("exit {}", res.code_str())
        };
        let reason = classify_failure(&res);
        return json!({ "node_id": node.id, "ok": false, "reason": reason, "reason_text": reason_text(reason), "error": js::slice16_tail(js::trim(&e), 800), "wall_s": wall_s, "at": now_ms() });
    };
    if let (Some(b), Value::Object(m)) = (bench, &mut data)
        && !js::truthy(m.get("bench"))
        && let Some(bj) = last_json_line(b)
    {
        m.insert("bench".into(), bj);
    }
    if node.is_mac() && data["probe"] == "mac" {
        let skipped = data.as_object_mut().and_then(|o| o.remove("cache_sizes_skipped")) == Some(Value::Bool(true));
        let at = if skipped {
            cached.map(|saved| {
                data["caches"] = saved.rows;
                saved.at
            })
        } else {
            data["caches"].is_array().then(now_ms)
        };
        if let Some(at) = at {
            data["cache_measurement"] = json!({"at":at,"reused":skipped,"alias":node.alias,"local":node.local});
        }
    }
    if !benchmark {
        data["bench"] = Value::Null;
        data["benchmark_skipped"] = Value::Bool(true);
    }
    if !crate::netsec::peers_enabled(&node.raw) {
        crate::netsec::drop_peers(&mut data);
    }
    json!({ "node_id": node.id, "ok": true, "data": data, "wall_s": wall_s, "at": now_ms() })
}

/// 全機体を並列に調べる。on_result は機体ごとに終わった順で呼ぶ。戻り値は台帳の順
pub async fn probe_all<F>(nodes: &[Node], on_result: F) -> Vec<Value>
where
    F: Fn(&Value) + Send + Sync + 'static,
{
    probe_all_with(std::sync::Arc::new(System), nodes, on_result).await
}

/// `probe_all` の子プロセスの実行口を差し替えられる版
pub async fn probe_all_with<F>(runner: std::sync::Arc<dyn Runner>, nodes: &[Node], on_result: F) -> Vec<Value>
where
    F: Fn(&Value) + Send + Sync + 'static,
{
    probe_all_cached(runner, nodes, HashMap::new(), on_result).await
}

pub(crate) async fn probe_all_cached<F>(runner: Arc<dyn Runner>, nodes: &[Node], mut caches: HashMap<String, MeasuredCaches>, on_result: F) -> Vec<Value>
where
    F: Fn(&Value) + Send + Sync + 'static,
{
    let on_result = std::sync::Arc::new(on_result);
    let (nodes, _excluded) = crate::nodes::partition(nodes);
    let nodes = nodes.as_slice();
    let mut set = tokio::task::JoinSet::new();
    for (i, n) in nodes.iter().cloned().enumerate() {
        let cb = on_result.clone();
        let runner = runner.clone();
        let cache = caches.remove(&n.id);
        set.spawn(async move {
            let r = probe_with_cache(runner.as_ref(), &n, cache).await;
            cb(&r);
            (i, r)
        });
    }
    let mut out: Vec<Option<Value>> = vec![None; nodes.len()];
    while let Some(j) = set.join_next().await {
        if let Ok((i, r)) = j {
            out[i] = Some(r);
        }
    }
    out.into_iter()
        .enumerate()
        .map(|(i, r)| {
            r.unwrap_or_else(|| {
                json!({ "node_id": nodes[i].id, "ok": false, "reason": "error", "reason_text": reason_text("error"), "error": "調査の途中で内部エラー", "at": now_ms() })
            })
        })
        .collect()
}

/// 機体でコマンドを実行する（actions 用）。ローカルならその OS のシェル、リモートは ssh
pub async fn exec_on(node: &Node, script: &str, timeout: Duration) -> RunResult {
    exec_on_with(&System, node, script, timeout).await
}

/// `exec_on` の子プロセスの実行口を差し替えられる版（変更操作のテストは偽の実行器を渡す）
pub async fn exec_on_with(runner: &dyn Runner, node: &Node, script: &str, timeout: Duration) -> RunResult {
    if let Some(err) = node.refusal() {
        return RunResult { code: None, out: String::new(), err };
    }
    if node.local {
        return runner.local_script(script, timeout).await;
    }
    if let Some(refusal) = remote_command_refusal(node, script) {
        let err = format!("台帳の SSH シェルが cmd のため、コマンドの実行を拒否しました（reason={}）", refusal.token());
        return RunResult { code: Some(9), out: String::new(), err };
    }
    runner.run("ssh", &node_ssh_args(node, script), None, timeout).await
}

/// `exec_on_with` の stdin 付き版。ローカル action が本文を黙って落とすことは許可しない。
pub async fn exec_on_with_input(runner: &dyn Runner, node: &Node, script: &str, input: &[u8], timeout: Duration) -> RunResult {
    if let Some(err) = node.refusal() {
        return RunResult { code: None, out: String::new(), err };
    }
    if node.local {
        return RunResult { code: None, out: String::new(), err: "ローカル action に stdin を渡す経路は未対応のため実行しない".into() };
    }
    if let Some(refusal) = remote_command_refusal(node, script) {
        let err = format!("台帳の SSH シェルが cmd のため、コマンドの実行を拒否しました（reason={}）", refusal.token());
        return RunResult { code: Some(9), out: String::new(), err };
    }
    runner.run("ssh", &node_ssh_args(node, script), Some(input), timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    // An OS read error / failed reader task without an OS child. The signal
    // places failure on either side of the first REQUEST operation.
    struct FailingActionStderr {
        signal: tokio::sync::oneshot::Receiver<()>,
        panic: bool,
    }

    impl AsyncRead for FailingActionStderr {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if std::future::Future::poll(std::pin::Pin::new(&mut self.signal), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            assert!(!self.panic, "synthetic stderr reader task failure");
            std::task::Poll::Ready(Err(std::io::Error::other("synthetic stderr read failure")))
        }
    }

    #[tokio::test]
    async fn kt2_stderr_rejects_io_and_join_errors_before_request() {
        for (panic, expected) in [(false, ActionStderrError::Io), (true, ActionStderrError::Task)] {
            let (signal, receiver) = tokio::sync::oneshot::channel();
            let mut stderr = ActionStderr::new(Some(FailingActionStderr { signal: receiver, panic }));
            signal.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !stderr.task.as_ref().unwrap().is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut committed = false;
            let result = stderr
                .guard(async {
                    committed = true;
                })
                .await;
            assert_eq!(result, Err(expected));
            assert!(!committed, "a failed reader cannot admit a REQUEST");
            assert_eq!(stderr.finish().await, Err(expected), "failure must never become EOF on a later check");
        }
    }

    #[tokio::test]
    async fn kt2_stderr_rejects_io_and_join_errors_during_request() {
        for (panic, expected) in [(false, ActionStderrError::Io), (true, ActionStderrError::Task)] {
            let (signal, receiver) = tokio::sync::oneshot::channel();
            let mut stderr = ActionStderr::new(Some(FailingActionStderr { signal: receiver, panic }));
            let mut committed = false;
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                stderr.guard(async {
                    committed = true;
                    signal.send(()).unwrap();
                    std::future::pending::<()>().await;
                }),
            )
            .await
            .unwrap();
            assert_eq!(result, Err(expected));
            assert!(committed, "the REQUEST has already started when its stderr fails");
            assert_eq!(stderr.finish().await, Err(expected));
        }
    }

    #[tokio::test]
    async fn kt2_stderr_requires_a_present_pipe_and_exact_cap_with_eof() {
        let mut missing = ActionStderr::new(None::<&[u8]>);
        assert_eq!(missing.finish().await, Err(ActionStderrError::Missing));
        for (size, expected) in [(0, Ok(())), (65_536, Ok(())), (65_537, Err(ActionStderrError::Limit))] {
            let mut stderr = ActionStderr::new(Some(std::io::Cursor::new(vec![b'z'; size])));
            assert_eq!(stderr.finish().await, expected);
        }
    }

    #[tokio::test]
    async fn kt2_stderr_cannot_complete_until_its_real_eof() {
        let (reader, writer) = tokio::io::duplex(64);
        let mut stderr = ActionStderr::new(Some(reader));
        assert!(tokio::time::timeout(Duration::from_millis(10), stderr.finish()).await.is_err());
        drop(writer);
        assert_eq!(stderr.finish().await, Ok(()));
        assert_eq!(stderr.guard(async { "valid payload" }).await, Ok("valid payload"));
    }

    #[derive(Default)]
    struct CaptureRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    #[tokio::test]
    async fn cache_size_refresh_preserves_vintage_missing_values_and_full_probe() {
        struct LegacyOrCurrent(bool);
        impl Runner for LegacyOrCurrent {
            fn run<'a>(&'a self, _: &'a str, args: &'a [String], _: Option<&'a [u8]>, _: Duration) -> RunFuture<'a> {
                Box::pin(async move {
                    let skip = args.last().unwrap().contains("--skip-cache-sizes");
                    let report = if skip {
                        json!({"probe":"mac","cache_sizes_skipped":true,"cache_sizes_can_skip":true})
                    } else {
                        json!({"probe":"mac","caches":[{"gb":12.5},{"gb":null}],"cache_sizes_can_skip":self.0})
                    };
                    RunResult { code: Some(0), out: report.to_string(), err: format!("KT_MAC_SNAPSHOT_EXIT={}", if skip && !self.0 { 2 } else { 0 }) }
                })
            }
        }
        let node = Node::from_value(&json!({"id":"n","alias":"mac","os":"macos"}), "other");
        let full = probe_node_with(&LegacyOrCurrent(true), &node).await;
        let d = &full["data"];
        let at = d["cache_measurement"]["at"].as_i64().unwrap();
        let cached = MeasuredCaches::recent(&node, d, at, at + 899_999).unwrap();
        let reused = probe_with_cache(&LegacyOrCurrent(true), &node, Some(cached.clone())).await;
        assert_eq!(reused["data"]["cache_measurement"]["at"], at);
        assert_eq!(reused["data"]["cache_measurement"]["reused"], true);
        assert_eq!(reused["data"]["caches"], d["caches"]);
        for now in [at - 1, at + 900_000] {
            assert!(MeasuredCaches::recent(&node, &reused["data"], at, now).is_none());
        }
        assert!(MeasuredCaches::recent(&node, &reused["data"], at + 600_000, at + 300_000).is_none());
        let mut missing = d.clone();
        missing["caches"] = json!([{"gb":null}]);
        assert!(MeasuredCaches::recent(&node, &missing, at, at).is_none());
        let mut changed = node.clone();
        changed.alias = "another".into();
        assert!(MeasuredCaches::recent(&changed, d, at, at).is_none());
        let downgraded = probe_with_cache(&LegacyOrCurrent(false), &node, Some(cached)).await;
        assert_eq!(downgraded["ok"], false);
        assert!(downgraded["error"].as_str().unwrap().contains("agent-push"));
        assert!(MeasuredCaches::recent(&node, &downgraded["data"], at, now_ms()).is_none());
    }

    #[tokio::test]
    async fn probe_rejects_failed_commands_with_json_and_empty_snapshots() {
        struct FixtureRunner(Option<i32>, &'static str);
        impl Runner for FixtureRunner {
            fn run<'a>(&'a self, _cmd: &'a str, _args: &'a [String], _input: Option<&'a [u8]>, _timeout: Duration) -> RunFuture<'a> {
                Box::pin(async move { RunResult { code: self.0, out: self.1.into(), err: "fixture collection failure".into() } })
            }
        }
        let node = Node::from_value(&json!({"id":"dev","os":"macos","network":false,"benchmark":false}), "test-host");
        for (code, text) in [(Some(255), r#"{"probe":"macos"}"#), (None, r#"{"probe":"macos"}"#), (Some(0), "{}")] {
            let result = probe_node_with(&FixtureRunner(code, text), &node).await;
            assert_eq!(result["ok"], false, "code={code:?}, text={text}");
            assert!(result.get("data").is_none());
        }
    }

    impl Runner for CaptureRunner {
        fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], _input: Option<&'a [u8]>, _timeout: Duration) -> RunFuture<'a> {
            let cmd = cmd.to_string();
            let args = args.to_vec();
            Box::pin(async move {
                self.calls.lock().unwrap().push((cmd, args));
                RunResult { code: Some(0), out: "{\"probe\":true}\n".into(), err: String::new() }
            })
        }
        fn probe_exchange<'a>(&'a self, _node: &'a Node, helper: &'a str, benchmark: bool, network: bool, observe_wsl: bool) -> RunFuture<'a> {
            let args = vec![helper.to_string(), benchmark.to_string(), network.to_string(), observe_wsl.to_string()];
            Box::pin(async move {
                self.calls.lock().unwrap().push(("probe".into(), args));
                RunResult { code: Some(0), out: "{\"probe\":true}\n".into(), err: String::new() }
            })
        }
    }

    #[tokio::test]
    async fn wsl_observation_requires_explicit_opt_in_for_local_and_remote_windows() {
        for local in [true, false] {
            for configured in [None, Some(false), Some(true)] {
                let mut value = json!({ "id": "win", "alias": "win", "os": "windows", "benchmark": false });
                value["action_helper"] = json!({ "schema": "katala-tune/action-helper/v2", "source_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "tune_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "manifest_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "run_id": 1, "attempt": 1 });
                if let Some(enabled) = configured {
                    value["wsl"] = json!(enabled);
                    if enabled {
                        value["network"] = json!(false);
                    }
                }
                if local {
                    value["local_hostname"] = json!("test-host");
                }
                let node = Node::from_value(&value, if local { "test-host" } else { "other-host" });
                let runner = CaptureRunner::default();
                let result = probe_node_with(&runner, &node).await;
                assert_eq!(result["ok"], true);
                let calls = runner.calls.lock().unwrap();
                assert_eq!(calls.len(), 1);
                let (cmd, args) = &calls[0];
                assert_eq!(cmd, "probe");
                assert_eq!(args[3] == "true", configured == Some(true), "local={local}, configured={configured:?}, args={args:?}");
                if configured == Some(true) {
                    assert_eq!(&args[1..], ["false", "false", "true"]);
                }
            }
        }
    }

    #[test]
    fn windows_ssh_prefers_git_independently_of_parent_path() {
        let programs = PathBuf::from("programs");
        let root = PathBuf::from("system");
        let git = programs.join("Git/usr/bin/ssh.exe");
        let native = root.join("System32/OpenSSH/ssh.exe");
        let selected = windows_ssh_program(Some(programs.as_os_str()), Some(root.as_os_str()), |p| p == git || p == native);
        assert_eq!(PathBuf::from(selected), git);
    }

    #[test]
    fn windows_ssh_falls_back_without_installing_or_changing_config() {
        let programs = PathBuf::from("programs");
        let root = PathBuf::from("system");
        let native = root.join("System32/OpenSSH/ssh.exe");
        assert_eq!(PathBuf::from(windows_ssh_program(Some(programs.as_os_str()), Some(root.as_os_str()), |p| p == native)), native);
        assert_eq!(windows_ssh_program(None, Some(root.as_os_str()), |_| false), std::ffi::OsString::from("ssh"));
    }

    #[test]
    fn decode_falls_back_to_cp932() {
        // 「電源」を CP932 で
        assert_eq!(decode(&[0x93, 0x64, 0x8C, 0xB9]), "電源");
        assert_eq!(decode("\u{FEFF}ok".as_bytes()), "ok");
    }

    #[test]
    fn last_json_line_skips_noise() {
        assert_eq!(last_json_line("noise\n{\"a\":1}\r\n{broken\n"), Some(json!({ "a": 1 })));
        assert_eq!(last_json_line("nothing"), None);
    }

    #[test]
    fn temp_scripts_never_collide() {
        let dir = std::env::temp_dir().join(format!("kt-unique-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = local::write_unique(&dir, b"a").unwrap();
        let b = local::write_unique(&dir, b"b").unwrap();
        assert_ne!(a, b);
        assert_eq!((std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap()), (b"a".to_vec(), b"b".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_benchmark_never_sends_fixed_computation() {
        let enabled = windows_ssh_command(true, true, false);
        assert!(enabled.contains("windows-probe-v1"));
        assert!(enabled.contains("--benchmark 1"));
        let disabled = windows_ssh_command(false, true, false);
        assert!(disabled.contains("--benchmark 0"));
        assert!(!disabled.contains("probe.ps1"));
        assert!(!disabled.contains(BENCH_MARK));
        assert!(!disabled.contains("3000000"));
        assert!(!disabled.contains("command -v python"));
        assert_eq!(mac_probe_flags(false, true), vec!["--skip-benchmark"]);
    }

    #[test]
    fn network_false_skips_netsec_independently_of_benchmark() {
        assert_eq!(mac_probe_flags(true, false), vec!["nonet"]);
        assert_eq!(mac_probe_flags(false, false), vec!["--skip-benchmark", "nonet"]);
        assert!(windows_ssh_command(true, false, false).contains("--network 0"));
        assert!(windows_ssh_command(true, false, false).contains("--benchmark 1"));
        assert!(windows_ssh_command(false, true, false).contains("--network 1"));
    }

    #[test]
    fn probes_are_embedded() {
        assert_eq!(&WIN_PROBE[..3], &[0xEF, 0xBB, 0xBF], "PS 5.1 のため BOM 付き");
        assert_eq!(&WIN_LOGONS[..3], &[0xEF, 0xBB, 0xBF], "PS 5.1 のため BOM 付き");
    }

    #[test]
    fn ssh_does_not_reuse_controlpersist_master() {
        assert!(SSH_OPTS.contains(&"-T"));
        assert!(SSH_OPTS.contains(&"ControlMaster=no"));
        assert!(SSH_OPTS.contains(&"ControlPath=none"));
    }

    #[tokio::test]
    async fn bounded_clean_environment_removes_git_checkout_overrides() {
        if cfg!(windows) {
            return;
        }
        let result = run_bounded_with_env_clean(
            "/usr/bin/env",
            &[],
            b"",
            Duration::from_secs(2),
            16 * 1024,
            1024,
            BoundedEnvironment {
                set: &[("GIT_DIR", "poisoned-directory"), ("GIT_CONFIG_COUNT", "1"), ("SAFE_BOUNDARY", "kept")],
                remove: &["GIT_DIR", "GIT_CONFIG_COUNT"],
            },
        )
        .await;
        assert_eq!(result.code, Some(0));
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(!output.contains("GIT_DIR="));
        assert!(!output.contains("GIT_CONFIG_COUNT="));
        assert!(output.contains("SAFE_BOUNDARY=kept"));
    }

    #[tokio::test]
    async fn run_passes_stdin_and_times_out() {
        if cfg!(windows) {
            return;
        }
        let r = run("/bin/sh", &["-c".into(), "cat".into()], Some(b"hello"), Duration::from_secs(5)).await;
        assert_eq!((r.code, r.out.as_str()), (Some(0), "hello"));
        let t = run("/bin/sh", &["-c".into(), "sleep 5".into()], None, Duration::from_millis(200)).await;
        assert_eq!(t.code, None);
        assert!(t.err.ends_with("timeout 200ms"));
        let missing = run("/nonexistent/cmd", &[], None, Duration::from_secs(1)).await;
        assert_eq!(missing.code, None);
        assert!(!missing.err.is_empty());
    }

    #[tokio::test]
    async fn run_keeps_output_when_a_grandchild_holds_the_pipes() {
        // 子はすぐ終わるが、孫が標準エラー（と標準入力）のパイプを数秒握り続ける
        #[cfg(windows)]
        let (cmd, args) = ("cmd.exe", vec!["/C".to_string(), "echo first& >&2 echo oops& start /b ping -n 9 127.0.0.1 >nul".to_string()]);
        #[cfg(not(windows))]
        let (cmd, args) = ("/bin/sh", vec!["-c".to_string(), "echo first; echo oops >&2; (sleep 5 &)".to_string()]);
        let started = Instant::now();
        let r = run(cmd, &args, None, Duration::from_secs(10)).await;
        // Windows の cmd は改行が CRLF なので、前後の空白を除いて比べる
        assert_eq!((r.code, r.out.trim(), r.err.trim()), (Some(0), "first", "oops"), "それまでに読んだ分は捨てない");
        assert!(started.elapsed() < Duration::from_secs(4), "孫の終わりを待たない: {:?}", started.elapsed());
    }

    #[tokio::test]
    async fn kt2_exchange_waits_for_ready_and_rejects_unverified_terminal_states() {
        if cfg!(windows) {
            return;
        }
        let nonce = "d".repeat(64);
        let body = b"action body";
        let hash = crate::db::sha256_hex(body);
        let fixture = |result_hash: &str, exit: i32, hold_eof: bool, reject_early_stdin: bool| {
            format!(
                r#"import hashlib,select,sys,time
if {reject_early_stdin}:
 r,_,_=select.select([sys.stdin.buffer],[],[],.15)
 if r: sys.exit(91)
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush()
line=sys.stdin.buffer.readline().decode('ascii').strip().split(' ')
body=sys.stdin.buffer.read()
if len(line)!=5 or line[:3]!=['KT2','REQUEST','{nonce}'] or int(line[3])!=len(body) or line[4]!=hashlib.sha256(body).hexdigest(): sys.exit(92)
sys.stdout.write('KT2 RESULT {nonce} {result_hash} 0 2 0\nok');sys.stdout.flush()
if {hold_eof}: time.sleep(2)
sys.exit({exit})"#,
                hold_eof = if hold_eof { "True" } else { "False" },
                reject_early_stdin = if reject_early_stdin { "True" } else { "False" },
            )
        };
        let run_fixture = |script: String, timeout: Duration| async move {
            let mut command = Command::new("/usr/bin/env");
            command.args(["python3", "-c", &script]);
            action_exchange_command(command, body, timeout).await
        };

        let valid = run_fixture(fixture(&hash, 0, false, true), Duration::from_secs(2)).await;
        assert_eq!((valid.code, valid.out.as_str(), valid.err.as_str()), (Some(0), "ok", ""));
        let wrong_hash = run_fixture(fixture(&"0".repeat(64), 0, false, true), Duration::from_secs(2)).await;
        assert_eq!(wrong_hash.code, Some(7));
        let ssh_nonzero = run_fixture(fixture(&hash, 255, false, true), Duration::from_secs(2)).await;
        assert_eq!(ssh_nonzero.code, Some(7));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held_eof = format!(
            r#"import hashlib,socket,sys,time
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush()
line=sys.stdin.buffer.readline().decode('ascii').strip().split(' ')
payload=sys.stdin.buffer.read()
if len(line)!=5 or line[:3]!=['KT2','REQUEST','{nonce}'] or int(line[3])!=len(payload) or line[4]!=hashlib.sha256(payload).hexdigest(): sys.exit(92)
s=socket.create_connection(('127.0.0.1',{port}));s.sendall(b'write-complete');s.close()
sys.stdout.write('KT2 RESULT {nonce} {hash} 0 0 0\n');sys.stdout.flush();time.sleep(3)"#,
        );
        let mut command = Command::new("/usr/bin/env");
        command.args(["python3", "-c", &held_eof]);
        let exchange = tokio::spawn(async move { action_exchange_command(command, body, Duration::from_secs(2)).await });
        let (mut confirmed, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await.unwrap().unwrap();
        let mut signal = [0; 14];
        confirmed.read_exact(&mut signal).await.unwrap();
        assert_eq!(&signal, b"write-complete");
        assert_eq!(exchange.await.unwrap().code, Some(7));
    }

    #[tokio::test]
    async fn kt2_exchange_rejects_closed_stdin_and_noncanonical_result_boundaries() {
        if cfg!(windows) {
            return;
        }
        let nonce = "e".repeat(64);
        let body = b"action body";
        let hash = crate::db::sha256_hex(body);
        let run_fixture = |script: String, timeout: Duration| async move {
            let mut command = Command::new("/usr/bin/env");
            command.args(["python3", "-c", &script]);
            action_exchange_command(command, body, timeout).await
        };
        let fixture = |fields: String, out: usize, err: usize, exit: i32, hold: bool| {
            format!(
                r#"import hashlib,sys,time
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush()
line=sys.stdin.buffer.readline().decode('ascii').strip().split(' ')
payload=sys.stdin.buffer.read()
if len(line)!=5 or line[:3]!=['KT2','REQUEST','{nonce}'] or int(line[3])!=len(payload) or line[4]!=hashlib.sha256(payload).hexdigest(): sys.exit(92)
sys.stdout.write('KT2 RESULT {fields}\n');sys.stdout.write('o'*{out});sys.stdout.flush()
sys.stderr.write('z'*{err});sys.stderr.flush()
if {hold}: time.sleep(2)
sys.exit({exit})"#,
                hold = if hold { "True" } else { "False" },
            )
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // The child confirms it actually closed FD 0 before it may emit READY.
        // The controller only then performs its one real pipe write.
        let closed_stdin = format!(
            r#"import os,socket,sys,time
os.close(0)
s=socket.create_connection(('127.0.0.1',{port}));s.sendall(b'closed');s.recv(1);s.close()
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush();time.sleep(.05)
sys.stdout.write('KT2 RESULT {nonce} {hash} 0 0 0\n');sys.stdout.flush()"#,
        );
        let mut command = Command::new("/usr/bin/env");
        command.args(["python3", "-c", &closed_stdin]);
        let exchange = tokio::spawn(async move { action_exchange_command(command, body, Duration::from_secs(2)).await });
        let (mut confirmed, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await.unwrap().unwrap();
        let mut signal = [0; 6];
        confirmed.read_exact(&mut signal).await.unwrap();
        assert_eq!(&signal, b"closed");
        confirmed.write_all(b"go").await.unwrap();
        assert_eq!(exchange.await.unwrap().code, Some(7));

        for fields in [
            format!("{nonce} {} 0 0 0", "0".repeat(64)),
            format!("{} {hash} 0 0 0", "f".repeat(64)),
            format!("{nonce} {hash} 0 00 0"),
            format!("{nonce} {hash} 0 65537 0"),
            format!("{nonce} {hash} 0 0 65537"),
        ] {
            assert_eq!(run_fixture(fixture(fields, 0, 0, 0, false), Duration::from_secs(2)).await.code, Some(7));
        }
        let duplicate = format!(
            r#"import hashlib,sys
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush()
line=sys.stdin.buffer.readline().decode('ascii').strip().split(' ');payload=sys.stdin.buffer.read()
if len(line)!=5 or line[4]!=hashlib.sha256(payload).hexdigest(): sys.exit(92)
sys.stdout.write('KT2 RESULT {nonce} {hash} 0 0 0\nKT2 RESULT {nonce} {hash} 0 0 0\n');sys.stdout.flush()"#,
        );
        assert_eq!(run_fixture(duplicate, Duration::from_secs(2)).await.code, Some(7));
        let exact = run_fixture(fixture(format!("{nonce} {hash} 0 65536 65536"), 131_072, 65_536, 0, false), Duration::from_secs(3)).await;
        assert_eq!(exact.code, Some(0));
        assert_eq!((exact.out.len(), exact.err.len()), (65_536, 65_536));
        assert_eq!(run_fixture(fixture(format!("{nonce} {hash} 0 0 0"), 0, 65_537, 0, false), Duration::from_secs(2)).await.code, Some(7));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held_stderr = format!(
            r#"import hashlib,os,socket,sys,time
sys.stdout.write('KT2 READY {nonce}\n');sys.stdout.flush()
line=sys.stdin.buffer.readline().decode('ascii').strip().split(' ')
payload=sys.stdin.buffer.read()
if len(line)!=5 or line[:3]!=['KT2','REQUEST','{nonce}'] or int(line[3])!=len(payload) or line[4]!=hashlib.sha256(payload).hexdigest(): sys.exit(92)
s=socket.create_connection(('127.0.0.1',{port}));s.sendall(b'write-complete');s.close()
sys.stdout.write('KT2 RESULT {nonce} {hash} 0 0 0\n');sys.stdout.flush();os.close(1)
sys.stderr.write('z');sys.stderr.flush();time.sleep(3)"#,
        );
        let mut command = Command::new("/usr/bin/env");
        command.args(["python3", "-c", &held_stderr]);
        let exchange = tokio::spawn(async move { action_exchange_command(command, body, Duration::from_secs(2)).await });
        let (mut confirmed, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await.unwrap().unwrap();
        let mut signal = [0; 14];
        confirmed.read_exact(&mut signal).await.unwrap();
        assert_eq!(&signal, b"write-complete");
        assert_eq!(exchange.await.unwrap().code, Some(7));
    }

    #[test]
    fn local_probe_uses_selected_helper_directory_and_rejects_relative_or_parent_paths() {
        let root = std::env::temp_dir().join("katala-qa-fixture");
        let bin = root.join("bin");
        assert_eq!(local_probe_path(&bin).unwrap(), bin.join("tune.exe"));
        assert!(local_probe_path(std::path::Path::new("relative/bin")).is_err());
        assert!(local_probe_path(&root.join("..").join("live-bin")).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fixed_windows_probe_launches_exact_arguments_with_empty_stdin() {
        use std::os::unix::fs::PermissionsExt;

        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!("kt-probe-argv-{}-{} 日本語", std::process::id(), crate::db::now_ms()));
        std::fs::create_dir(&root).unwrap();
        let fixture = Fixture(root.clone());
        let helper = root.join("tune.exe");
        std::fs::write(&helper, b"#!/bin/sh\nif IFS= read -r unexpected; then exit 8; fi\nprintf '%s\\n' \"$@\"\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let hash = "b".repeat(64);
        for benchmark in [false, true] {
            for network in [false, true] {
                for observe_wsl in [false, true] {
                    let args = windows_probe_args(&hash, benchmark, network, observe_wsl);
                    let result = probe_exchange_command(command(helper.to_str().unwrap()), &args).await;
                    assert_eq!(result.code, Some(0), "owned argv fixture must exit with stdin EOF");
                    assert_eq!(
                        result.out.lines().collect::<Vec<_>>(),
                        [
                            "windows-probe-v1",
                            "--helper-sha256",
                            hash.as_str(),
                            "--benchmark",
                            if benchmark { "1" } else { "0" },
                            "--network",
                            if network { "1" } else { "0" },
                            "--observe-wsl",
                            if observe_wsl { "1" } else { "0" },
                            "--budget-ms",
                            "120000",
                        ],
                        "the actual helper child must receive every closed argument in order"
                    );
                    assert!(result.err.is_empty());
                }
            }
        }
        drop(fixture);
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn windows_probe_preserves_closed_ssh_failure_classification() {
        for (diagnostic, expected) in [
            ("fixture-private: Permission denied (publickey).", "auth"),
            ("ssh: Could not resolve hostname fixture-private", "unreachable"),
            ("helper rejected fixture-private", "error"),
        ] {
            let mut command = Command::new("/usr/bin/env");
            command.args(["python3", "-c", "import sys; print('partial'); sys.stderr.write(sys.argv[1]); sys.exit(255)", diagnostic]);
            let r = probe_exchange_command_until(command, tokio::time::Instant::now() + Duration::from_secs(5)).await;
            assert_eq!(classify_failure(&r), expected);
            assert_eq!(r.code, Some(9));
            assert!(r.out.is_empty());
            assert!(!r.err.contains("fixture-private"));
        }
        let mut command = Command::new("/usr/bin/env");
        command.args(["python3", "-c", "import time; time.sleep(2)"]);
        let r = probe_exchange_command_until(command, tokio::time::Instant::now() + Duration::from_millis(100)).await;
        assert_eq!(classify_failure(&r), "timeout");
        assert!(r.out.is_empty());
    }

    #[tokio::test]
    async fn fixed_windows_probe_transport_requires_complete_eof_and_exact_caps() {
        if cfg!(windows) {
            return;
        }
        let run = |script: &str, deadline: Duration| {
            let script = script.to_string();
            async move {
                let mut command = Command::new("/usr/bin/env");
                command.args(["python3", "-c", &script]);
                probe_exchange_command_until(command, tokio::time::Instant::now() + deadline).await
            }
        };
        let stdout_exact = run("import sys;sys.stdout.write('x'*1048576)", Duration::from_secs(3)).await;
        assert_eq!(stdout_exact.code, Some(0));
        assert_eq!(stdout_exact.out.len(), 1_048_576);
        let stdout_plus = run("import sys;sys.stdout.write('x'*1048577)", Duration::from_secs(3)).await;
        assert_eq!((stdout_plus.code, stdout_plus.out.as_str()), (Some(9), ""));
        let stderr_exact = run("import sys;sys.stderr.write('x'*65536)", Duration::from_secs(3)).await;
        assert_eq!((stderr_exact.code, stderr_exact.err.len()), (Some(0), 65_536));
        let stderr_plus = run("import sys;print('{\\\"probe\\\":true}');sys.stderr.write('x'*65537)", Duration::from_secs(3)).await;
        assert_eq!((stderr_plus.code, stderr_plus.out.as_str()), (Some(9), ""));
        let dual_plus = run("import sys;sys.stdout.write('x'*1048577);sys.stderr.write('z'*65537)", Duration::from_secs(3)).await;
        assert_eq!((dual_plus.code, dual_plus.out.as_str()), (Some(9), ""));
        let nonzero_json = run("import sys;print('{\\\"probe\\\":true}');sys.exit(3)", Duration::from_secs(3)).await;
        assert_eq!((nonzero_json.code, nonzero_json.out.as_str()), (Some(9), ""));
        let held_eof = run("import os,time;\nif os.fork()==0: time.sleep(.3);os._exit(0)\nprint('{\\\"probe\\\":true}')", Duration::from_millis(80)).await;
        assert_eq!((held_eof.code, held_eof.out.as_str()), (Some(9), ""));
        let missing = probe_exchange_command_until(Command::new("/definitely-not-katala-probe"), tokio::time::Instant::now() + Duration::from_secs(1)).await;
        assert_eq!(missing.code, Some(9));
    }

    #[cfg(not(windows))]
    #[test]
    #[ignore = "owned native child for the probe timeout integration test"]
    fn probe_transport_ready_fixture() {
        use std::io::Write;
        let port: u16 = std::env::var("KATALA_TUNE_TEST_READY_PORT").unwrap().parse().unwrap();
        let mut ready = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        write!(ready, "{}", std::process::id()).unwrap();
        drop(ready);
        std::thread::sleep(Duration::from_secs(60));
    }

    #[tokio::test]
    async fn fixed_windows_probe_transport_kills_and_reaps_its_ready_root_on_timeout() {
        if cfg!(windows) {
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Test the actual owned native root, independently of Python/mise
        // discovery and interpreter startup on an overloaded CI runner.
        let mut command = Command::new(std::env::current_exe().unwrap());
        let fixture = format!("{}::probe_transport_ready_fixture", module_path!().split_once("::").unwrap().1);
        command.args(["--ignored", "--exact", &fixture, "--nocapture"]).env("KATALA_TUNE_TEST_READY_PORT", port.to_string());
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_secs(8);
        let exchange = tokio::spawn(async move { probe_exchange_command_until(command, deadline).await });
        let (mut ready, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut pid = Vec::new();
        tokio::time::timeout(Duration::from_millis(100), ready.read_to_end(&mut pid)).await.unwrap().unwrap();
        let pid = String::from_utf8(pid).unwrap().parse::<i32>().unwrap();
        assert!(pid > 0);
        let result = exchange.await.unwrap();
        assert_eq!((result.code, result.out.as_str()), (Some(9), ""));
        assert!(tokio::time::Instant::now() <= deadline + Duration::from_millis(250), "transport exceeded its fixed outer deadline");
        let reaped = tokio::time::timeout(Duration::from_millis(150), async {
            loop {
                let gone = !std::process::Command::new("/bin/kill")
                    .args(["-0", &pid.to_string()])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success());
                if gone {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(reaped.is_ok(), "owned timeout fixture root {pid} was not reaped");
    }

    fn shell_node(os: &str, shell: Option<&str>) -> Node {
        let mut v = json!({"id": "n", "alias": "n", "os": os});
        if let Some(shell) = shell {
            v["ssh_shell"] = json!(shell);
        }
        Node::from_value(&v, "other-host")
    }

    #[tokio::test]
    async fn probe_exchange_refuses_cmd_non_neutral_command() {
        let node = Node::from_value(&json!({"id": "fixture", "alias": "fixture.invalid", "os": "windows", "ssh_shell": "cmd"}), "other-host");
        let result = probe_exchange_system(&node, &"a".repeat(64), false, false, false).await;
        assert_eq!(result.code, Some(9));
        assert!(result.err.contains("cmd-non-neutral-command"), "{}", result.err);
    }

    #[tokio::test]
    async fn action_exchange_refuses_cmd_non_neutral_command() {
        let node = Node::from_value(&json!({"id": "fixture", "alias": "fixture.invalid", "os": "windows", "ssh_shell": "cmd"}), "other-host");
        let result = action_exchange_system(&node, &"a".repeat(64), b"x", Duration::from_secs(5)).await;
        assert_eq!(result.code, Some(9));
        assert!(result.err.contains("cmd-non-neutral-command"), "{}", result.err);
    }

    #[test]
    fn remote_command_refusal_allows_neutral_cmd_command() {
        let node = shell_node("windows", Some("cmd"));
        let remote = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand Q+/A_B==";
        assert_eq!(remote_command_refusal(&node, remote), None);
    }

    #[test]
    fn remote_command_refusal_rejects_non_neutral_cmd_command() {
        let node = shell_node("windows", Some("cmd"));
        let refusal = remote_command_refusal(&node, "exec \"$HOME/tune.exe\"").unwrap();
        assert_eq!(refusal, RemoteCommandRefusal::CmdNonNeutralCommand);
        assert_eq!(refusal.token(), "cmd-non-neutral-command");
    }

    #[test]
    fn remote_command_refusal_allows_non_neutral_powershell_command() {
        let node = shell_node("windows", Some("powershell"));
        assert_eq!(remote_command_refusal(&node, "exec \"$HOME/tune.exe\""), None);
    }

    #[test]
    fn remote_command_refusal_allows_non_neutral_bash_and_default_commands() {
        for shell in [Some("bash"), None] {
            assert_eq!(remote_command_refusal(&shell_node("windows", shell), "exec \"$HOME/tune.exe\""), None);
        }
    }

    #[test]
    fn remote_command_refusal_allows_non_neutral_macos_command() {
        let node = shell_node("macos", Some("cmd"));
        assert_eq!(remote_command_refusal(&node, "exec \"$HOME/tune\""), None);
    }

    #[test]
    fn remote_command_keeps_bash_nodes_unchanged() {
        let script = "mkdir -p ~/.katala-tune && cat > x";
        for node in [shell_node("windows", None), shell_node("windows", Some("bash")), shell_node("macos", Some("powershell"))] {
            assert_eq!(remote_command(&node, script), script);
            assert_eq!(node_ssh_args(&node, script).last().unwrap(), script);
        }
    }

    #[test]
    fn remote_command_routes_powershell_and_cmd_through_git_bash() {
        let script = "if [ -x ~/a.exe ]; then exec ~/a.exe \"$HOME\"; fi";
        let b64 = crate::logs::base64(script.as_bytes());
        let ps = remote_command(&shell_node("windows", Some("PowerShell")), script);
        assert_eq!(
            ps,
            format!(
                r#"$p=Start-Process -FilePath 'C:\Program Files\Git\bin\bash.exe' -ArgumentList '-c "source <(echo {b64}|base64 -d)"' -NoNewWindow -Wait -PassThru; exit $p.ExitCode"#
            )
        );
        let cmd = remote_command(&shell_node("windows", Some("cmd")), script);
        assert_eq!(cmd, format!(r#""C:\Program Files\Git\bin\bash.exe" -c "source <(echo {b64}|base64 -d)""#));
        // base64 は 3 つのシェルで特別な意味を持たない文字だけ
        assert!(b64.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)));
    }

    #[test]
    fn remote_command_passes_shell_neutral_commands_through() {
        let neutral = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand QQBCAA==";
        assert_eq!(remote_command(&shell_node("windows", Some("cmd")), neutral), neutral);
        assert_eq!(remote_command(&shell_node("windows", Some("powershell")), neutral), neutral);
    }
}
