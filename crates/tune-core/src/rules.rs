//! snapshot（probe の出力）から所見と提案を作る。副作用なし。仕様は lib/rules.js（同じ入力に同じ出力）。
//! finding = { id, severity: critical|warn|info, category, title, detail, advice, commands?, action? }

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use crate::js::{self, Jv, Obj, arr, get, num, or, present, string, to_fixed, truthy};
use crate::{db, decision};

pub const HIGH_PERF_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const POWER_SAVER_GUID: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";
/// 登録し直すコマンドに埋めてよいラベル（JS の /^[\w.-]+$/）
static SAFE_LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+$").expect("SAFE_LABEL"));
pub const SHARED_BLOCKED: &str = "共用機のため、この画面からは実行しない（持ち主と相談）";
/// 起動からこれより短いプロセスは暴走に数えない（数十秒で終わるバッチなど）
const MIN_RUNAWAY_SEC: f64 = 120.0;
const GPU_ACTIVE_UTIL: f64 = 5.0;
static ETIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:(?:([0-9]+)-)?([0-9]+):)?([0-9]+):([0-9]+)$").expect("ETIME"));

/// ps の etime（[[dd-]hh:]mm:ss）を秒に。読めなければ None（lib/rules.js の etimeSec。JS と同じく f64 で数える）
fn etime_sec(v: Option<&Value>) -> Option<f64> {
    let c = ETIME.captures(v?.as_str()?)?;
    let n = |i: usize| c.get(i).map_or(Some(0.0), |m| m.as_str().parse::<f64>().ok());
    Some(((n(1)? * 24.0 + n(2)?) * 60.0 + n(3)?) * 60.0 + n(4)?)
}

/// JS の `.`（行末記号以外の1文字）
const DOT: &str = r"[^\n\r\x{2028}\x{2029}]";

// 終了の提案を出さないプロセス。OS の中核、セキュリティ、作業中の AI エージェントや実行環境。
// JS は `new RegExp('^(...)$', 'i')`（ASCII だけの大文字小文字無視）なので、入力を ASCII 小文字にして小文字のパターンに当てる
const NO_KILL_PARTS: &[&str] = &[
    "kernel_task",
    "launchd",
    "WindowServer",
    "loginwindow",
    "Finder",
    "Dock",
    "SystemUIServer",
    "mds",
    "mds_stores",
    "mdworker.*",
    "fileproviderd",
    "cloudd",
    "bird",
    "coreaudiod",
    "JamfDaemon",
    "Jamf.*",
    r"com\.apple\..*",
    "Virtualization.*",
    "System",
    "Idle",
    "Registry",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "svchost",
    "winlogon",
    "dwm",
    "explorer",
    "MsMpEng",
    "NisSrv",
    "SecurityHealth.*",
    "Memory Compression",
    "vmmem.*",
    "vmcompute",
    "WmiPrvSE",
    "fontdrvhost",
    "sihost",
    "ctfmon",
    "audiodg",
    "spoolsv",
    "conhost",
    "SearchIndexer",
    "TiWorker",
    "TrustedInstaller",
    "MsSense",
    "sshd",
    "ssh.*",
    "bash",
    "zsh",
    "powershell",
    "pwsh",
    r"python3?(\.[0-9]+)?",
    "node",
    "claude",
    "codex",
    "opencode",
    "cursor-agent",
    "agy",
    "op",
    "op-agent",
    "1Password.*",
    "tailscale.*",
    "Tailscale.*",
    "docker.*",
    r"com\.docker\..*",
    "colima",
    "limactl",
    "qemu.*",
    "ollama.*",
    "llama-server",
    "nvcontainer",
    "NVDisplay.*",
];

static NO_KILL: LazyLock<Regex> = LazyLock::new(|| {
    let alt = NO_KILL_PARTS.iter().map(|p| p.to_ascii_lowercase().replace(".*", &format!("{DOT}*"))).collect::<Vec<_>>().join("|");
    Regex::new(&format!("^({alt})$")).expect("NO_KILL")
});

/// 終了を提案しないプロセスか（`NO_KILL.test(name)`）
pub fn no_kill(name: &str) -> bool {
    NO_KILL.is_match(&name.to_ascii_lowercase())
}

// gpu_compute is the bounded NVIDIA compute-apps observation. Legacy snapshots
// omit it and retain their old behavior; a newly observed failure is protected.
fn gpu_protects_process(snap: &Value, p: &Value) -> bool {
    if p.get("gpu_compute") == Some(&Value::Bool(true)) {
        return true;
    }
    let Some(compute) = snap.get("gpu_compute").filter(|v| v.is_object()) else { return false };
    if compute.get("availability").and_then(Value::as_str) == Some("absent") {
        return false;
    }
    if compute.get("availability").and_then(Value::as_str) != Some("available") {
        return true;
    }
    let Some(apps) = compute.get("apps").and_then(Value::as_array) else {
        return true;
    };
    if apps.iter().any(|app| app.get("pid").and_then(Value::as_i64).is_none_or(|pid| pid <= 0)) {
        return true;
    }
    if !apps.is_empty() {
        return true;
    }
    let gpus = arr(snap.get("gpus"));
    if gpus.is_empty() || gpus.iter().any(|gpu| gpu.get("util").and_then(Value::as_f64).is_none_or(|util| !(0.0..=100.0).contains(&util))) {
        return true;
    }
    gpus.iter().any(|gpu| gpu.get("util").and_then(Value::as_f64).is_some_and(|util| util >= GPU_ACTIVE_UTIL))
}

// 名前ごとの対処の知見（app 名かプロセス名に当てる）
static ADVICE: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let d = |p: &str| Regex::new(&p.replace(".*", &format!("{DOT}*"))).expect("ADVICE");
    vec![
        (
            d("^Google Drive$|^fileproviderd$"),
            "Google Drive for desktop の同期が CPU を使い続けている。Drive を終了して再起動し、それでも続くならミラーリング対象を減らすかストリーミングに切り替える。",
        ),
        (
            d("^biomesyncd$|^BiomeAgent$"),
            "macOS の利用状況（Screen Time 等）の同期。iCloud 同期の再試行で張り付くことがある。数時間続くなら再ログインか再起動で収まる。",
        ),
        (
            d("^(Google Chrome|chrome)$"),
            "タブとプロファイルの数に比例する。chrome://settings/performance の「メモリセーバー」を有効にし、使っていないプロファイルのウィンドウを閉じる。",
        ),
        (
            d("^vmmemWSL$|^vmmem$"),
            "WSL の VM。GPU 計算 PID がある・GPU 使用率が高い・GPU 状態を取得できない、または GPU 学習保護の機体では、`wsl --shutdown` と上限変更の反映を保留する。使い終わったことを確認してからメモリを返す。常時大きいなら %UserProfile%\\.wslconfig の memory で上限を付ける。",
        ),
        (
            d("^(Discord|Slack|Microsoft Teams|ChatGPT|Claude|Notion|Spotify)$"),
            "Electron 系アプリ。開きっぱなしのワークスペースやウィンドウが多いほど重い。使わない時間帯は終了する。",
        ),
        (
            d("^WindowServer$"),
            "画面描画。外部ディスプレイの高解像度スケーリングや、透明効果・大量のウィンドウで上がる。「視差効果を減らす」「透明度を下げる」で軽くなる。",
        ),
        (d("^(mds|mds_stores|mdworker.*|SearchIndexer)$"), "検索インデックス作成。node_modules やリポジトリ群を検索対象から外すと収まる。"),
        (
            d("^MsMpEng$"),
            "Defender のリアルタイム保護がビルドや git 操作のファイルを全部検査している。開発ディレクトリを除外リストに加える（管理者権限が要る）。",
        ),
        (
            d("^PresentMon"),
            "NVIDIA FrameView SDK（nvfvsdksvc_x64.exe）が起動する計測プロセス。NVIDIA アプリの性能オーバーレイ・統計を使っていなければ、NVIDIA アプリ > 設定 > 機能でパフォーマンス監視を切ると止まる。",
        ),
        (d("^rust-analyzer$"), "エディタの Rust 解析。開いている大きなワークスペースごとに1つ動く。使っていない VS Code ウィンドウを閉じる。"),
    ]
});

fn advice_for(names: &[Jv<'_>]) -> Option<&'static str> {
    for n in names {
        if !truthy(*n) {
            continue;
        }
        let s = string(*n);
        for (re, a) in ADVICE.iter() {
            if re.is_match(&s) {
                return Some(a);
            }
        }
    }
    None
}

/// JS の `+v || 0`
fn num0(v: Jv<'_>) -> f64 {
    let x = num(v);
    if x.is_nan() { 0.0 } else { x }
}

fn fmt_mb(mb: f64) -> String {
    if mb >= 1024.0 { format!("{} GB", to_fixed(mb / 1024.0, 1)) } else { format!("{} MB", js::num_str(mb)) }
}

/// 多重起動の種類。key（実行ファイル[:スクリプト名]）から決める（lib/rules.js の multiKind）
#[derive(PartialEq, Clone, Copy)]
enum MultiKind {
    Fsmonitor,
    Mcp,
    Other,
}

fn multi_kind(key: &str) -> MultiKind {
    if key == "git:fsmonitor--daemon" {
        MultiKind::Fsmonitor
    } else if key.to_ascii_lowercase().contains("mcp") {
        MultiKind::Mcp
    } else {
        MultiKind::Other
    }
}

/// （本数, 合計 MB）の両方を超えたら所見にする
fn multi_threshold(k: MultiKind) -> (f64, f64) {
    match k {
        MultiKind::Fsmonitor => (10.0, 100.0),
        MultiKind::Mcp => (4.0, 256.0),
        MultiKind::Other => (30.0, 2048.0),
    }
}

fn multi_advice(k: MultiKind) -> &'static str {
    match k {
        MultiKind::Fsmonitor => {
            "git の fsmonitor デーモンがリポジトリごとに常駐している。`git config --global core.fsmonitor false` で新しく増えなくなる（提案であり、自動では変更しない）。すでに常駐しているものは各リポジトリで `git fsmonitor--daemon stop` するまで残るので、設定の保存と、実際の本数・空きメモリが減ったことを分けて確かめる。大きなリポジトリだけで使うなら、そこだけローカル設定で有効にする。"
        }
        MultiKind::Mcp => {
            "MCP サーバが AI セッションごとに複製されている。使っていないセッション・エディタを閉じると、親が終了したものから消える。親が終了済みで残っているものは持ち主を確かめてから止める（自動では終了しない）。共有できるサーバは 1 つに寄せる設定を検討する。"
        }
        MultiKind::Other => "同じ実行ファイルが多数起動している。親（セッション・アプリ）を確かめ、不要な親を閉じる。個々のプロセスを RSS だけで止めない。",
    }
}

fn gb(mb: Jv<'_>) -> String {
    to_fixed(num(mb) / 1024.0, 1)
}

fn sev_rank(f: &Value) -> u8 {
    match f.get("severity").and_then(Value::as_str) {
        Some("critical") => 0,
        Some("warn") => 1,
        _ => 2,
    }
}

/// 重大 → 注意 → 提案 の順に並べる（安定ソート。JS の Array.prototype.sort と同じ）
pub fn sort_findings(out: &mut [Value]) {
    out.sort_by_key(sev_rank);
}

struct F(Vec<Value>);

impl F {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        id: String,
        severity: &str,
        category: &str,
        title: String,
        detail: String,
        advice: String,
        commands: Option<Vec<String>>,
        action: Option<Value>,
    ) {
        self.0.push(
            Obj::new()
                .set("id", id)
                .set("severity", severity)
                .set("category", category)
                .set("title", title)
                .set("detail", detail)
                .set("advice", advice)
                .opt("commands", commands.map(|c| json!(c)))
                .opt("action", action)
                .build(),
        );
    }
    fn simple(&mut self, id: &str, severity: &str, category: &str, title: String, detail: String, advice: &str) {
        self.add(id.into(), severity, category, title, detail, advice.into(), None, None);
    }
}

// probe の caches には保存領域も入る。既存 snapshot も同じ完全一致の分類で扱う。
const MAC_CACHE_PATHS: &[&str] = &["~/.npm/_cacache", "~/Library/Caches", "~/Library/Caches/Homebrew", "~/.cache", "~/Library/Developer/Xcode/DerivedData"];
const MAC_STORAGE_PATHS: &[&str] = &["~/Library/Developer/CoreSimulator/Devices", "~/.colima", "~/Library/Containers/com.docker.docker/Data"];

fn measured_dirs<'a>(snap: &'a Value, paths: &[&str]) -> Vec<&'a Value> {
    let mut seen = std::collections::HashSet::new();
    arr(snap.get("caches"))
        .iter()
        .filter(|c| {
            c.get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| paths.contains(&p) && c.get("gb").and_then(Value::as_f64).is_some_and(|v| v.is_finite() && v >= 0.0) && seen.insert(p))
        })
        .collect()
}

/// 所見を作る。node は台帳の1台（shared を見る）
pub fn analyze(snap: &Value, node: &Value) -> Vec<Value> {
    let s = Some(snap);
    let mut out = F(Vec::new());
    let is_win = js::is_str(get(s, "probe"), "windows");
    let one = Value::from(1);
    let cores = num(or(get(get(s, "host"), "cores"), Some(&one)));
    let total_mb = num(or(get(get(s, "memory"), "total_gb"), Some(&Value::from(0)))) * 1024.0;
    let total_mb_truthy = total_mb != 0.0 && !total_mb.is_nan();
    let procs = or(get(s, "processes"), None);
    // Windows の cpu は機体全体に対する%（1.5秒の瞬間値）、macOS は1コアに対する%（ps の減衰平均）
    let per_core = |p: &Value| if is_win { num(p.get("cpu")) * cores } else { num(p.get("cpu")) };

    // CPU
    let cpu_busy = get(s, "cpu_busy");
    if present(cpu_busy) {
        let top = arr(get(procs, "apps_cpu"))
            .iter()
            .take(3)
            .map(|a| match a.get("cpu").and_then(Value::as_f64).filter(|n| n.is_finite()) {
                Some(cpu) => {
                    let c = if is_win { cpu * cores } else { cpu };
                    format!("{} {}%", string(a.get("app")), to_fixed(c, 0))
                }
                None => format!("{} 未取得", string(a.get("app"))),
            })
            .collect::<Vec<_>>()
            .join("、");
        let busy = num(cpu_busy);
        if busy >= 85.0 {
            out.simple(
                "cpu-saturated",
                "critical",
                "cpu",
                format!("CPU が飽和している（{}%）", string(cpu_busy)),
                format!("上位: {top}"),
                "根拠がそろった停止候補だけを確認する。根拠が不足する間は、ほかの重い作業を別の機体へ回す。",
            );
        } else if busy >= 60.0 {
            out.simple(
                "cpu-busy",
                "warn",
                "cpu",
                format!("CPU 使用率が高い（{}%）", string(cpu_busy)),
                format!("上位: {top}"),
                "常駐アプリの見直しで下がる余地がある。",
            );
        }
    }

    // 暴走の疑い（1コアを使い切っているプロセス）
    // Windows は瞬間値に加えて、起動からの平均が 1コアの 30% 以上のものだけ（一時的なスパイクを除く）
    // 起動から2分未満のもの（数十秒で終わるバッチなど）は暴走に数えない。経過が分からないものは数える
    let hogs = arr(get(procs, "top_cpu"))
        .iter()
        .filter(|p| {
            per_core(p) >= 80.0
                && (!is_win || num(js::nullish(p.get("avg_core"), Some(&Value::from(0)))) >= 30.0)
                && etime_sec(p.get("etime")).is_none_or(|s| s >= MIN_RUNAWAY_SEC)
        })
        .take(4);
    for p in hogs {
        let name = p.get("name");
        let app = p.get("app");
        let protected = node.get("protect_gpu") == Some(&Value::Bool(true))
            || no_kill(&string(name))
            || no_kill(&if truthy(app) { string(app) } else { String::new() })
            || gpu_protects_process(snap, p);
        let prefix = if truthy(app) && !js::strict_eq(app, name) { format!("{} / ", string(app)) } else { String::new() };
        let etime = p.get("etime");
        let detail = format!(
            "PID {}{}{}",
            string(p.get("pid")),
            if truthy(etime) { format!("、起動から {}", string(etime)) } else { String::new() },
            if is_win { format!("（瞬間値。起動からの平均は {}%）", string(p.get("avg_core"))) } else { "（直近の平均）".into() }
        );
        let advice = advice_for(&[app, name]).map(str::to_string).unwrap_or_else(|| {
            if !protected {
                "所有者・起動時刻・二点の CPU 時間差分・サービス／スケジューラ／作業負荷を再観測する。".into()
            } else {
                "OS・セキュリティ、または誰かの作業（AI エージェント・python・node など）の可能性があるため、終了は提案しない。何の処理かを確かめ、原因側（同期・インデックス・ビルド・学習）を止める。".into()
            }
        });
        let decision = decision::process_stop_finding_at(p, node, protected, db::now_ms());
        let decision_value = serde_json::to_value(&decision).unwrap_or(Value::Null);
        let action = decision.proposed_action;
        let decision_reason = decision.reason.get("summary").and_then(Value::as_str).unwrap_or("停止候補の根拠を確認できない。");
        let advice = if action.is_some() {
            format!("{decision_reason} 停止には承認が必要。実行時にも保護台帳・PID・名前・起動時刻・CPU を読み直して一致しなければ中止する。")
        } else {
            format!("{decision_reason} {advice}")
        };
        out.add(
            format!("runaway-{}-{}", string(name), string(p.get("pid"))),
            "warn",
            "cpu",
            format!("{prefix}{} が CPU {}%（1コア換算）", string(name), to_fixed(per_core(p), 0)),
            detail,
            advice,
            None,
            action,
        );
        if let Some(finding) = out.0.last_mut().and_then(Value::as_object_mut) {
            finding.insert("decision".into(), decision_value);
        }
    }

    // メモリ
    let m = get(s, "memory");
    let mg = |k: &str| get(m, k);
    if !is_win {
        let pressure_detail = || format!("圧縮 {} GB、swap {}/{} GB", string(mg("compressed_gb")), string(mg("swap_used_gb")), string(mg("swap_total_gb")));
        if js::is_str(mg("pressure"), "critical") {
            out.simple(
                "mem-pressure",
                "critical",
                "memory",
                "メモリ圧迫が危険域（critical）".into(),
                pressure_detail(),
                "メモリを多く使うアプリから閉じる。下の「メモリの大口」を参照。",
            );
        } else if js::is_str(mg("pressure"), "warn") {
            out.simple(
                "mem-pressure",
                "warn",
                "memory",
                "メモリ圧迫が警告域（warn）".into(),
                pressure_detail(),
                "swap への書き出しで体感が落ちている。メモリの大口を減らすと戻る。",
            );
        }
        let total_gb = num(or(mg("total_gb"), Some(&Value::from(0))));
        if num(mg("swap_used_gb")) >= js::max(&[4.0, total_gb * 0.15]) {
            out.simple(
                "swap",
                "warn",
                "memory",
                format!("swap を {} GB 使っている", string(mg("swap_used_gb"))),
                format!("実メモリ {} GB に対して {}%", string(mg("total_gb")), to_fixed(num(mg("swap_used_gb")) / num(mg("total_gb")) * 100.0, 0)),
                "一度大きく溜まった swap はアプリを閉じても残りやすい。大口を閉じたあと、余裕のある時間に再起動すると解消する。",
            );
        }
    } else {
        let avail = mg("available_pct");
        let low_detail = || format!("{}/{} GB", string(mg("free_gb")), string(mg("total_gb")));
        if present(avail) && num(avail) < 10.0 {
            out.simple("mem-low", "critical", "memory", format!("空きメモリ {}%", string(avail)), low_detail(), "メモリの大口を閉じる。");
        } else if present(avail) && num(avail) < 20.0 {
            out.simple("mem-low", "warn", "memory", format!("空きメモリ {}%", string(avail)), low_detail(), "メモリの大口を閉じる。");
        }
        let commit = num(mg("commit_pct"));
        if commit >= 90.0 {
            out.simple(
                "commit",
                "critical",
                "memory",
                format!("コミット済みメモリ {}%", string(mg("commit_pct"))),
                format!("ページファイル {} MB", string(mg("pagefile_alloc_mb"))),
                "上限に当たるとアプリが落ちる。大口を閉じるか、ページファイルを増やす。",
            );
        } else if commit >= 80.0 {
            out.simple(
                "commit",
                "warn",
                "memory",
                format!("コミット済みメモリ {}%", string(mg("commit_pct"))),
                format!("ページファイル {} MB（ピーク {} MB）", string(mg("pagefile_alloc_mb")), string(mg("pagefile_peak_mb"))),
                "予約だけで実際には使われていない分も含む。WSL や大きなモデルを動かすとここで詰まる。ページファイルが 4GB 固定なら「システム管理サイズ」に戻すと余裕ができる。",
            );
        }
    }
    for a in arr(get(procs, "apps")).iter().filter(|a| total_mb_truthy && num(a.get("mem_mb")) >= total_mb * 0.2).take(3) {
        out.simple(
            &format!("mem-hog-{}", string(a.get("app"))),
            "warn",
            "memory",
            format!("{} が {} GB（実メモリの {}%）", string(a.get("app")), gb(a.get("mem_mb")), to_fixed(num(a.get("mem_mb")) / total_mb * 100.0, 0)),
            format!(
                "{} プロセスの合計{}",
                string(a.get("count")),
                if is_win { "（ワーキングセット）" } else { "（RSS。共有分を重ねて数えるため実際より大きめ）" }
            ),
            advice_for(&[a.get("app")]).unwrap_or("このアプリの使い方を見直す。"),
        );
    }

    // 同一コマンドの多重起動・孤児（processes.groups）と、プロセス木の根ごとの合計（processes.trees）
    let ws_note = if is_win { "（ワーキングセット）" } else { "（RSS。共有分を重ねて数えるため実際より大きめ）" };
    for g in arr(get(procs, "groups")) {
        if !truthy(Some(g)) {
            continue;
        }
        let key = string(g.get("key"));
        let kind = multi_kind(&key);
        // OS・実行環境の定常的な多重（svchost・launchd 系など）と、システム所有で種類の分からないものは数えない
        if no_kill(&key) || (js::is_str(g.get("owner"), "system") && kind == MultiKind::Other) {
            continue;
        }
        let (min, mb) = multi_threshold(kind);
        let count = num0(g.get("count"));
        let mem = num0(g.get("mem_mb"));
        let orphans = num0(g.get("orphans"));
        let orphan_mb = num0(g.get("orphan_mb"));
        let multi = count >= min && mem >= mb;
        let orphan_only = !multi && kind == MultiKind::Mcp && orphans >= 2.0 && orphan_mb >= 100.0;
        if !multi && !orphan_only {
            continue;
        }
        let parent = string(js::nullish(g.get("parent"), Some(&Value::from("不明"))));
        let mostly_orphan = orphans >= 2.0 && orphans * 2.0 >= count;
        let severity = if orphan_only || (total_mb_truthy && mem >= total_mb * 0.1) || count >= 100.0 { "warn" } else { "info" };
        out.add(
            format!("{}-{key}", if multi { "proc-multi" } else { "proc-orphan" }),
            severity,
            "memory",
            if multi {
                format!("{key} が {} 本同時に動いている（合計 {}）", js::num_str(count), fmt_mb(mem))
            } else {
                format!("{key} の孤児が {} 本残っている（{}）", js::num_str(orphans), fmt_mb(orphan_mb))
            },
            format!(
                "親の多数派: {parent}、親が終了済み（PPID 1 など）{} 本、所有者 {}、合計{ws_note}",
                js::num_str(orphans),
                if js::is_str(g.get("owner"), "mixed") {
                    "ユーザーとシステム"
                } else if js::is_str(g.get("owner"), "system") {
                    "システム（Windows はセッション 0・SSH を含む）"
                } else {
                    "ユーザー"
                }
            ),
            format!(
                "{}{}",
                if kind == MultiKind::Mcp && (mostly_orphan || orphan_only) {
                    "半数前後以上が親を失って残っている。セッション終了後の取り残しの可能性が高い。"
                } else {
                    ""
                },
                multi_advice(kind)
            ),
            None,
            None,
        );
    }
    // 名前別の apps と根 PID 別の trees は集計対象が異なるため、同名でも帰属を残す。
    for t in arr(get(procs, "trees"))
        .iter()
        .filter(|t| {
            truthy(Some(t))
                && !js::is_str(t.get("owner"), "system")
                && total_mb_truthy
                && num0(t.get("count")) >= 3.0
                && num0(t.get("mem_mb")) >= total_mb * 0.2
        })
        .take(2)
    {
        out.add(
            format!("mem-tree-{}-{}", string(t.get("root")), string(t.get("pid"))),
            "info",
            "memory",
            format!(
                "{} を根とするプロセス群が {} GB（実メモリの {}%、{} プロセス）",
                string(t.get("root")),
                gb(t.get("mem_mb")),
                to_fixed(num(t.get("mem_mb")) / total_mb * 100.0, 0),
                string(t.get("count"))
            ),
            format!(
                "根: {}（PID {}）、直下の子 {} 本、所有者 {}、群の合計{ws_note}",
                string(t.get("root")),
                string(t.get("pid")),
                string(js::nullish(t.get("children"), Some(&Value::from(0)))),
                if js::is_str(t.get("owner"), "user") { "ユーザー".to_string() } else { string(t.get("owner")) }
            ),
            "単一プロセスの RSS だけで止める判断はしない。根のアプリを作業中でないか確かめてから通常終了する。サービス・コンテナ・待ち受け中のものは、依存先を確かめるまで止めない。".into(),
            None,
            None,
        );
    }

    // ディスク
    for d in arr(get(s, "disk")) {
        let mount = d.get("mount");
        let sys = js::is_str(mount, "/") || js::is_c_drive(mount);
        let Some(free) = d["free_pct"].as_f64() else { continue };
        let detail_gb = d["free_gb"].as_f64().map_or_else(String::new, |_| format!("（{} GB）", string(d.get("free_gb"))));
        let title = format!("{} の空きが {}%{detail_gb}", string(mount), string(d.get("free_pct")));
        let detail = format!("容量 {} GB", string(d.get("total_gb")));
        if free < 5.0 && sys {
            out.add(
                format!("disk-{}", string(mount)),
                "critical",
                "disk",
                title,
                detail,
                "システムディスクが埋まると swap とアップデートが止まり、全体が重くなる。容量の内訳と利用状況を確認し、再生成可能と確認できたキャッシュだけ整理を検討する。".into(),
                Some(cache_commands(snap)),
                None,
            );
        } else if free < 10.0 {
            let advice = if sys {
                "10% を切ると swap の確保とアップデートに影響する。整理する前に対象の内容と再生成可否を確認する。"
            } else {
                "大きなファイルの置き場所を見直す。"
            };
            out.add(format!("disk-{}", string(mount)), "warn", "disk", title, detail, advice.into(), sys.then(|| cache_commands(snap)), None);
        }
    }
    let measured: Vec<&Value> = if is_win { arr(get(s, "caches")).iter().collect() } else { measured_dirs(snap, MAC_CACHE_PATHS) };
    // 親の有効な計測があれば子は内数。項目しきい値より先に除く（0 も計測済み）。
    let caches: Vec<&Value> = measured
        .iter()
        .copied()
        .filter(|c| (is_win || !measured.iter().any(|p| string(c.get("path")).starts_with(&format!("{}/", string(p.get("path")))))) && num(c.get("gb")) >= 2.0)
        .collect();
    let cache_total: f64 = caches.iter().map(|c| num(c.get("gb"))).sum();
    let cache_unit = if is_win { "GB" } else { "GiB" }; // mac probe の du KiB / 2**20
    if cache_total >= 10.0 {
        out.add(
            "caches".into(),
            "info",
            "disk",
            format!("{}が {} {cache_unit}", if is_win { "再生成できるキャッシュ" } else { "再生成可能なキャッシュ候補" }, to_fixed(cache_total, 0)),
            caches.iter().map(|c| format!("{} {} {cache_unit}", string(c.get("path")), string(c.get("gb")))).collect::<Vec<_>>().join("、"),
            "既知のキャッシュ領域の計測値であり、削除可能な容量の保証ではない。内容・利用状況・再生成可否を確認してから整理を検討する。ディスクに余裕があるなら急がない。".into(),
            Some(cache_commands(snap)),
            None,
        );
    }

    if !is_win {
        let storage = measured_dirs(snap, MAC_STORAGE_PATHS);
        let storage_total: f64 = storage.iter().map(|c| num(c.get("gb"))).sum();
        if storage_total >= 10.0 {
            out.simple(
                "vm-storage",
                "info",
                "disk",
                format!("VM・シミュレータの保存領域（削除候補ではない）: {} GiB", to_fixed(storage_total, 0)),
                format!(
                    "{}。ユーザーデータを含むため、再生成可能なキャッシュには数えない。",
                    storage.iter().map(|c| format!("{} {} GiB", string(c.get("path")), string(c.get("gb")))).collect::<Vec<_>>().join("、")
                ),
                "VM ディスク・コンテナの永続データ・シミュレータ内のアプリデータを含みうる保存領域。容量の参考情報であり、削除は提案しない。",
            );
        }
    }

    // 熱・電源
    let pw = get(s, "power");
    if !is_win {
        let limit = get(pw, "cpu_speed_limit");
        if present(limit) && num(limit) < 100.0 {
            out.simple(
                "thermal",
                "warn",
                "thermal",
                format!("熱で CPU が {}% に制限されている", string(limit)),
                "pmset -g therm".into(),
                "通気を確保し、負荷の高い処理を減らす。",
            );
        }
        if truthy(get(pw, "low_power_mode")) {
            out.simple(
                "lowpower",
                "info",
                "power",
                "低電力モードが有効".into(),
                "pmset lowpowermode 1".into(),
                "性能を優先するならシステム設定 > バッテリー（または省エネルギー）で低電力モードを切る。",
            );
        }
    } else {
        let perf = get(s, "cpu_perf_pct");
        if present(perf) && num(perf) < 70.0 && num(cpu_busy) >= 50.0 {
            out.simple(
                "clock-down",
                "warn",
                "thermal",
                format!("負荷中なのにクロックが定格の {}%", string(perf)),
                format!("CPU 使用率 {}%", string(cpu_busy)),
                "熱か電源設定で絞られている。冷却と電源プランを確認する。",
            );
        }
        let plans = get(pw, "plans");
        let has_high_perf = !truthy(plans)
            || match plans {
                Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(HIGH_PERF_GUID)),
                Some(Value::String(s)) => s.contains(HIGH_PERF_GUID),
                _ => false,
            };
        let guid = get(pw, "plan_guid");
        let guid_lc = string(guid).to_lowercase();
        if has_high_perf && truthy(guid) && (guid_lc == BALANCED_GUID || guid_lc == POWER_SAVER_GUID) {
            out.add(
                "power-plan".into(),
                if guid_lc == POWER_SAVER_GUID { "warn" } else { "info" },
                "power",
                format!("電源プランが「{}」", string(get(pw, "plan_name"))),
                format!("GUID {}", string(guid)),
                "1スレッドの速さはほぼ変わらない（2026-10-03 に Windows 機2台で実測して -1.6%、誤差の範囲）。効くのはコアの休止からの復帰遅延くらいで、アイドル時の消費電力は増える。遅延に敏感な処理（音声・ゲーム配信・計測）をする機体だけ試し、効かなければ元に戻す。".into(),
                None,
                Some(json!({ "type": "set-power-plan", "label": "高パフォーマンスにする", "params": Obj::new().set("guid", HIGH_PERF_GUID).opt("prev_guid", guid.cloned()).build() })),
            );
        }
        for g in arr(get(s, "gpus")) {
            if num(g.get("temp_c")) >= 85.0 {
                out.simple(
                    &format!("gpu-temp-{}", string(g.get("name"))),
                    "warn",
                    "thermal",
                    format!("{} が {}°C", string(g.get("name")), string(g.get("temp_c"))),
                    format!("使用率 {}%、{}/{} W", string(g.get("util")), string(g.get("power_w")), string(g.get("power_limit_w"))),
                    "ファン曲線とケース内の排気を見直す。電力上限を少し下げると温度が大きく下がることが多い。",
                );
            }
        }
    }

    // 安定性
    let st = get(s, "stability_7d");
    if truthy(st) {
        let zero = Value::from(0);
        let crashes = js::max(&[num(or(get(st, "bugcheck_1001"), Some(&zero))), num(or(get(st, "kernel_power_41"), Some(&zero)))]);
        let title = format!("直近7日で予期しない停止が {} 回", js::num_str(crashes));
        if crashes >= 3.0 {
            out.simple(
                "stability",
                "critical",
                "stability",
                title,
                format!(
                    "BugCheck(1001) {}、Kernel-Power(41) {}、6008 {}",
                    string(get(st, "bugcheck_1001")),
                    string(get(st, "kernel_power_41")),
                    string(get(st, "unexpected_6008"))
                ),
                "性能より先に安定性の問題。メモリ（XMP を切る・枚数を減らす）と CPU の劣化を疑う。この機体に常駐処理を増やさない。",
            );
        } else if crashes > 0.0 {
            out.simple(
                "stability",
                "warn",
                "stability",
                title,
                format!("BugCheck(1001) {}、Kernel-Power(41) {}", string(get(st, "bugcheck_1001")), string(get(st, "kernel_power_41"))),
                "停電やスリープ復帰の失敗でも記録される。続くようならダンプを解析する。",
            );
        }
    }

    // WSL / コンテナ VM
    if is_win {
        let wsl_memory = get(get(s, "wsl"), "memory");
        let vm = arr(get(procs, "apps")).iter().find(|a| string(a.get("app")).to_ascii_lowercase().starts_with("vmmem"));
        let wslconfig = |total: f64| {
            format!(
                "# %UserProfile%\\.wslconfig\n[wsl2]\nmemory={}GB\n\n[experimental]\nautoMemoryReclaim=gradual",
                js::num_str(js::max(&[8.0, js::round(total / 2.0)]))
            )
        };
        if let Some(vm) = vm.filter(|vm| total_mb_truthy && num(vm.get("mem_mb")) >= total_mb * 0.25 && !truthy(wsl_memory)) {
            out.add(
                "wsl-limit".into(),
                "warn",
                "memory",
                format!("WSL が {} GB を使っていて上限が無い", gb(vm.get("mem_mb"))),
                ".wslconfig に memory の指定が無い".into(),
                "Windows 側が足りなくなる前に上限を付ける。GPU 計算 PID がある・GPU 使用率が高い・GPU 状態を取得できない、または GPU 学習保護の機体では、`wsl --shutdown` と上限変更の反映を保留する。".into(),
                Some(vec![wslconfig(num(get(get(s, "memory"), "total_gb")))]),
                None,
            );
        } else if !truthy(wsl_memory) && truthy(get(s, "wsl")) {
            out.add(
                "wsl-limit".into(),
                "info",
                "memory",
                "WSL のメモリ上限が未設定".into(),
                "既定では実メモリの半分まで使う".into(),
                "常用するなら上限と autoMemoryReclaim を設定しておくと、使い終わったメモリが Windows に戻る。GPU 計算 PID がある・GPU 使用率が高い・GPU 状態を取得できない、または GPU 学習保護の機体では、`wsl --shutdown` と上限変更の反映を保留する。".into(),
                Some(vec![wslconfig(num(or(get(get(s, "memory"), "total_gb"), Some(&Value::from(16)))))]),
                None,
            );
        }
        out.0.extend(crate::wsl::findings(snap, vm.and_then(|v| v.get("mem_mb")).and_then(Value::as_f64), total_mb));
        let defender = get(s, "defender");
        // netsec の防御（netsec.rs）があれば、そちらがリアルタイム保護の停止を重大として出す
        if matches!(get(defender, "realtime"), Some(Value::Bool(false))) && !truthy(get(get(s, "netsec"), "defense")) {
            out.simple(
                "defender-off",
                "info",
                "security",
                "Defender のリアルタイム保護が無効".into(),
                "速さは出るが無防備".into(),
                "性能目的なら全体を切るより、開発ディレクトリだけ除外する方が安全。",
            );
        }
        if let Some(ms) = arr(get(procs, "top_cpu")).iter().find(|p| js::is_str(p.get("name"), "MsMpEng"))
            && per_core(ms) >= 30.0
        {
            let excl = js::nullish(get(defender, "exclusions"), None).map(|v| string(Some(v))).unwrap_or_else(|| "不明（管理者権限が要る）".into());
            out.add(
                "defender-cpu".into(),
                "warn",
                "cpu",
                format!("Defender が CPU {}%（1コア換算）", to_fixed(per_core(ms), 0)),
                format!("除外 {excl} 件"),
                advice_for(&[Some(&Value::from("MsMpEng"))]).unwrap_or_default().into(),
                Some(vec!["# 管理者 PowerShell で（パスは自分の開発ディレクトリへ）\nAdd-MpPreference -ExclusionPath \"$env:USERPROFILE\\ghq\"".into()]),
                None,
            );
        }
        let items = arr(get(s, "startup_items"));
        if items.len() >= 20 {
            out.simple(
                "startup",
                "info",
                "background",
                format!("スタートアップ項目が {} 件", items.len()),
                js::join(&items[..12.min(items.len())], "、"),
                "タスクマネージャー > スタートアップ で使わないものを無効にする。",
            );
        }
    } else {
        let c = get(s, "containers");
        let total_gb = mg("total_gb");
        for v in arr(get(c, "colima")) {
            if js::is_str(v.get("status"), "Running") && truthy(total_gb) && num(v.get("memory_gb")) >= num(total_gb) * 0.35 {
                let mem = js::max(&[2.0, js::round(num(total_gb) / 8.0)]);
                let cpu = js::max(&[2.0, js::round(cores / 3.0)]);
                out.add(
                    format!("colima-{}", string(v.get("name"))),
                    "warn",
                    "memory",
                    format!("colima の VM に {} GB を割り当てている", string(v.get("memory_gb"))),
                    format!("実メモリ {} GB、CPU {}", string(total_gb), string(v.get("cpus"))),
                    "割り当てた分はコンテナが使っていなくても macOS から見えにくくなる。必要量まで減らす（VM の再起動が要る）。".into(),
                    Some(vec![format!(
                        "colima stop {} && colima start {} --memory {} --cpu {}",
                        string(v.get("name")),
                        string(v.get("name")),
                        js::num_str(mem),
                        js::num_str(cpu)
                    )]),
                    None,
                );
            }
        }
        let dd = get(c, "docker_desktop");
        if truthy(dd) && truthy(total_gb) && num(get(dd, "memory_gb")) >= num(total_gb) * 0.35 {
            out.simple(
                "docker-desktop",
                "warn",
                "memory",
                format!("Docker Desktop に {} GB を割り当てている", string(get(dd, "memory_gb"))),
                format!("実メモリ {} GB", string(total_gb)),
                "Docker Desktop > Settings > Resources で減らす。",
            );
        }
        if truthy(get(s, "time_machine_running")) {
            out.simple(
                "tm",
                "info",
                "background",
                "Time Machine のバックアップ中".into(),
                "tmutil status".into(),
                "終わるまで I/O が重い。急ぎの作業中なら一時停止してよい。",
            );
        }
        // 起動制約（Launch Constraint）で止められた launchd ジョブ。mise・Homebrew で実行ファイルを入れ替えた後に起き、登録し直すと直る
        for l in arr(get(s, "launchd_failing")) {
            let reason = js::nullish(l.get("reason"), None);
            if !(if present(reason) { string(reason) } else { String::new() }).contains("CODESIGNING") {
                continue;
            }
            let label = l.get("label");
            let job = arr(get(s, "jobs")).iter().find(|j| js::strict_eq(j.get("id"), label));
            let plist = job
                .map(|j| j.get("plist"))
                .filter(|p| truthy(*p) && crate::actions::LAUNCH_AGENTS.is_match(&string(*p)) && SAFE_LABEL.is_match(&string(label)))
                .map(|p| string(p));
            out.add(
                format!("launchd-constraint-{}", string(label)),
                "warn",
                "background",
                format!("{} が起動制約で止められている（実行ファイルの更新後）", string(label)),
                format!("終了コード {}、{}", string(l.get("exit")), string(l.get("reason"))),
                "launchd に登録し直す（bootout → bootstrap）。mise や Homebrew で python・node を更新したあとに起きる。".into(),
                plist.map(|p| vec![format!("launchctl bootout gui/$(id -u)/{}\nlaunchctl bootstrap gui/$(id -u) {p}", string(label))]),
                None,
            );
        }
    }

    // 共通
    let uptime = get(get(s, "host"), "uptime_h");
    if num(uptime) >= 24.0 * 14.0 {
        out.simple(
            "uptime",
            "info",
            "background",
            format!("{} 日間再起動していない", js::num_str((num(uptime) / 24.0).floor())),
            String::new(),
            "swap・圧縮メモリ・漏れたプロセスは再起動でまとめて片付く。区切りの良いところで。",
        );
    }
    let agents = get(procs, "agent_processes");
    if num(or(agents, Some(&Value::from(0)))) >= 50.0 {
        out.simple(
            "agents",
            "info",
            "background",
            format!("AI エージェントのプロセスが {} 個", string(agents)),
            "claude / codex / opencode などの合計".into(),
            "終わったセッションが残っていないか確認する。1つずつのメモリは小さくても積み上がる。",
        );
    }
    let b = get(s, "bench");
    let runs = get(b, "runs_ms");
    let runs_len = match runs {
        Some(Value::Array(a)) => a.len() as f64,
        Some(Value::String(x)) => js::len16(x) as f64,
        _ => f64::NAN,
    };
    if runs_len >= 3.0 {
        let xs: Vec<f64> = arr(runs).iter().map(|x| num(Some(x))).collect();
        let spread = (js::max(&xs) - js::min(&xs)) / num(get(b, "median_ms"));
        if spread >= 0.25 {
            out.simple(
                "bench-noise",
                "info",
                "cpu",
                format!("計測のばらつきが {}%", to_fixed(spread * 100.0, 0)),
                format!("{} ms", js::join(arr(runs), " / ")),
                "裏で断続的に重い処理が走っている。CPU 上位を見て原因を探す。",
            );
        }
    }

    // ネットワークとセキュリティ（待ち受け・防御・常駐の増減・初めての接続先。netsec.rs）
    out.0.extend(crate::netsec::findings(get(s, "netsec"), node));

    // 共用機では実行を止めて提案だけにする
    let mut out = out.0;
    if truthy(get(Some(node), "shared")) {
        block_actions(&mut out);
    }
    sort_findings(&mut out);
    out
}

/// 所見の実行ボタンを止める（共用機）
pub fn block_actions(findings: &mut [Value]) {
    for f in findings {
        if let Some(Value::Object(a)) = f.get_mut("action") {
            a.insert("blocked".into(), Value::from(SHARED_BLOCKED));
        }
    }
}

fn cache_commands(snap: &Value) -> Vec<String> {
    let s = Some(snap);
    if js::is_str(get(s, "probe"), "windows") {
        return vec!["cleanmgr /sageset:1  # 対象を選ぶ\ncleanmgr /sagerun:1".into(), "npm cache clean --force".into()];
    }
    let have: Vec<Option<&Value>> = measured_dirs(snap, MAC_CACHE_PATHS).iter().filter(|c| num(c.get("gb")) >= 1.0).map(|c| c.get("path")).collect();
    let has = |p: &str| have.iter().any(|x| js::is_str(*x, p));
    let mut cmds: Vec<String> = Vec::new();
    if has("~/Library/Developer/Xcode/DerivedData") {
        cmds.push("rm -rf ~/Library/Developer/Xcode/DerivedData/*".into());
    }
    if has("~/.npm/_cacache") {
        cmds.push("npm cache clean --force".into());
    }
    if has("~/Library/Caches/Homebrew") {
        cmds.push("brew cleanup --prune=all".into());
    }
    cmds.push("du -sh ~/Library/Caches/* 2>/dev/null | sort -h | tail -15   # 大きいものを確認".into());
    cmds
}

/// スコア（重大 25・注意 8・提案 1 を 100 から引く）
pub fn score(findings: &[Value]) -> i64 {
    let pen: i64 = findings
        .iter()
        .map(|f| match f.get("severity").and_then(Value::as_str) {
            Some("critical") => 25,
            Some("warn") => 8,
            Some("info") => 1,
            _ => 0,
        })
        .sum();
    (100 - pen).max(0)
}

/// 前回との比較。bench が 15% 以上遅くなった／速くなったかを返す
pub fn compare(prev: Option<&Value>, cur: Option<&Value>) -> Value {
    let pm = get(get(prev, "bench"), "median_ms");
    let cm = get(get(cur, "bench"), "median_ms");
    if !truthy(pm) || !truthy(cm) || get(get(prev, "bench"), "method").and_then(Value::as_str) != get(get(cur, "bench"), "method").and_then(Value::as_str) {
        return Value::Null;
    }
    let ratio = num(cm) / num(pm);
    let delta = |a: Jv<'_>, b: Jv<'_>| if present(a) && present(b) { js::jnum(js::fixed_num(num(a) - num(b), 1)) } else { Value::Null };
    let pmem = get(get(prev, "memory"), "available_pct");
    let cmem = get(get(cur, "memory"), "available_pct");
    json!({
        "bench_ratio": js::jnum(js::fixed_num(ratio, 3)),
        "cpu_delta": delta(get(cur, "cpu_busy"), get(prev, "cpu_busy")),
        "mem_delta": delta(cmem, pmem),
        "verdict": if ratio >= 1.15 { "slower" } else if ratio <= 0.87 { "faster" } else { "same" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generations_preserve_old_benchmarks_without_comparing_unlike_loops() {
        let old = json!({"bench":{"median_ms":100}});
        let new = json!({"bench":{"method":"rust-fixture","median_ms":10}});
        assert!(compare(Some(&old), Some(&new)).is_null());
        assert_eq!(compare(Some(&old), Some(&old))["verdict"], "same");
        assert_eq!(compare(Some(&new), Some(&new))["verdict"], "same");
    }

    #[test]
    fn same_name_roots_have_distinct_selectable_ids() {
        for probe in ["mac", "windows"] {
            let trees = vec![
                json!({ "root": "Browser", "pid": 4242, "owner": "user", "count": 9, "children": 3, "mem_mb": 20000 }),
                json!({ "root": "Browser", "pid": 4343, "owner": "user", "count": 7, "children": 2, "mem_mb": 18000 }),
            ];
            for rows in [trees.clone(), trees.into_iter().rev().collect()] {
                let findings = analyze(
                    &json!({ "probe": probe, "memory": { "total_gb": 64 }, "processes": {
                        "apps": [{ "app": "Browser", "mem_mb": 38000, "count": 16 }], "trees": rows
                    } }),
                    &json!({}),
                );
                let mut ids: Vec<_> = findings.iter().filter_map(|f| f["id"].as_str().filter(|id| id.starts_with("mem-tree-"))).collect();
                ids.sort_unstable();
                assert_eq!(ids, ["mem-tree-Browser-4242", "mem-tree-Browser-4343"], "{probe}");
                let selected = findings.iter().find(|f| f["id"] == "mem-tree-Browser-4343").unwrap();
                assert!(selected["detail"].as_str().unwrap().contains("根: Browser（PID 4343）、直下の子 2 本"));
                assert_eq!(selected["title"], "Browser を根とするプロセス群が 17.6 GB（実メモリの 27%、7 プロセス）");
                assert!(!findings.iter().any(|f| f["id"] == "mem-tree-Browser"));
            }
        }
    }

    #[test]
    fn same_name_app_keeps_tree_attribution() {
        for (probe, metric) in [("mac", "RSS"), ("windows", "ワーキングセット")] {
            for (case, apps, has_hog) in [
                ("same total", json!([{ "app": "Browser", "mem_mb": 20000, "count": 9 }]), true),
                ("different membership", json!([{ "app": "Browser", "mem_mb": 40000, "count": 18 }]), true),
                (
                    "app outside top three",
                    json!([
                        { "app": "First", "mem_mb": 20000, "count": 9 },
                        { "app": "Second", "mem_mb": 20000, "count": 9 },
                        { "app": "Third", "mem_mb": 20000, "count": 9 },
                        { "app": "Browser", "mem_mb": 20000, "count": 9 }
                    ]),
                    false,
                ),
            ] {
                let findings = analyze(
                    &json!({ "probe": probe, "memory": { "total_gb": 64 }, "processes": {
                        "apps": apps,
                        "trees": [{ "root": "Browser", "pid": 4242, "owner": "user", "count": 9, "children": 3, "mem_mb": 20000 }]
                    } }),
                    &json!({}),
                );
                assert_eq!(findings.iter().any(|f| f["id"] == "mem-hog-Browser"), has_hog, "{probe}: {case}");
                let tree = findings.iter().find(|f| f["id"] == "mem-tree-Browser-4242").unwrap_or_else(|| panic!("{probe}: {case}: missing tree"));
                assert_eq!(tree["title"], "Browser を根とするプロセス群が 19.5 GB（実メモリの 31%、9 プロセス）");
                let detail = tree["detail"].as_str().unwrap();
                assert!(detail.contains("根: Browser（PID 4242）、直下の子 3 本、所有者 ユーザー、群の合計"));
                assert!(detail.contains(metric));
                let advice = tree["advice"].as_str().unwrap();
                assert!(advice.contains("単一プロセスの RSS だけで止める判断はしない"));
                assert!(advice.contains("依存先を確かめるまで止めない"));
                assert!(tree.get("action").is_none());
                assert!(tree.get("commands").is_none());
            }
        }
    }

    #[test]
    fn cache_accounting_regressions() {
        let cases: Value = serde_json::from_str(include_str!("../../../test/fixtures/cache-accounting.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let findings = analyze(&c["snap"], &json!({}));
            let cache = findings.iter().find(|f| f["id"] == "caches");
            let storage = findings.iter().find(|f| f["id"] == "vm-storage");
            if c["cache_gib"].is_null() {
                assert!(cache.is_none(), "{}: {cache:?}", c["name"]);
            } else {
                let cache = cache.unwrap_or_else(|| panic!("{}: missing cache", c["name"]));
                assert_eq!(cache["title"], format!("再生成可能なキャッシュ候補が {} GiB", c["cache_gib"]), "{}", c["name"]);
                assert_eq!(cache["detail"], c["cache_detail"], "{}", c["name"]);
                assert!(cache.get("action").is_none());
            }
            if c["storage_gib"].is_null() {
                assert!(storage.is_none(), "{}: {storage:?}", c["name"]);
            } else {
                let storage = storage.unwrap_or_else(|| panic!("{}: missing storage", c["name"]));
                assert_eq!(storage["severity"], "info");
                assert_eq!(storage["category"], "disk");
                assert_eq!(storage["title"], format!("VM・シミュレータの保存領域（削除候補ではない）: {} GiB", c["storage_gib"]));
                assert_eq!(
                    storage["detail"],
                    format!("{}。ユーザーデータを含むため、再生成可能なキャッシュには数えない。", c["storage_detail"].as_str().unwrap())
                );
                assert!(storage.get("commands").is_none());
                assert!(storage.get("action").is_none());
            }
            for f in &findings {
                for cmd in arr(f.get("commands")) {
                    let cmd = cmd.as_str().unwrap();
                    assert!(!cmd.contains("prune") || !cmd.contains("docker"));
                    assert!(!cmd.contains("simctl delete"));
                }
                if f["id"] == "caches" || f["id"] == "disk-/" {
                    let advice = f["advice"].as_str().unwrap();
                    assert!(advice.contains("確認"));
                    assert!(!advice.contains("消しても") && !advice.contains("削除コマンドから始める"));
                    if let Some(commands) = c.get("cleanup_commands") {
                        let mut expected = commands.as_array().unwrap().clone();
                        expected.push(json!("du -sh ~/Library/Caches/* 2>/dev/null | sort -h | tail -15   # 大きいものを確認"));
                        assert_eq!(f["commands"], json!(expected), "{}", c["name"]);
                    }
                }
            }
        }
    }

    #[test]
    fn cache_accounting_invalid_parent_keeps_child() {
        for gb in [Value::Null, json!("20"), json!(-1), json!(true), json!({}), json!([])] {
            let findings = analyze(
                &json!({ "probe": "mac", "caches": [
                { "path": "~/Library/Caches", "gb": gb }, { "path": "~/Library/Caches/Homebrew", "gb": 12 }
            ] }),
                &json!({}),
            );
            let cache = findings.iter().find(|f| f["id"] == "caches").unwrap();
            assert_eq!(cache["detail"], "~/Library/Caches/Homebrew 12 GiB");
        }
        let findings = analyze(
            &json!({ "probe": "mac", "caches": [
            { "path": "~/Library/Caches" }, { "path": "~/Library/Caches/Homebrew", "gb": 12 }
        ] }),
            &json!({}),
        );
        assert_eq!(findings[0]["detail"], "~/Library/Caches/Homebrew 12 GiB");
    }

    #[test]
    fn no_kill_matches_like_js() {
        assert!(no_kill("WindowServer"));
        assert!(no_kill("windowserver"));
        assert!(no_kill("python3.12"));
        assert!(no_kill("com.apple.WebKit.Networking"));
        assert!(!no_kill("Google Drive"));
        assert!(!no_kill("python3.x"));
        assert!(!no_kill("mdworker\nx"));
    }

    #[test]
    fn healthy_mac_has_no_findings() {
        let mac = json!({
            "probe": "mac", "host": { "cores": 10, "uptime_h": 10 }, "cpu_busy": 20,
            "memory": { "total_gb": 16, "available_pct": 50, "pressure": "normal", "swap_used_gb": 0, "swap_total_gb": 0 },
            "processes": { "top_cpu": [], "apps": [], "apps_cpu": [], "agent_processes": 3 },
            "disk": [{ "mount": "/", "total_gb": 500, "free_gb": 200, "free_pct": 40 }],
            "power": {}, "containers": {}, "caches": [], "bench": { "runs_ms": [100, 101, 99], "median_ms": 100 }
        });
        assert_eq!(analyze(&mac, &json!({})), Vec::<Value>::new());
        assert_eq!(score(&[]), 100);
    }
}
