//! VM ノード（Linux コンテナ）の共通テレメトリ。Muse VM のような、SSH の常駐機体とも
//! ローカルの分析対象とも違う実行環境を、既存の台帳・保存の枠に足すための観測スキーマと、
//! /proc の読み取り（純粋な解析と、Linux での実読み取り）。
//!
//! 設計の要点（docs/vm-node.md）:
//! - 観測は必ず `observed_at_ms`（観測時刻）と `source`（観測元）を持つ。
//! - 各項目は `Field` で、値か「未取得（理由つき）」のどちらか。**取得できない項目を 0 や
//!   正常値に丸めない**。未取得は JSON でも `{"state":"unknown","reason":...}` と明示する。
//! - ゲストから見える値（visible）と、ランタイム割当（allocated）を分けて持つ。コンテナでは
//!   /proc/meminfo の表示が割当と一致しないため、混ぜると誤判定になる。
//! - cgroup の制限値のようにコンテナ内から読めないものは、読めたことにせず未取得で表す。
//! - 認証は終了コードや失効時刻だけを持ち、秘密の値（トークン等）は型に含めない。
//! - タスクは状態別の件数だけを持ち、中身は含めない。
//!
//! ここは読み取り専用（probe と同じ）。プロセス・設定・ファイルを変更する処理は入れない。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 観測 JSON のスキーマ名。形を変えたら版を上げる
pub const SCHEMA: &str = "katala_tune.vm_observation.v1";

/// 1 項目の観測結果。値が取れたか、取れなかった（理由つき）か。
/// 未取得を値 0 で代用しないことが、この型の存在理由。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Field<T> {
    /// 取得できた値
    #[serde(rename = "value")]
    Value { value: T },
    /// 取得できなかった。理由は観測側が具体的に書く（例: 権限なし、2 点計測が必要）
    #[serde(rename = "unknown")]
    Unknown { reason: String },
}

impl<T> Field<T> {
    pub fn unknown(reason: impl Into<String>) -> Self {
        Field::Unknown { reason: reason.into() }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Field::Unknown { .. })
    }

    /// 値があれば Some。未取得を既定値に化けさせないため、呼び出し側はここを通す
    pub fn as_option(&self) -> Option<&T> {
        match self {
            Field::Value { value } => Some(value),
            Field::Unknown { .. } => None,
        }
    }
}

/// まだ観測していない項目の既定の理由
const NOT_OBSERVED: &str = "未観測";

fn unobserved<T>() -> Field<T> {
    Field::unknown(NOT_OBSERVED)
}

/// 機体の素性。台帳（nodes.json）側の宣言と対応する
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub node_id: String,
    /// 実行環境の種別（例: "vm-container"、"vm"、"bare-metal"）
    pub environment: String,
    pub os: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CpuGroup {
    /// 使用率（%）。2 点の /proc/stat 差分が要るため、単発の観測では未取得
    pub usage_percent: Field<f64>,
    pub load1: Field<f64>,
    pub load5: Field<f64>,
    pub load15: Field<f64>,
    /// ゲストから見える vCPU 数
    pub visible_cpus: Field<u64>,
    /// ランタイム割当（共有割当など）。台帳・申告側の値で、ゲストの可視数と混ぜない
    pub allocated_cpus: Field<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemoryGroup {
    /// ゲスト表示の総量（/proc/meminfo の MemTotal）。割当そのものではない
    pub guest_visible_total_kb: Field<u64>,
    /// ゲスト表示の MemAvailable
    pub guest_available_kb: Field<u64>,
    /// ランタイム割当。申告・台帳側の値で、ゲスト表示と別に持つ
    pub allocated_kb: Field<u64>,
    /// コンテナ内プロセスの RSS 合計。ゲスト表示の used とは別物として持つ
    pub process_rss_sum_kb: Field<u64>,
    pub swap_total_kb: Field<u64>,
    pub swap_used_kb: Field<u64>,
    /// cgroup の制限値。コンテナ内から読めない環境では未取得のままにする
    pub cgroup_limit_kb: Field<u64>,
}

/// 1 マウントの容量。ファイルシステムの事情（圧縮で du と df がずれる等）は note に書く
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MountObservation {
    pub mount: String,
    pub total_bytes: Field<u64>,
    pub available_bytes: Field<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StorageGroup {
    pub mounts: Vec<MountObservation>,
}

/// 認証の状態。終了コードと失効時刻だけを持ち、秘密の値は型に含めない
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthGroup {
    /// `gh auth status` の終了コードから作る（0 = 認証あり）
    pub gh_auth_ok: Field<bool>,
    /// OAuth の失効時刻（epoch ms）。呼び出し側が台帳等から渡す
    pub oauth_expires_at_ms: Field<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectivityGroup {
    pub tailscale_reachable: Field<bool>,
    pub github_reachable: Field<bool>,
}

/// cron 相当の定期実行の最終状態（ジョブ名・最終実行・状態だけ。中身は持たない）
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CronRunState {
    pub job: String,
    pub last_run_ms: Option<i64>,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentGroup {
    pub runtime_alive: Field<bool>,
    pub active_subagents: Field<u64>,
    pub cron_last_runs: Field<Vec<CronRunState>>,
}

/// タスクは状態別の件数だけ（中身は含めない）
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TasksGroup {
    pub counts_by_state: Field<BTreeMap<String, u64>>,
}

/// VM ノード 1 回分の観測
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmObservation {
    pub schema: String,
    pub node_id: String,
    /// 観測時刻（epoch ms）
    pub observed_at_ms: i64,
    /// 観測元（収集した実装・経路の識別子。例: "vm-telemetry/local-proc"）
    pub source: String,
    pub identity: Identity,
    pub cpu: CpuGroup,
    pub memory: MemoryGroup,
    pub storage: StorageGroup,
    pub auth: AuthGroup,
    pub connectivity: ConnectivityGroup,
    pub agent: AgentGroup,
    pub tasks: TasksGroup,
}

impl VmObservation {
    /// 全項目が未取得の観測を作る。ここから観測できた分だけ埋める（埋まらなかった分は
    /// 未取得のまま残り、0 にはならない）
    pub fn new(node_id: &str, environment: &str, source: &str, observed_at_ms: i64) -> VmObservation {
        VmObservation {
            schema: SCHEMA.into(),
            node_id: node_id.into(),
            observed_at_ms,
            source: source.into(),
            identity: Identity { node_id: node_id.into(), environment: environment.into(), os: "linux".into() },
            cpu: CpuGroup {
                usage_percent: unobserved(),
                load1: unobserved(),
                load5: unobserved(),
                load15: unobserved(),
                visible_cpus: unobserved(),
                allocated_cpus: unobserved(),
            },
            memory: MemoryGroup {
                guest_visible_total_kb: unobserved(),
                guest_available_kb: unobserved(),
                allocated_kb: unobserved(),
                process_rss_sum_kb: unobserved(),
                swap_total_kb: unobserved(),
                swap_used_kb: unobserved(),
                cgroup_limit_kb: unobserved(),
            },
            storage: StorageGroup { mounts: Vec::new() },
            auth: AuthGroup { gh_auth_ok: unobserved(), oauth_expires_at_ms: unobserved() },
            connectivity: ConnectivityGroup { tailscale_reachable: unobserved(), github_reachable: unobserved() },
            agent: AgentGroup { runtime_alive: unobserved(), active_subagents: unobserved(), cron_last_runs: unobserved() },
            tasks: TasksGroup { counts_by_state: unobserved() },
        }
    }

    /// 観測としての最低条件。時刻が無い・対象が一致しない観測は保存側で弾くための検証
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != SCHEMA {
            return Err(format!("schema が違う（{}）", self.schema));
        }
        if self.node_id.is_empty() || self.identity.node_id != self.node_id {
            return Err("node_id が空、または identity と一致しない".into());
        }
        if self.observed_at_ms <= 0 {
            return Err("observed_at_ms が無い".into());
        }
        if self.source.is_empty() {
            return Err("source が無い".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// /proc の読み取り結果（文字列）から CPU・メモリを埋める。読めなかった入力は
    /// 対応する項目を未取得（理由つき）にする。cgroup の制限値はここでは埋めない
    /// （コンテナ内から読めない前提で、読めた環境だけが呼び出し側で別途設定する）
    pub fn fill_from_proc(&mut self, snap: &ProcSnapshot) {
        match &snap.meminfo {
            Some(text) => {
                let m = parse_meminfo(text);
                self.memory.guest_visible_total_kb = field_from(m.total_kb, "MemTotal が無い");
                self.memory.guest_available_kb = field_from(m.available_kb, "MemAvailable が無い");
                self.memory.swap_total_kb = field_from(m.swap_total_kb, "SwapTotal が無い");
                self.memory.swap_used_kb = field_from(m.swap_used_kb(), "SwapTotal/SwapFree が無い");
            }
            None => {
                let r = "/proc/meminfo を読めなかった";
                self.memory.guest_visible_total_kb = Field::unknown(r);
                self.memory.guest_available_kb = Field::unknown(r);
                self.memory.swap_total_kb = Field::unknown(r);
                self.memory.swap_used_kb = Field::unknown(r);
            }
        }
        match &snap.loadavg {
            Some(text) => match parse_loadavg(text) {
                Some((l1, l5, l15)) => {
                    self.cpu.load1 = Field::Value { value: l1 };
                    self.cpu.load5 = Field::Value { value: l5 };
                    self.cpu.load15 = Field::Value { value: l15 };
                }
                None => {
                    let r = "/proc/loadavg の形が違う";
                    self.cpu.load1 = Field::unknown(r);
                    self.cpu.load5 = Field::unknown(r);
                    self.cpu.load15 = Field::unknown(r);
                }
            },
            None => {
                let r = "/proc/loadavg を読めなかった";
                self.cpu.load1 = Field::unknown(r);
                self.cpu.load5 = Field::unknown(r);
                self.cpu.load15 = Field::unknown(r);
            }
        }
        match &snap.stat {
            Some(text) => {
                let n = count_visible_cpus(text);
                self.cpu.visible_cpus = if n > 0 { Field::Value { value: n } } else { Field::unknown("/proc/stat に cpu 行が無い") };
            }
            None => {
                self.cpu.visible_cpus = Field::unknown("/proc/stat を読めなかった");
            }
        }
        self.cpu.usage_percent = Field::unknown("使用率は /proc/stat の 2 点差分が必要（単発の観測では出さない）");
        self.memory.process_rss_sum_kb = field_from(snap.rss_sum_kb, "/proc のプロセス一覧を読めなかった");
        if self.memory.cgroup_limit_kb.is_unknown() {
            self.memory.cgroup_limit_kb = Field::unknown("cgroup の制限値はコンテナ内から読めない");
        }
    }

    /// 容量の読み取り結果（statvfs の生値）から 1 マウントを足す。呼び出し側
    /// （tune-cli の rustix 等）が読んだ値を渡す。読めなかったマウントは未取得で足す
    pub fn push_mount(&mut self, mount: &str, cap: Option<MountCapacity>, note: Option<String>) {
        let (total, avail) = match cap.and_then(|c| c.bytes()) {
            Some((t, a)) => (Field::Value { value: t }, Field::Value { value: a }),
            None => (Field::unknown("容量を読めなかった"), Field::unknown("容量を読めなかった")),
        };
        self.storage.mounts.push(MountObservation { mount: mount.into(), total_bytes: total, available_bytes: avail, note });
    }
}

fn field_from<T>(v: Option<T>, reason: &str) -> Field<T> {
    match v {
        Some(value) => Field::Value { value },
        None => Field::unknown(reason),
    }
}

/// statvfs の生値。バイト換算は溢れを検査する
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MountCapacity {
    pub blocks: u64,
    pub blocks_available: u64,
    pub fragment_size: u64,
}

impl MountCapacity {
    /// (総量, 利用可能) のバイト数。換算が溢れる場合は None（0 にはしない）
    pub fn bytes(&self) -> Option<(u64, u64)> {
        Some((self.blocks.checked_mul(self.fragment_size)?, self.blocks_available.checked_mul(self.fragment_size)?))
    }
}

/// /proc から読んだ文字列の束。実読み取りと切り分けて、解析を単体で確かめられるようにする
#[derive(Clone, Debug, Default)]
pub struct ProcSnapshot {
    pub meminfo: Option<String>,
    pub loadavg: Option<String>,
    pub stat: Option<String>,
    /// /proc/*/status の VmRSS 合計（kB）。一覧を読めなかったら None
    pub rss_sum_kb: Option<u64>,
}

/// /proc/meminfo の要る項目だけ
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MemInfo {
    pub total_kb: Option<u64>,
    pub available_kb: Option<u64>,
    pub swap_total_kb: Option<u64>,
    pub swap_free_kb: Option<u64>,
}

impl MemInfo {
    pub fn swap_used_kb(&self) -> Option<u64> {
        self.swap_total_kb?.checked_sub(self.swap_free_kb?)
    }
}

pub fn parse_meminfo(text: &str) -> MemInfo {
    let mut m = MemInfo::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        let kb = rest.split_whitespace().next().and_then(|n| n.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => m.total_kb = kb,
            "MemAvailable" => m.available_kb = kb,
            "SwapTotal" => m.swap_total_kb = kb,
            "SwapFree" => m.swap_free_kb = kb,
            _ => {}
        }
    }
    m
}

/// /proc/loadavg の先頭 3 つ（1・5・15 分）
pub fn parse_loadavg(text: &str) -> Option<(f64, f64, f64)> {
    let mut it = text.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// /proc/stat の合計行（"cpu"）の時刻。単位はクロックティックで、差分だけに意味がある
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    pub fn total(&self) -> u64 {
        self.user + self.nice + self.system + self.idle + self.iowait + self.irq + self.softirq + self.steal
    }

    pub fn idle_all(&self) -> u64 {
        self.idle + self.iowait
    }

    /// 前回との差分から使用率（%）。時計が進んでいない・巻き戻った場合は None
    pub fn usage_percent_since(&self, prev: &CpuTimes) -> Option<f64> {
        let total = self.total().checked_sub(prev.total())?;
        if total == 0 {
            return None;
        }
        let idle = self.idle_all().checked_sub(prev.idle_all())?;
        let busy = total.checked_sub(idle)?;
        Some(busy as f64 * 100.0 / total as f64)
    }
}

pub fn parse_cpu_times(stat_text: &str) -> Option<CpuTimes> {
    for line in stat_text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("cpu") {
            continue;
        }
        // 先頭 8 列は位置で読む。1 つでも欠けるか数値でなければ、列をずらして読まずに未取得にする
        let mut v = [0u64; 8];
        for slot in v.iter_mut() {
            *slot = it.next()?.parse::<u64>().ok()?;
        }
        return Some(CpuTimes { user: v[0], nice: v[1], system: v[2], idle: v[3], iowait: v[4], irq: v[5], softirq: v[6], steal: v[7] });
    }
    None
}

/// ゲストから見える CPU 数（/proc/stat の cpuN 行の数）
pub fn count_visible_cpus(stat_text: &str) -> u64 {
    stat_text
        .lines()
        .filter(|l| {
            let name = l.split_whitespace().next().unwrap_or("");
            name.len() > 3 && name.starts_with("cpu") && name[3..].chars().all(|c| c.is_ascii_digit())
        })
        .count() as u64
}

/// /proc/<pid>/status の VmRSS（kB）
pub fn parse_vmrss_kb(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next().and_then(|n| n.parse::<u64>().ok());
        }
    }
    None
}

/// `gh auth status` の終了コードから認証の有無を作る。実行自体ができなかった
/// （None）場合は「認証なし」ではなく未取得にする。秘密の値は扱わない
pub fn gh_auth_field(exit_code: Option<i32>) -> Field<bool> {
    match exit_code {
        Some(0) => Field::Value { value: true },
        Some(_) => Field::Value { value: false },
        None => Field::unknown("gh を実行できなかった"),
    }
}

/// OAuth の失効時刻。台帳等に無ければ未取得（推測で埋めない）
pub fn oauth_expiry_field(expires_at_ms: Option<i64>) -> Field<i64> {
    field_from(expires_at_ms, "失効時刻の記録が無い")
}

/// Linux の実読み取り（読み取り専用）。読めなかったファイルは None のまま残し、
/// 呼び出し側（fill_from_proc）が未取得として表す
#[cfg(target_os = "linux")]
pub fn read_proc_snapshot() -> ProcSnapshot {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let rss_sum_kb = (|| {
        let mut total: u64 = 0;
        let mut any = false;
        for entry in std::fs::read_dir("/proc").ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            match std::fs::read_to_string(entry.path().join("status")) {
                Ok(status) => {
                    if let Some(kb) = parse_vmrss_kb(&status) {
                        total = total.saturating_add(kb);
                        any = true;
                    }
                }
                // 読み取りの間にプロセスが終わった場合だけ飛ばす
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // 権限不足などで読めない PID があれば、小計は不完全なので未取得にする
                Err(_) => return None,
            }
        }
        any.then_some(total)
    })();
    ProcSnapshot { meminfo: read("/proc/meminfo"), loadavg: read("/proc/loadavg"), stat: read("/proc/stat"), rss_sum_kb }
}

#[cfg(test)]
mod tests {
    use super::*;

    // コンテナのゲスト表示に近い形の fixture（値は丸めたもの。実機の値は入れない）
    const MEMINFO: &str = "MemTotal:        8000000 kB\nMemFree:          150000 kB\nMemAvailable:     500000 kB\nBuffers:                8 kB\nCached:            600000 kB\nSwapTotal:       1000000 kB\nSwapFree:         640000 kB\n";
    const STAT: &str = "cpu  1000 0 500 8000 200 0 50 30 0 0\ncpu0 250 0 125 2000 50 0 12 7 0 0\ncpu1 250 0 125 2000 50 0 12 7 0 0\ncpu2 250 0 125 2000 50 0 13 8 0 0\ncpu3 250 0 125 2000 50 0 13 8 0 0\nintr 0\n";

    #[test]
    fn meminfo_parse_and_swap_used() {
        let m = parse_meminfo(MEMINFO);
        assert_eq!(m.total_kb, Some(8_000_000));
        assert_eq!(m.available_kb, Some(500_000));
        assert_eq!(m.swap_used_kb(), Some(360_000));
        // 項目が欠けた入力では未取得（None）になり、0 にはならない
        let partial = parse_meminfo("MemTotal: 1024 kB\n");
        assert_eq!(partial.available_kb, None);
        assert_eq!(partial.swap_used_kb(), None);
    }

    #[test]
    fn loadavg_and_cpu_parsing() {
        assert_eq!(parse_loadavg("0.50 0.30 0.10 1/234 5678"), Some((0.5, 0.3, 0.1)));
        assert_eq!(parse_loadavg("壊れた入力"), None);
        assert_eq!(count_visible_cpus(STAT), 4);
        let t1 = parse_cpu_times(STAT).unwrap();
        let mut t2 = t1;
        t2.user += 100;
        t2.idle += 100;
        // busy 100 / total 200 = 50%
        assert_eq!(t2.usage_percent_since(&t1), Some(50.0));
        // 進んでいない差分は None
        assert_eq!(t1.usage_percent_since(&t1), None);
        // 途中に数値でない列があれば、列をずらして読まずに未取得にする
        assert_eq!(parse_cpu_times("cpu 1000 0 invalid 8000 200 0 50 30 0 0\n"), None);
        // 列が 8 に満たなくても未取得
        assert_eq!(parse_cpu_times("cpu 1000 0 500 8000 200 0 50\n"), None);
    }

    #[test]
    fn vmrss_parse() {
        assert_eq!(parse_vmrss_kb("Name:\thatch\nVmRSS:\t  395136 kB\n"), Some(395_136));
        assert_eq!(parse_vmrss_kb("Name:\tkthread\n"), None);
    }

    #[test]
    fn unknown_serializes_as_unknown_never_zero() {
        let f: Field<u64> = Field::unknown("読めなかった");
        let j = serde_json::to_value(&f).unwrap();
        assert_eq!(j["state"], "unknown");
        assert_eq!(j["reason"], "読めなかった");
        assert!(j.get("value").is_none(), "未取得に値を持たせない");
        let back: Field<u64> = serde_json::from_value(j).unwrap();
        assert!(back.is_unknown());
        assert_eq!(back.as_option(), None);
    }

    #[test]
    fn fill_from_proc_keeps_visible_and_unobtainable_separate() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1_700_000_000_000);
        obs.fill_from_proc(&ProcSnapshot {
            meminfo: Some(MEMINFO.into()),
            loadavg: Some("0.50 0.30 0.10 1/234 5678".into()),
            stat: Some(STAT.into()),
            rss_sum_kb: Some(420_000),
        });
        assert_eq!(obs.memory.guest_visible_total_kb.as_option(), Some(&8_000_000));
        assert_eq!(obs.memory.process_rss_sum_kb.as_option(), Some(&420_000));
        assert_eq!(obs.memory.swap_used_kb.as_option(), Some(&360_000));
        assert_eq!(obs.cpu.visible_cpus.as_option(), Some(&4));
        // 割当と cgroup 制限値は /proc からは埋まらない（未取得のまま）
        assert!(obs.memory.allocated_kb.is_unknown());
        assert!(obs.memory.cgroup_limit_kb.is_unknown());
        // 使用率は 2 点差分が要るので単発では未取得
        assert!(obs.cpu.usage_percent.is_unknown());
        obs.validate().unwrap();
        // JSON を往復しても未取得は未取得のまま
        let back: VmObservation = serde_json::from_value(obs.to_json()).unwrap();
        assert_eq!(back, obs);
    }

    #[test]
    fn fill_from_proc_without_inputs_is_all_unknown() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1_700_000_000_000);
        obs.fill_from_proc(&ProcSnapshot::default());
        assert!(obs.memory.guest_visible_total_kb.is_unknown());
        assert!(obs.cpu.load1.is_unknown());
        assert!(obs.cpu.visible_cpus.is_unknown());
        assert!(obs.memory.process_rss_sum_kb.is_unknown());
    }

    #[test]
    fn validate_rejects_missing_time_and_mismatched_node() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 0);
        assert!(obs.validate().is_err());
        obs.observed_at_ms = 1;
        obs.identity.node_id = "other".into();
        assert!(obs.validate().is_err());
    }

    #[test]
    fn auth_fields_carry_no_secrets() {
        assert_eq!(gh_auth_field(Some(0)), Field::Value { value: true });
        assert_eq!(gh_auth_field(Some(1)), Field::Value { value: false });
        assert!(gh_auth_field(None).is_unknown());
        assert!(oauth_expiry_field(None).is_unknown());
        assert_eq!(oauth_expiry_field(Some(123)), Field::Value { value: 123 });
    }

    #[test]
    fn mount_capacity_checked_math() {
        let cap = MountCapacity { blocks: 1_000, blocks_available: 400, fragment_size: 4096 };
        assert_eq!(cap.bytes(), Some((4_096_000, 1_638_400)));
        let huge = MountCapacity { blocks: u64::MAX, blocks_available: 0, fragment_size: 4096 };
        assert_eq!(huge.bytes(), None);
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1);
        obs.push_mount("/home", Some(cap), Some("圧縮で du と df がずれる".into()));
        obs.push_mount("/tmp", None, None);
        assert_eq!(obs.storage.mounts[0].total_bytes.as_option(), Some(&4_096_000));
        assert!(obs.storage.mounts[1].total_bytes.is_unknown());
    }

    #[test]
    fn tasks_counts_only() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1);
        let mut counts = BTreeMap::new();
        counts.insert("running".to_string(), 2u64);
        counts.insert("waiting".to_string(), 1u64);
        obs.tasks.counts_by_state = Field::Value { value: counts };
        let j = obs.to_json();
        assert_eq!(j["tasks"]["counts_by_state"]["value"]["running"], 2);
    }
}
