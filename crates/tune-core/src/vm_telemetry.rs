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

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 観測 JSON のスキーマ名。形を変えたら版を上げる
pub const SCHEMA: &str = "katala_tune.vm_observation.v1";

/// 未取得の理由。コマンド出力などの自由文は格納しない。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    NotObserved,
    ReadFailed,
    MissingOrInvalid,
    NeedsTwoSamples,
    UnavailableInContainer,
    CommandUnavailable,
    MissingExpiry,
    InvalidCapacity,
}

/// 1 項目の観測結果。値が取れたか、取れなかった（理由つき）か。
/// 未取得を値 0 で代用しないことが、この型の存在理由。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Field<T> {
    /// 取得できた値
    #[serde(rename = "value")]
    Value { value: T },
    /// 取得できなかった。理由は定義済みのコードで表す
    #[serde(rename = "unknown")]
    Unknown { reason: UnknownReason },
}

impl<T> Field<T> {
    pub fn unknown(reason: UnknownReason) -> Self {
        Field::Unknown { reason }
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

fn unobserved<T>() -> Field<T> {
    Field::unknown(UnknownReason::NotObserved)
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
    pub mounts: Field<Vec<MountObservation>>,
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

/// タスク集計に使う状態ラベル。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Running,
    Waiting,
}

/// タスクは状態別の件数だけ（中身は含めない）
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TasksGroup {
    pub counts_by_state: Field<BTreeMap<TaskState, u64>>,
}

/// VM ノード 1 回分の観測。構築・デシリアライズ時に検証されたデータを保持する。
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "ObservationData")]
pub struct VmObservation(ObservationData);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ObservationData {
    schema: String,
    node_id: String,
    observed_at_ms: i64,
    source: String,
    identity: Identity,
    #[serde(flatten)]
    fields: ObservationFields,
}

/// 観測項目。まとめて供給する場合は `VmObservation::set_fields` で検証して反映する。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ObservationFields {
    pub cpu: CpuGroup,
    pub memory: MemoryGroup,
    pub storage: StorageGroup,
    pub auth: AuthGroup,
    pub connectivity: ConnectivityGroup,
    pub agent: AgentGroup,
    pub tasks: TasksGroup,
}

impl TryFrom<ObservationData> for VmObservation {
    type Error = String;

    fn try_from(data: ObservationData) -> Result<Self, Self::Error> {
        let observation = Self(data);
        observation.validate()?;
        Ok(observation)
    }
}

impl Serialize for VmObservation {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        self.0.serialize(serializer)
    }
}

impl ObservationFields {
    fn validate(&self) -> Result<(), String> {
        let cpu = &self.cpu;
        for field in [&cpu.usage_percent, &cpu.load1, &cpu.load5, &cpu.load15, &cpu.allocated_cpus] {
            if field.as_option().is_some_and(|&value| !nonnegative_finite(value)) {
                return Err("CPU の観測値は有限の非負値が必要".into());
            }
        }
        Ok(())
    }
}

impl VmObservation {
    /// 全項目が未取得の観測を作る。ここから観測できた分だけ埋める（埋まらなかった分は
    /// 未取得のまま残り、0 にはならない）
    pub fn new(node_id: &str, environment: &str, source: &str, observed_at_ms: i64) -> Result<Self, String> {
        Self::try_from(ObservationData {
            schema: SCHEMA.into(),
            node_id: node_id.into(),
            observed_at_ms,
            source: source.into(),
            identity: Identity { node_id: node_id.into(), environment: environment.into(), os: "linux".into() },
            fields: ObservationFields {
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
                storage: StorageGroup { mounts: unobserved() },
                auth: AuthGroup { gh_auth_ok: unobserved(), oauth_expires_at_ms: unobserved() },
                connectivity: ConnectivityGroup { tailscale_reachable: unobserved(), github_reachable: unobserved() },
                agent: AgentGroup { runtime_alive: unobserved(), active_subagents: unobserved(), cron_last_runs: unobserved() },
                tasks: TasksGroup { counts_by_state: unobserved() },
            },
        })
    }

    /// 台帳の node_id は identity から参照できる。
    pub fn identity(&self) -> &Identity {
        &self.0.identity
    }

    pub fn source(&self) -> &str {
        &self.0.source
    }

    pub fn observed_at_ms(&self) -> i64 {
        self.0.observed_at_ms
    }

    pub fn fields(&self) -> &ObservationFields {
        &self.0.fields
    }

    pub fn set_fields(&mut self, fields: ObservationFields) -> Result<(), String> {
        fields.validate()?;
        self.0.fields = fields;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        let data = &self.0;
        if data.schema != SCHEMA {
            return Err("schema が違う".into());
        }
        if data.node_id.trim().is_empty() || data.identity.node_id != data.node_id {
            return Err("node_id が空、または identity と一致しない".into());
        }
        if data.observed_at_ms <= 0 {
            return Err("observed_at_ms が無い".into());
        }
        if data.source.trim().is_empty() {
            return Err("source が無い".into());
        }
        data.fields.validate()
    }

    pub fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    /// /proc の読み取り結果（文字列）から CPU・メモリを埋める。読めなかった入力は
    /// 対応する項目を未取得（理由つき）にする。cgroup の制限値はここでは埋めない
    /// （コンテナ内から読めない前提で、読めた環境だけが呼び出し側で別途設定する）
    pub fn fill_from_proc(&mut self, snap: &ProcSnapshot) {
        let fields = &mut self.0.fields;
        let (meminfo, reason) = match &snap.meminfo {
            Some(text) => (parse_meminfo(text), UnknownReason::MissingOrInvalid),
            None => (MemInfo::default(), UnknownReason::ReadFailed),
        };
        fields.memory.guest_visible_total_kb = field_from(meminfo.total_kb, reason);
        fields.memory.guest_available_kb = field_from(meminfo.available_kb, reason);
        fields.memory.swap_total_kb = field_from(meminfo.swap_total_kb, reason);
        fields.memory.swap_used_kb = field_from(meminfo.swap_used_kb(), reason);

        match snap.loadavg.as_deref().and_then(parse_loadavg) {
            Some((l1, l5, l15)) => {
                fields.cpu.load1 = Field::Value { value: l1 };
                fields.cpu.load5 = Field::Value { value: l5 };
                fields.cpu.load15 = Field::Value { value: l15 };
            }
            None => {
                let reason = proc_failure_reason(&snap.loadavg);
                fields.cpu.load1 = Field::unknown(reason);
                fields.cpu.load5 = Field::unknown(reason);
                fields.cpu.load15 = Field::unknown(reason);
            }
        }
        fields.cpu.visible_cpus = field_from(snap.stat.as_deref().and_then(count_visible_cpus), proc_failure_reason(&snap.stat));
        fields.cpu.usage_percent = Field::unknown(UnknownReason::NeedsTwoSamples);
        fields.memory.process_rss_sum_kb = field_from(snap.rss_sum_kb, UnknownReason::MissingOrInvalid);
        if fields.memory.cgroup_limit_kb.is_unknown() {
            fields.memory.cgroup_limit_kb = Field::unknown(UnknownReason::UnavailableInContainer);
        }
    }

    /// 容量の読み取り結果（statvfs の生値）から 1 マウントを足す。呼び出し側
    /// （tune-cli の rustix 等）が読んだ値を渡す。読めなかったマウントは未取得で足す
    pub fn push_mount(&mut self, mount: &str, cap: Option<MountCapacity>, note: Option<String>) {
        let (total_bytes, available_bytes) = match cap.and_then(|c| c.bytes()) {
            Some((total, available)) => (Field::Value { value: total }, Field::Value { value: available }),
            None => {
                let reason = if cap.is_some() { UnknownReason::InvalidCapacity } else { UnknownReason::ReadFailed };
                (Field::unknown(reason), Field::unknown(reason))
            }
        };
        let entry = MountObservation { mount: mount.into(), total_bytes, available_bytes, note };
        let mounts = &mut self.0.fields.storage.mounts;
        match mounts {
            Field::Value { value } => value.push(entry),
            Field::Unknown { .. } => *mounts = Field::Value { value: vec![entry] },
        }
    }
}

fn proc_failure_reason(input: &Option<String>) -> UnknownReason {
    if input.is_some() { UnknownReason::MissingOrInvalid } else { UnknownReason::ReadFailed }
}

fn field_from<T>(v: Option<T>, reason: UnknownReason) -> Field<T> {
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
    /// (総量, 利用可能) のバイト数。フラグメントサイズが 0 または換算が溢れる場合は None
    pub fn bytes(&self) -> Option<(u64, u64)> {
        if self.fragment_size == 0 {
            return None;
        }
        Some((self.blocks.checked_mul(self.fragment_size)?, self.blocks_available.checked_mul(self.fragment_size)?))
    }
}

/// /proc から読んだ文字列の束。実読み取りと切り分けて、解析を単体で確かめられるようにする
#[derive(Clone, Debug, Default)]
pub struct ProcSnapshot {
    pub meminfo: Option<String>,
    pub loadavg: Option<String>,
    pub stat: Option<String>,
    /// /proc/*/status の VmRSS 合計（kB）。完全な合計を得られなければ None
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
    MemInfo {
        total_kb: unique_kb(text, "MemTotal"),
        available_kb: unique_kb(text, "MemAvailable"),
        swap_total_kb: unique_kb(text, "SwapTotal"),
        swap_free_kb: unique_kb(text, "SwapFree"),
    }
}

fn unique_kb(text: &str, key: &str) -> Option<u64> {
    let mut records = text.lines().filter_map(|line| {
        let rest = line.trim_start().strip_prefix(key)?;
        (rest.is_empty() || rest.starts_with(|c: char| c == ':' || c.is_whitespace())).then_some(rest)
    });
    let mut value = records.next()?.trim_start().strip_prefix(':')?.split_whitespace();
    let kb = value.next()?.parse().ok()?;
    if value.next() != Some("kB") || value.next().is_some() || records.next().is_some() {
        return None;
    }
    Some(kb)
}

/// key で始まる行（key の直後が ':' か空白か行末）が 1 つでもあるか
#[cfg(any(target_os = "linux", test))]
fn has_key_line(text: &str, key: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().strip_prefix(key).is_some_and(|rest| rest.is_empty() || rest.starts_with(|c: char| c == ':' || c.is_whitespace())))
}

fn nonnegative_finite(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

/// /proc/loadavg の先頭 3 つ（1・5・15 分）
pub fn parse_loadavg(text: &str) -> Option<(f64, f64, f64)> {
    let mut it = text.split_whitespace();
    let (one, five, fifteen) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    [one, five, fifteen].into_iter().all(nonnegative_finite).then_some((one, five, fifteen))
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
    pub fn total(&self) -> Option<u64> {
        [self.user, self.nice, self.system, self.idle, self.iowait, self.irq, self.softirq, self.steal].into_iter().try_fold(0, u64::checked_add)
    }

    pub fn idle_all(&self) -> Option<u64> {
        self.idle.checked_add(self.iowait)
    }

    /// 前回との差分から使用率（%）。差分がゼロ、カウンターが減少、または差分の合計が溢れた場合は None
    pub fn usage_percent_since(&self, prev: &CpuTimes) -> Option<f64> {
        let delta = CpuTimes {
            user: self.user.checked_sub(prev.user)?,
            nice: self.nice.checked_sub(prev.nice)?,
            system: self.system.checked_sub(prev.system)?,
            idle: self.idle.checked_sub(prev.idle)?,
            iowait: self.iowait.checked_sub(prev.iowait)?,
            irq: self.irq.checked_sub(prev.irq)?,
            softirq: self.softirq.checked_sub(prev.softirq)?,
            steal: self.steal.checked_sub(prev.steal)?,
        };
        let total = delta.total()?;
        if total == 0 {
            return None;
        }
        let busy = total.checked_sub(delta.idle_all()?)?;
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
pub fn count_visible_cpus(stat_text: &str) -> Option<u64> {
    let mut labels = BTreeSet::new();
    for label in stat_text.lines().filter_map(|line| line.split_whitespace().next()) {
        let Some(index) = label.strip_prefix("cpu") else { continue };
        if !index.is_empty() && (!index.bytes().all(|c| c.is_ascii_digit()) || (index.len() > 1 && index.starts_with('0')) || index.parse::<u64>().is_err()) {
            return None;
        }
        if !labels.insert(index) {
            return None;
        }
    }
    labels.remove("");
    (!labels.is_empty()).then_some(labels.len() as u64)
}

/// /proc/<pid>/status の VmRSS（kB）
pub fn parse_vmrss_kb(status_text: &str) -> Option<u64> {
    unique_kb(status_text, "VmRSS")
}

#[cfg(any(target_os = "linux", test))]
fn sum_process_rss(statuses: impl IntoIterator<Item = std::io::Result<String>>) -> Option<u64> {
    let mut total = None;
    for status in statuses {
        let text = status.ok()?;
        // カーネルスレッドとゾンビの status には VmRSS 行が無い（ユーザー空間の常駐メモリが無い）。
        // これを未取得扱いにすると、通常の Linux では合計が常に未取得になるため 0 として数える。
        // VmRSS 行があって読めない・重複する場合は従来どおり未取得にする。
        let kb = if has_key_line(&text, "VmRSS") { parse_vmrss_kb(&text)? } else { 0 };
        total = Some(total.unwrap_or(0u64).checked_add(kb)?);
    }
    total
}

/// `gh auth status` の終了コードから認証の有無を作る。実行自体ができなかった
/// （None）場合は「認証なし」ではなく未取得にする。秘密の値は扱わない
pub fn gh_auth_field(exit_code: Option<i32>) -> Field<bool> {
    match exit_code {
        Some(0) => Field::Value { value: true },
        Some(_) => Field::Value { value: false },
        None => Field::unknown(UnknownReason::CommandUnavailable),
    }
}

/// OAuth の失効時刻。台帳等に無ければ未取得（推測で埋めない）
pub fn oauth_expiry_field(expires_at_ms: Option<i64>) -> Field<i64> {
    field_from(expires_at_ms, UnknownReason::MissingExpiry)
}

/// Linux の実読み取り（読み取り専用）。読めなかったファイルは None のまま残し、
/// 呼び出し側（fill_from_proc）が未取得として表す
#[cfg(target_os = "linux")]
pub fn read_proc_snapshot() -> ProcSnapshot {
    read_proc_snapshot_from(std::path::Path::new("/proc"))
}

#[cfg(any(target_os = "linux", test))]
fn read_proc_snapshot_from(proc_root: &std::path::Path) -> ProcSnapshot {
    let read = |name: &str| std::fs::read_to_string(proc_root.join(name)).ok();
    let rss_sum_kb = (|| {
        let statuses = std::fs::read_dir(proc_root).ok()?.filter_map(|entry| {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };
            if !entry.file_name().as_encoded_bytes().iter().all(u8::is_ascii_digit) {
                return None;
            }
            // 列挙後にプロセスが終了した場合も、合計は未取得とする。
            Some(std::fs::read_to_string(entry.path().join("status")))
        });
        sum_process_rss(statuses)
    })();
    ProcSnapshot { meminfo: read("meminfo"), loadavg: read("loadavg"), stat: read("stat"), rss_sum_kb }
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
        assert_eq!(count_visible_cpus(STAT), Some(4));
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
        let f: Field<u64> = Field::unknown(UnknownReason::ReadFailed);
        let j = serde_json::to_value(&f).unwrap();
        assert_eq!(j["state"], "unknown");
        assert_eq!(j["reason"], "read_failed");
        assert!(j.get("value").is_none(), "未取得に値を持たせない");
        let back: Field<u64> = serde_json::from_value(j).unwrap();
        assert!(back.is_unknown());
        assert_eq!(back.as_option(), None);
    }

    #[test]
    fn fill_from_proc_keeps_visible_and_unobtainable_separate() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1_700_000_000_000).unwrap();
        obs.fill_from_proc(&ProcSnapshot {
            meminfo: Some(MEMINFO.into()),
            loadavg: Some("0.50 0.30 0.10 1/234 5678".into()),
            stat: Some(STAT.into()),
            rss_sum_kb: Some(420_000),
        });
        assert_eq!(obs.fields().memory.guest_visible_total_kb.as_option(), Some(&8_000_000));
        assert_eq!(obs.fields().memory.process_rss_sum_kb.as_option(), Some(&420_000));
        assert_eq!(obs.fields().memory.swap_used_kb.as_option(), Some(&360_000));
        assert_eq!(obs.fields().cpu.visible_cpus.as_option(), Some(&4));
        // 割当と cgroup 制限値は /proc からは埋まらない（未取得のまま）
        assert!(obs.fields().memory.allocated_kb.is_unknown());
        assert!(obs.fields().memory.cgroup_limit_kb.is_unknown());
        // 使用率は 2 点差分が要るので単発では未取得
        assert!(obs.fields().cpu.usage_percent.is_unknown());
        obs.validate().unwrap();
        // JSON を往復しても未取得は未取得のまま
        let back: VmObservation = serde_json::from_value(obs.to_json().unwrap()).unwrap();
        assert_eq!(back, obs);
    }

    #[test]
    fn fill_from_proc_without_inputs_is_all_unknown() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1_700_000_000_000).unwrap();
        obs.fill_from_proc(&ProcSnapshot::default());
        assert!(obs.fields().memory.guest_visible_total_kb.is_unknown());
        assert!(obs.fields().cpu.load1.is_unknown());
        assert!(obs.fields().cpu.visible_cpus.is_unknown());
        assert!(obs.fields().memory.process_rss_sum_kb.is_unknown());
    }

    #[test]
    fn constructor_rejects_invalid_observation_metadata() {
        assert!(VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 0).is_err());
        assert!(VmObservation::new(" ", "vm-container", "vm-telemetry/test", 1).is_err());
        assert!(VmObservation::new("vm-fixture", "vm-container", " \t", 1).is_err());
    }

    #[test]
    fn invalid_cpu_values_cannot_replace_observed_fields() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let mut fields = obs.fields().clone();
        fields.cpu.load1 = Field::Value { value: f64::NAN };
        assert!(obs.set_fields(fields).is_err());
        assert!(obs.fields().cpu.load1.is_unknown());

        let mut json = obs.to_json().unwrap();
        json["cpu"]["load1"] = serde_json::json!({"state": "value", "value": -1.0});
        assert!(serde_json::from_value::<VmObservation>(json).is_err());
    }

    #[test]
    fn serde_rejects_invalid_observation_metadata() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let valid = serde_json::to_value(&obs).unwrap();
        for (key, invalid) in [
            ("schema", serde_json::json!("other-schema")),
            ("observed_at_ms", serde_json::json!(0)),
            ("node_id", serde_json::json!("other")),
            ("source", serde_json::json!(" \t")),
        ] {
            let mut json = valid.clone();
            json[key] = invalid;
            assert!(serde_json::from_value::<VmObservation>(json).is_err(), "{key}");
        }
        obs.0.source = " \t".into();
        assert!(serde_json::to_value(&obs).is_err());
        assert!(obs.to_json().is_err());
    }

    #[test]
    fn loadavg_rejects_negative_and_nonfinite_values() {
        assert_eq!(parse_loadavg("0 -1 0"), None);
        assert_eq!(parse_loadavg("NaN 0 0"), None);
        assert_eq!(parse_loadavg("0 0 inf"), None);
        assert_eq!(parse_loadavg("0 0 0"), Some((0.0, 0.0, 0.0)));
    }

    #[test]
    fn cpu_usage_is_unknown_when_a_counter_decreases() {
        let previous = CpuTimes { user: 100, idle: 100, ..CpuTimes::default() };
        let current = CpuTimes { system: 200, idle: 150, ..CpuTimes::default() };
        assert_eq!(current.usage_percent_since(&previous), None);
    }

    #[test]
    fn cpu_usage_is_unknown_when_tick_sums_overflow() {
        let busy_overflow = CpuTimes { user: u64::MAX, system: 2, ..CpuTimes::default() };
        let idle_overflow = CpuTimes { idle: u64::MAX, iowait: 2, ..CpuTimes::default() };
        assert_eq!(busy_overflow.total(), None);
        assert_eq!(idle_overflow.idle_all(), None);
        assert_eq!(busy_overflow.usage_percent_since(&CpuTimes::default()), None);
        assert_eq!(idle_overflow.usage_percent_since(&CpuTimes::default()), None);
    }

    #[test]
    fn meminfo_rejects_wrong_units_and_duplicate_fields() {
        let m = parse_meminfo("MemTotal: 100 MB\nMemAvailable: 8 kB\nSwapTotal: 10 kB\nSwapFree: bad kB\nSwapFree: 3 kB\n");
        assert_eq!(m.total_kb, None);
        assert_eq!(m.available_kb, Some(8));
        assert_eq!(m.swap_used_kb(), None);
        assert_eq!(parse_meminfo("MemTotal: 4 kB\nMemTotal: 4 kB\n").total_kb, None);
    }

    #[test]
    fn malformed_or_duplicate_cpu_labels_do_not_report_a_count() {
        for line in ["cpu0 1 0 0 0 0 0 0 0", "cpuX 1 0 0 0 0 0 0 0", "cpu00 1 0 0 0 0 0 0 0"] {
            let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
            obs.fill_from_proc(&ProcSnapshot { stat: Some(format!("{STAT}{line}\n")), ..ProcSnapshot::default() });
            assert!(obs.fields().cpu.visible_cpus.is_unknown(), "{line}");
        }
    }

    #[test]
    fn vmrss_rejects_wrong_units_and_duplicate_fields() {
        assert_eq!(parse_vmrss_kb("VmRSS: 5 MB\n"), None);
        assert_eq!(parse_vmrss_kb("VmRSS: 5 kB\nVmRSS: 5 kB\n"), None);
    }

    #[test]
    fn process_rss_total_requires_all_entries_and_checked_addition() {
        let sum = |first: &str, second: &str| sum_process_rss([Ok(first.into()), Ok(second.into())]);
        assert_eq!(sum("VmRSS: 2 kB", "VmRSS: 3 kB"), Some(5));
        assert_eq!(sum("VmRSS: 2 kB", "VmRSS: bad kB"), None);
        // カーネルスレッド（VmRSS 行なし）は 0 として数え、合計を未取得にしない
        assert_eq!(sum("VmRSS: 2 kB", "Name:\tkthreadd\nState:\tS (sleeping)\n"), Some(2));
        assert_eq!(sum_process_rss([Ok("Name:\tkworker/0:0\n".into())]), Some(0));
        // VmRSS 行があるのに値が読めない・重複するなら未取得
        assert_eq!(sum("VmRSS: 2 kB", "VmRSS:\n"), None);
        assert_eq!(sum("VmRSS: 2 kB", "VmRSS: 1 kB\nVmRSS: 1 kB\n"), None);
        assert_eq!(sum(&format!("VmRSS: {} kB", u64::MAX), "VmRSS: 1 kB"), None);
        assert_eq!(sum_process_rss([]), None);

        use std::io::{Error, ErrorKind};
        assert_eq!(sum_process_rss([Ok("VmRSS: 0 kB".into())]), Some(0));
        assert_eq!(sum_process_rss([Ok("VmRSS: 2 kB".into()), Err(Error::from(ErrorKind::NotFound))]), None);
        assert_eq!(sum_process_rss([Ok("VmRSS: 2 kB".into()), Err(Error::from(ErrorKind::PermissionDenied))]), None);
    }

    #[test]
    fn proc_snapshot_reports_unknown_rss_if_an_enumerated_pid_has_no_status() {
        use std::fs;

        let proc_root = std::env::temp_dir().join(format!("kt-vm-proc-{}-{}", std::process::id(), crate::db::now_ms()));
        fs::create_dir(&proc_root).unwrap();
        fs::create_dir(proc_root.join("101")).unwrap();
        fs::write(proc_root.join("101/status"), "VmRSS: 2 kB\n").unwrap();
        let complete = read_proc_snapshot_from(&proc_root);
        fs::create_dir(proc_root.join("102")).unwrap();
        let incomplete = read_proc_snapshot_from(&proc_root);
        fs::remove_dir_all(&proc_root).unwrap();

        assert_eq!(complete.rss_sum_kb, Some(2));
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        obs.fill_from_proc(&incomplete);
        assert_eq!(obs.fields().memory.process_rss_sum_kb, Field::unknown(UnknownReason::MissingOrInvalid));
    }

    #[test]
    fn json_rejects_arbitrary_reasons_and_task_labels() {
        let obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let mut auth = obs.to_json().unwrap();
        auth["auth"]["gh_auth_ok"]["reason"] = serde_json::json!("fixture-private-text");
        assert!(serde_json::from_value::<VmObservation>(auth).is_err());
        let mut tasks = obs.to_json().unwrap();
        tasks["tasks"]["counts_by_state"] = serde_json::json!({
            "state": "value", "value": {"running": 1, "fixture-private-text": 2}
        });
        assert!(serde_json::from_value::<VmObservation>(tasks).is_err());
    }

    #[test]
    fn unobserved_mounts_serialize_with_a_reason() {
        let obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let json = obs.to_json().unwrap();
        assert_eq!(json["storage"]["mounts"]["state"], "unknown");
        assert!(json["storage"]["mounts"]["reason"].is_string());
    }

    #[test]
    fn zero_fragment_size_makes_mount_capacity_unknown() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let cap = MountCapacity { blocks: 1, blocks_available: 0, fragment_size: 0 };
        obs.push_mount("/tmp", Some(cap), None);
        assert_eq!(cap.bytes(), None);
        let mounts = obs.fields().storage.mounts.as_option().unwrap();
        assert_eq!(mounts[0].total_bytes, Field::unknown(UnknownReason::InvalidCapacity));
        assert_eq!(mounts[0].available_bytes, Field::unknown(UnknownReason::InvalidCapacity));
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
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        obs.push_mount("/home", Some(cap), Some("圧縮で du と df がずれる".into()));
        obs.push_mount("/tmp", None, None);
        let mounts = obs.fields().storage.mounts.as_option().unwrap();
        assert_eq!(mounts[0].total_bytes.as_option(), Some(&4_096_000));
        assert_eq!(mounts[0].available_bytes.as_option(), Some(&1_638_400));
        assert!(mounts[1].total_bytes.is_unknown());
    }

    #[test]
    fn tasks_counts_only() {
        let mut obs = VmObservation::new("vm-fixture", "vm-container", "vm-telemetry/test", 1).unwrap();
        let mut fields = obs.fields().clone();
        fields.tasks.counts_by_state = Field::Value { value: BTreeMap::from([(TaskState::Running, 2), (TaskState::Waiting, 1)]) };
        obs.set_fields(fields).unwrap();
        let j = obs.to_json().unwrap();
        assert_eq!(j["tasks"]["counts_by_state"]["value"], serde_json::json!({"running": 2, "waiting": 1}));
        assert_eq!(serde_json::from_value::<VmObservation>(j).unwrap(), obs);
    }
}
