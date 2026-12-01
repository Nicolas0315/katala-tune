//! Read the machine-safe Doctor contract without forwarding caller-controlled text.

use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Read,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_BYTES: u64 = 256 * 1024;
const MAX_FRESHNESS_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const INVALID_REPORT: &str = "Doctor v1 レポートが読み取れないか、形式が不正です";

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "SCREAMING_SNAKE_CASE")]
struct Counts {
    pass: u32,
    warn: u32,
    fail: u32,
    unknown: u32,
    not_applicable: u32,
}

impl Counts {
    fn add(&mut self, other: Self) -> Option<()> {
        self.pass = self.pass.checked_add(other.pass)?;
        self.warn = self.warn.checked_add(other.warn)?;
        self.fail = self.fail.checked_add(other.fail)?;
        self.unknown = self.unknown.checked_add(other.unknown)?;
        self.not_applicable = self.not_applicable.checked_add(other.not_applicable)?;
        Some(())
    }

    fn worst(self) -> Option<Status> {
        // The Doctor v1 producer in env/scripts/doctor.sh ranks grouped findings in this order.
        [
            (self.fail, Status::Fail),
            (self.warn, Status::Warn),
            (self.unknown, Status::Unknown),
            (self.pass, Status::Pass),
            (self.not_applicable, Status::NotApplicable),
        ]
        .into_iter()
        .find_map(|(count, status)| (count != 0).then_some(status))
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Pass,
    Warn,
    Fail,
    Unknown,
    NotApplicable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Options {
    offline: bool,
    skip_repos: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    status: Status,
    counts: Counts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    observed_at: Option<String>,
    options: Options,
    exit_code: u32,
    counts: Counts,
    checks: Vec<Check>,
}

impl Report {
    fn is_valid(&self) -> bool {
        // WARN and UNKNOWN can accompany a zero Doctor exit code. FAIL cannot.
        if self.schema_version != 1 || self.checks.is_empty() || (self.counts.fail > 0 && self.exit_code == 0) {
            return false;
        }
        let mut ids = HashSet::new();
        let mut counts = Counts::default();
        for check in &self.checks {
            if check.id.trim().is_empty()
                || !ids.insert(&check.id)
                || check.counts.worst().as_ref() != Some(&check.status)
                || counts.add(check.counts).is_none()
            {
                return false;
            }
        }
        counts == self.counts
    }
}

fn read_report(path: &Path) -> Option<(Report, Option<SystemTime>)> {
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // A nonregular file substituted after the metadata check must not block on open.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    let report: Report = serde_json::from_slice(&bytes).ok()?;
    report.is_valid().then(|| (report, metadata.modified().ok()))
}

fn parse_observation(value: &str) -> Option<SystemTime> {
    // Doctor emits UTC to whole seconds as YYYY-MM-DDTHH:MM:SSZ.
    if value.len() != 20 || value.as_bytes()[10] != b'T' || !value.ends_with('Z') {
        return None;
    }
    let parsed = DateTime::parse_from_rfc3339(value).ok()?;
    if parsed.timestamp_subsec_nanos() != 0 {
        return None;
    }
    let seconds = parsed.timestamp();
    let offset = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 { UNIX_EPOCH.checked_sub(offset) } else { UNIX_EPOCH.checked_add(offset) }
}

fn freshness(time: Option<SystemTime>, now: SystemTime) -> &'static str {
    match time.and_then(|time| now.duration_since(time).ok()) {
        Some(age) if age <= MAX_FRESHNESS_AGE => "RECENT",
        Some(_) => "STALE",
        None => "UNKNOWN",
    }
}

pub(super) fn read(path: &Path) -> Result<Value, &'static str> {
    let (report, modified) = read_report(path).ok_or(INVALID_REPORT)?;
    let observed = report.observed_at.as_deref().and_then(parse_observation);
    let now = SystemTime::now();
    Ok(json!({
        "schema_version": report.schema_version,
        "options": report.options,
        "exit_code": report.exit_code,
        "counts": report.counts,
        "check_count": report.checks.len(),
        "file_mtime_freshness": freshness(modified, now),
        "observation_freshness": freshness(observed, now),
    }))
}
