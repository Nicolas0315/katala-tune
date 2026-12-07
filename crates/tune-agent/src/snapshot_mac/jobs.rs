//! Read the installed launchd jobs and retain only the public fields used by the dashboard.
use super::{run, text};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
    }
}

fn schedule(job: &Value) -> String {
    let mut items = Vec::new();
    if let Some(n) = job["StartInterval"].as_i64().or_else(|| job["StartInterval"].as_str()?.parse().ok()) {
        items.push(format!("{n}秒ごと"));
    }
    if let Some(calendar) = job.get("StartCalendarInterval") {
        let rows = calendar.as_array().map(Vec::as_slice).unwrap_or_else(|| std::slice::from_ref(calendar));
        let times = rows
            .iter()
            .take(3)
            .filter_map(Value::as_object)
            .map(|o| {
                let mut parts: Vec<_> = o.iter().map(|(k, v)| format!("{k}={}", v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()))).collect();
                parts.sort();
                parts.join(",")
            })
            .collect::<Vec<_>>();
        items.push(format!("日時指定 {}", times.join("; ")));
    }
    if truthy(&job["RunAtLoad"]) {
        items.push("起動時".into());
    }
    if truthy(&job["KeepAlive"]) {
        items.push("常駐".into());
    }
    if truthy(&job["WatchPaths"]) || truthy(&job["QueueDirectories"]) {
        items.push("ファイル監視".into());
    }
    if items.is_empty() { "手動".into() } else { items.join("、") }
}

pub(super) fn directories() -> Vec<(PathBuf, &'static str)> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::home_dir() {
        dirs.push((home.join("Library/LaunchAgents"), "user"));
    }
    dirs.extend([(PathBuf::from("/Library/LaunchAgents"), "agent"), (PathBuf::from("/Library/LaunchDaemons"), "daemon")]);
    dirs
}

pub(super) fn plists(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut paths =
        std::fs::read_dir(dir)?.filter_map(Result::ok).map(|entry| entry.path()).filter(|p| p.extension().is_some_and(|s| s == "plist")).collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

pub(super) fn fields(path: &Path) -> Option<Value> {
    // Parsing locally also supports binary property lists. Only projected fields leave this process.
    use std::os::unix::fs::OpenOptionsExt;
    let source = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    if !source.metadata().ok()?.is_file() {
        return None;
    }
    plist::from_reader(std::io::BufReader::new(source)).ok()
}
pub(super) fn label_and_program<'a>(path: &Path, job: &'a Value) -> (String, Option<&'a str>) {
    let label = job["Label"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| path.file_stem().unwrap_or_default().to_string_lossy().into_owned());
    let program = job["Program"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| job["ProgramArguments"].get(0)?.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.rsplit('/').next().unwrap_or_default());
    (label, program)
}

async fn failing(entries: &[(&str, &str, &str)]) -> Vec<Value> {
    let mut bad: Vec<_> = entries
        .iter()
        .filter(|(pid, code, name)| *pid == "-" && !matches!(*code, "0" | "-") && !name.starts_with("com.apple."))
        .map(|(_, code, name)| json!({"label":name,"exit":code,"reason":null}))
        .collect();
    // SAFETY: getuid takes no arguments and returns the real user ID.
    #[allow(unsafe_code)]
    let uid = unsafe { libc::getuid() };
    let mut group = tokio::task::JoinSet::new();
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    for (index, entry) in bad.iter().take(20).enumerate() {
        let target = format!("gui/{uid}/{}", entry["label"].as_str().unwrap_or_default());
        let permits = permits.clone();
        group.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            let r = run("/bin/launchctl", &["print", &target], None, Duration::from_secs(4)).await;
            let reason = r
                .out
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("last exit reason"))
                .map(|(_, v)| v.trim().chars().take(300).collect::<String>());
            (index, reason)
        });
    }
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(row) = group.join_next().await {
            if let Ok((i, reason)) = row {
                bad[i]["reason"] = json!(reason);
            }
        }
    })
    .await;
    bad
}

pub(super) async fn read() -> (Vec<Value>, Vec<Value>) {
    let output = text("/bin/launchctl", &["list"]).await;
    let entries: Vec<_> = output
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut p = l.split('\t');
            let fields = (p.next()?, p.next()?, p.next()?);
            p.next().is_none().then_some(fields)
        })
        .collect();
    let loaded: BTreeMap<_, _> = entries.iter().map(|(pid, code, name)| (*name, (*pid, *code))).collect();
    let mut jobs = Vec::new();
    for (dir, scope) in directories() {
        for path in plists(&dir).unwrap_or_default() {
            let Some(job) = fields(&path) else {
                continue;
            };
            let (label, program) = label_and_program(&path, &job);
            if label.starts_with("com.apple.") {
                continue;
            }
            let found = loaded.get(label.as_str());
            let pid = found.and_then(|(p, _)| p.parse::<u32>().ok());
            let state = match (found, pid, scope) {
                (Some(_), Some(_), _) => "running",
                (Some(_), None, _) => "loaded",
                (None, _, "user") if truthy(&job["Disabled"]) => "disabled",
                (None, _, "user") => "not-loaded",
                _ => "unknown",
            };
            jobs.push(json!({"kind":"launchd","id":label,"name":label,"scope":scope,"state":state,"pid":pid,
                "last_result":found.and_then(|(_,r)|r.parse::<i64>().ok()),"schedule":schedule(&job),"program":program,"plist":(scope=="user").then_some(&path)}));
        }
    }
    (jobs, failing(&entries).await)
}
