//! Bounded, read-only measurements used by the cache reuse protocol.
use super::{py_round, run};
use crate::probe::path_env;
use serde_json::{Value, json};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

const CACHE_DIRS: [&str; 8] = [
    "~/Library/Caches",
    "~/Library/Developer/Xcode/DerivedData",
    "~/Library/Developer/CoreSimulator/Devices",
    "~/.npm/_cacache",
    "~/.cache",
    "~/Library/Caches/Homebrew",
    "~/.colima",
    "~/Library/Containers/com.docker.docker/Data",
];

async fn cache_size(home: PathBuf, name: &'static str) -> Option<Value> {
    let path = home.join(&name[2..]);
    if !path.is_dir() {
        return None;
    }
    let result = crate::probe::run_os("/usr/bin/du", [std::ffi::OsStr::new("-sk"), path.as_os_str()], None, Duration::from_secs(6)).await;
    Some(cache_row(name, &result))
}

fn cache_row(name: &str, result: &crate::probe::Out) -> Value {
    let size = result.out.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()).and_then(|v| py_round(v as f64 / 1_048_576.0, 2).as_f64());
    if result.timed_out {
        json!({"path":name,"gb":null,"timeout":true})
    } else if result.ok {
        json!({"path":name,"gb":size})
    } else if result.started {
        json!({"path":name,"gb":null,"partial_gb":size.filter(|v| *v>0.0)})
    } else {
        json!({"path":name,"gb":null})
    }
}

pub(super) async fn caches(skip: bool) -> Option<Vec<Value>> {
    if skip {
        return None;
    }
    let mut group = tokio::task::JoinSet::new();
    if let Some(home) = std::env::home_dir() {
        for (i, name) in CACHE_DIRS.into_iter().enumerate() {
            let home = home.clone();
            group.spawn(async move { (i, cache_size(home, name).await) });
        }
    }
    let mut rows = vec![None; CACHE_DIRS.len()];
    while let Some(row) = group.join_next().await {
        if let Ok((i, value)) = row {
            rows[i] = value;
        }
    }
    Some(rows.into_iter().flatten().collect())
}

fn gib(value: &Value, unit: f64) -> Value {
    py_round(value.as_f64().unwrap_or_default() / unit, 1)
}

pub(super) async fn containers() -> Value {
    let mut result = json!({});
    let colima = std::env::split_paths(&path_env())
        .map(|p| p.join("colima"))
        .find(|p| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
        .or_else(|| Path::new("/opt/homebrew/bin/colima").exists().then(|| PathBuf::from("/opt/homebrew/bin/colima")));
    if let Some(path) = colima {
        let rows = run(path, &["list", "--json"], None, Duration::from_secs(8)).await;
        let vms: Vec<_> = rows.out.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(Value::is_object).map(|v| {
            json!({"name":v["name"],"status":v["status"],"cpus":v["cpus"],"memory_gb":gib(&v["memory"],1_073_741_824.0),"disk_gb":gib(&v["disk"],1_073_741_824.0)})
        }).collect();
        result["colima"] = json!(vms);
    }
    let settings = std::env::home_dir()
        .map(|h| h.join("Library/Group Containers/group.com.docker/settings-store.json"))
        .and_then(|p| std::fs::File::open(p).ok())
        .and_then(|file| serde_json::from_reader::<_, Value>(file).ok());
    if let Some(settings) = settings.filter(|s| s.is_object() && s.get("MemoryMiB").is_none_or(Value::is_number)) {
        result["docker_desktop"] = json!({"memory_gb":gib(&settings["MemoryMiB"],1024.0),"cpus":settings["Cpus"]});
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Out;

    #[test]
    fn missing_partial_zero_and_timeout_are_distinct_cache_observations() {
        let mut sample = Out { started: true, timed_out: false, ok: true, out: "0\tpath".into(), err: String::new() };
        assert_eq!(cache_row("folder", &sample), json!({"path":"folder","gb":0.0}));
        sample.ok = false;
        assert_eq!(cache_row("folder", &sample), json!({"path":"folder","gb":null,"partial_gb":null}));
        sample.out = "1048576\tpath".into();
        assert_eq!(cache_row("folder", &sample), json!({"path":"folder","gb":null,"partial_gb":1.0}));
        sample.timed_out = true;
        assert_eq!(cache_row("folder", &sample), json!({"path":"folder","gb":null,"timeout":true}));
        sample.timed_out = false;
        sample.started = false;
        assert_eq!(cache_row("folder", &sample), json!({"path":"folder","gb":null}));
    }
}
