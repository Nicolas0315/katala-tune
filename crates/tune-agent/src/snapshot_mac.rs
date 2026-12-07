//! Native host, load, memory and CPU utilization sections of the macOS snapshot.
use super::{MAC_PROBE, run};
#[path = "snapshot_mac/tools.rs"]
mod tools;
use crate::sample_mac::{memory, py_int, py_round, snapshot_cpu_busy, sysctl};
use serde_json::{Value, json};
use std::{
    path::Path,
    process::ExitCode,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

async fn text(cmd: &str, args: &[&str]) -> String {
    run(cmd, args, None, Duration::from_secs(8)).await.out.trim().to_owned()
}

fn load() -> Option<[Value; 3]> {
    let mut averages = [0.0; 3];
    // SAFETY: getloadavg writes at most three doubles and does not retain this pointer.
    #[allow(unsafe_code)]
    let count = unsafe { libc::getloadavg(averages.as_mut_ptr(), 3) };
    (count == 3).then(|| averages.map(|n| py_round(n, 2)))
}

fn page_gib(vm: &str, key: &str, page: Option<u64>) -> Option<Value> {
    let count = vm
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(label, _)| label.trim_matches('"') == key)
        .and_then(|(_, s)| s.trim().trim_end_matches('.').parse::<u64>().ok());
    count.zip(page).map(|(count, page)| py_round(count as f64 * page as f64 / 1024_f64.powi(3), 2))
}

fn disk_report(total: u64, raw: u64, important: Option<u64>) -> Result<Value, String> {
    if total == 0 {
        return Err("Mac snapshot volume has no reported capacity".into());
    }
    let effective = important.filter(|n| *n > 0).unwrap_or(raw);
    let gib = 1024_f64.powi(3);
    Ok(json!([{"mount":"/","total_gb":py_int(total as f64/gib),"raw_free_gb":py_int(raw as f64/gib),
        "free_gb":py_int(effective as f64/gib),"free_pct":py_round(effective as f64/total as f64*100.0,1)}]))
}

async fn disk() -> Result<Value, String> {
    let mount = if Path::new("/System/Volumes/Data").exists() { "/System/Volumes/Data" } else { "/" };
    let (total, raw) = tune_volume::capacity(Path::new(mount)).map_err(|_| "Mac snapshot volume unavailable")?;
    // Isolate Foundation so a slow filesystem query can be terminated at the legacy deadline.
    let important = if let Ok(binary) = std::env::current_exe() {
        let r = run(binary, &["snapshot-important-capacity", mount], None, Duration::from_secs(10)).await;
        r.ok.then(|| r.out.trim().parse::<u64>().ok()).flatten()
    } else {
        None
    };
    disk_report(total, raw, important)
}

pub(crate) fn important_capacity(args: &[String]) -> ExitCode {
    let [path] = args else { return ExitCode::from(2) };
    if !matches!(path.as_str(), "/" | "/System/Volumes/Data") {
        return ExitCode::from(2);
    }
    match tune_volume::important_available(Path::new(path)) {
        Some(bytes) => {
            println!("{bytes}");
            ExitCode::SUCCESS
        }
        None => ExitCode::FAILURE,
    }
}

async fn system() -> (Value, Value, Value) {
    let (os, model, cpu, boot, vm) = tokio::join!(
        text("/usr/bin/sw_vers", &["-productVersion"]),
        text("/usr/sbin/sysctl", &["-n", "hw.model"]),
        text("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]),
        text("/usr/sbin/sysctl", &["-n", "kern.boottime"]),
        text("/usr/bin/vm_stat", &[]),
    );
    let boot_secs = boot.split_once("sec = ").and_then(|(_, s)| s.split(',').next()?.trim().parse::<u64>().ok());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|t| t.as_secs_f64());
    let host = json!({"hostname":gethostname::gethostname().to_string_lossy(),"os":format!("macOS {os}"),"model":model,"cpu":cpu,
        "cores":sysctl::<i32>("hw.ncpu").unwrap_or_default(),"p_cores":sysctl::<i32>("hw.perflevel0.logicalcpu").unwrap_or_default(),
        "e_cores":sysctl::<i32>("hw.perflevel1.logicalcpu").unwrap_or_default(),"uptime_h":boot_secs.zip(now).map(|(b,n)| py_round((n-b as f64)/3600.0,1))});
    let page = sysctl::<u64>("hw.pagesize").filter(|n| *n > 0);
    let gib = 1024_f64.powi(3);
    let live = memory();
    let mem = json!({"total_gb":sysctl::<u64>("hw.memsize").map(|n| py_round(n as f64/gib,1)),
        "free_gb":page_gib(&vm,"Pages free",page),"wired_gb":page_gib(&vm,"Pages wired down",page),"compressed_gb":page_gib(&vm,"Pages occupied by compressor",page),
        "available_pct":live["used_pct"].as_f64().map(|v|100.0-v),"pressure":live["pressure"].as_str().unwrap_or("unknown"),
        "swap_used_gb":live["swap_used_gb"],"swap_total_gb":live["swap_total_gb"]});
    (host, json!(load()), mem)
}

pub(super) async fn snapshot(benchmark: bool, network: bool, skip_cache_sizes: bool) -> Result<Value, String> {
    let started = Instant::now();
    let limit = Duration::from_secs(90);
    let mut args = vec!["python3", "-", "--native-system", "--skip-benchmark"];
    if skip_cache_sizes {
        args.push("--skip-cache-sizes");
    }
    if !network {
        args.push("nonet");
    }
    let (cpu, legacy, (host, load, memory), disk, containers, caches, tm, spotlight) = tokio::join!(
        snapshot_cpu_busy(),
        run("/usr/bin/env", &args, Some(MAC_PROBE.as_bytes()), limit),
        system(),
        disk(),
        tools::containers(),
        tools::caches(skip_cache_sizes),
        text("/usr/bin/tmutil", &["status"]),
        text("/usr/bin/mdutil", &["-s", "/"])
    );
    if !legacy.ok {
        return Err(if legacy.err.contains("秒で打ち切った") { "Mac snapshot timed out" } else { "Mac snapshot collection failed" }.into());
    }
    let mut report: Value = serde_json::from_str(legacy.out.trim()).map_err(|_| "invalid Mac snapshot")?;
    if report["probe"] != "mac"
        || report["probe_version"] != 2
        || !report["host"].is_null()
        || !report["load"].is_null()
        || !report["memory"].is_null()
        || report.get("cpu_busy").is_some()
        || ["disk", "caches", "cache_sizes_skipped", "containers", "time_machine_running", "spotlight"].iter().any(|key| report.get(*key).is_some())
    {
        return Err("unexpected Mac snapshot sections".into());
    }
    // Keep the historical single-threaded benchmark isolated from the CPU sampling interval.
    if benchmark {
        let result = run("/usr/bin/env", &["python3", "-", "--benchmark-only"], Some(MAC_PROBE.as_bytes()), limit.saturating_sub(started.elapsed())).await;
        if !result.ok {
            return Err("Mac snapshot benchmark failed".into());
        }
        report["bench"] = serde_json::from_str(result.out.trim()).map_err(|_| "invalid Mac benchmark")?;
        if let Some(object) = report.as_object_mut() {
            object.remove("benchmark_skipped");
        }
    }
    report["containers"] = containers;
    report["time_machine_running"] = json!(tm.contains("Running = 1"));
    report["spotlight"] = json!(spotlight.lines().last().unwrap_or_default().trim());
    report["cache_sizes_can_skip"] = json!(true);
    if let Some(rows) = caches {
        report["caches"] = json!(rows);
    } else {
        report["cache_sizes_skipped"] = json!(true);
    }
    report["disk"] = disk?;
    report["cpu_busy"] = cpu;
    report["host"] = host;
    report["load"] = load;
    report["memory"] = memory;
    report["elapsed_s"] = py_round(started.elapsed().as_secs_f64(), 1);
    report["section_implementations"] = json!({"host":"rust","load":"rust","memory":"rust","cpu_busy":"rust","disk":"rust","containers":"rust","caches":"rust","time_machine_running":"rust","spotlight":"rust"});
    Ok(report)
}

pub(crate) fn main(args: &[String]) -> ExitCode {
    if args.iter().any(|s| !matches!(s.as_str(), "--skip-benchmark" | "nonet" | "--skip-cache-sizes")) {
        return ExitCode::from(2);
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return ExitCode::FAILURE };
    match rt.block_on(snapshot(
        !args.iter().any(|s| s == "--skip-benchmark"),
        !args.iter().any(|s| s == "nonet"),
        args.iter().any(|s| s == "--skip-cache-sizes"),
    )) {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disk_effective_and_raw_space_remain_distinct() {
        let gib = 1 << 30;
        let raw = disk_report(8 * gib, 2 * gib, None).unwrap();
        assert_eq!(raw[0]["free_pct"], 25.0);
        assert_eq!(raw, disk_report(8 * gib, 2 * gib, Some(0)).unwrap());
        assert_eq!(disk_report(8 * gib, 0, None).unwrap()[0]["free_gb"], 0);
        let effective = disk_report(8 * gib, 2 * gib, Some(5 * gib)).unwrap();
        assert_eq!(effective[0], json!({"mount":"/","total_gb":8,"raw_free_gb":2,"free_gb":5,"free_pct":62.5}));
        assert!(disk_report(0, 0, None).is_err());
    }

    #[test]
    fn absent_or_invalid_page_counters_are_missing_while_measured_zero_is_retained() {
        assert_eq!(page_gib("Pages free: 0.", "Pages free", Some(4096)), Some(json!(0.0)));
        assert_eq!(page_gib("Pages free: 0.", "Pages wired down", Some(4096)), None);
        assert_eq!(page_gib("Pages free: invalid", "Pages free", Some(4096)), None);
        assert_eq!(page_gib("Pages free: 0.", "Pages free", None), None);
    }
}
