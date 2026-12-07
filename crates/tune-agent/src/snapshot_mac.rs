//! Read-only macOS snapshot and its bounded filesystem collection workers.
use super::run;
#[path = "snapshot_mac/jobs.rs"]
mod jobs;
#[path = "snapshot_mac/netsec.rs"]
mod netsec;
#[path = "snapshot_mac/power.rs"]
mod power;
#[path = "snapshot_mac/processes.rs"]
mod processes;
#[path = "snapshot_mac/tools.rs"]
mod tools;
use crate::sample_mac::{memory, py_int, py_round, snapshot_cpu_busy, sysctl_i32, sysctl_u64};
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
        let r = run(binary, &["--mac-snapshot-worker", "capacity", mount], None, Duration::from_secs(10)).await;
        r.ok.then(|| r.out.trim().parse::<u64>().ok()).flatten()
    } else {
        None
    };
    disk_report(total, raw, important)
}

fn important_capacity(args: &[String]) -> ExitCode {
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
        "cores":sysctl_i32("hw.ncpu").unwrap_or_default(),"p_cores":sysctl_i32("hw.perflevel0.logicalcpu").unwrap_or_default(),
        "e_cores":sysctl_i32("hw.perflevel1.logicalcpu").unwrap_or_default(),"uptime_h":boot_secs.zip(now).map(|(b,n)| py_round((n-b as f64)/3600.0,1))});
    let page = sysctl_u64("hw.pagesize").filter(|n| *n > 0);
    let gib = 1024_f64.powi(3);
    let live = memory();
    let mem = json!({"total_gb":sysctl_u64("hw.memsize").map(|n| py_round(n as f64/gib,1)),
        "free_gb":page_gib(&vm,"Pages free",page),"wired_gb":page_gib(&vm,"Pages wired down",page),"compressed_gb":page_gib(&vm,"Pages occupied by compressor",page),
        "available_pct":live["used_pct"].as_f64().map(|v|100.0-v),"pressure":live["pressure"].as_str().unwrap_or("unknown"),
        "swap_used_gb":live["swap_used_gb"],"swap_total_gb":live["swap_total_gb"]});
    (host, json!(load()), mem)
}

pub(super) async fn snapshot(benchmark: bool, network: bool, skip_cache_sizes: bool) -> Result<Value, String> {
    tokio::time::timeout(Duration::from_secs(90), collect(benchmark, network, skip_cache_sizes)).await.map_err(|_| "Mac snapshot timed out")?
}

fn benchmark() -> Value {
    // A Rust loop has different costs from the historical CPython generator.
    let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
    let method = format!("rust-u64-squares-30m-v1-{}-{profile}", std::env::consts::ARCH);
    let mut runs = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        let mut sum = 0u64;
        for n in 0..30_000_000u64 {
            let n = std::hint::black_box(n);
            sum = sum.wrapping_add(n * n);
        }
        std::hint::black_box(sum);
        runs.push(py_round(start.elapsed().as_secs_f64() * 1000.0, 1).as_f64().unwrap_or_default());
    }
    let mut sorted = runs.clone();
    sorted.sort_by(f64::total_cmp);
    json!({"runs_ms":runs,"median_ms":sorted[2],"method":method})
}

// Directory enumeration and plist reads can block inside the OS on network volumes.
async fn worker(kind: &str, seconds: u64) -> Result<Value, String> {
    let binary = std::env::current_exe().map_err(|e| e.to_string())?;
    let r = run(binary, &["--mac-snapshot-worker", kind], None, Duration::from_secs(seconds)).await;
    if !r.ok {
        return Err(format!("{kind} {}", if r.timed_out { "timed out" } else { "failed" }));
    }
    serde_json::from_str(&r.out).map_err(|e| e.to_string())
}

pub fn worker_mode(args: &[String]) -> ExitCode {
    if args.first().is_some_and(|s| s == "capacity") {
        return important_capacity(&args[1..]);
    }
    let [mode] = args else { return ExitCode::from(2) };
    let mode = mode.as_str();
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return ExitCode::FAILURE };
    let value = rt.block_on(async {
        match mode {
            "snapshot-launchd-jobs" => {
                let (jobs, failing) = jobs::read().await;
                Some(json!({"jobs":jobs,"launchd_failing":failing}))
            }
            "snapshot-netsec" => netsec::read(true).await.ok().flatten(),
            _ => None,
        }
    });
    if let Some(value) = value {
        println!("{value}");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn collect(with_benchmark: bool, network: bool, skip_cache_sizes: bool) -> Result<Value, String> {
    let started = Instant::now();
    let (cpu, (host, load, memory), disk, containers, caches, tm, spotlight, (power, clock, gpus), jobs, processes, netsec) = tokio::join!(
        snapshot_cpu_busy(),
        system(),
        disk(),
        tools::containers(),
        tools::caches(skip_cache_sizes),
        text("/usr/bin/tmutil", &["status"]),
        text("/usr/bin/mdutil", &["-s", "/"]),
        power::read(),
        worker("snapshot-launchd-jobs", 25),
        processes::read(),
        async { if network { Some(worker("snapshot-netsec", 17).await) } else { None } }
    );
    let mut report = json!({"probe":"mac","probe_version":2,"implementation":"rust","bench":null});
    if with_benchmark {
        report["bench"] = benchmark();
    } else {
        report["benchmark_skipped"] = json!(true);
    }
    if let Some(netsec) = netsec {
        report["netsec"] = netsec.unwrap_or_else(|reason| json!({"v":1,"errors":{"collection":reason}}));
    }
    report["processes"] = processes;
    let mut jobs = jobs?;
    report["jobs"] = jobs["jobs"].take();
    report["launchd_failing"] = jobs["launchd_failing"].take();
    report["power"] = power;
    report["cpu_clock"] = clock;
    report["gpus"] = gpus;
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
    report["section_implementations"] = json!({"host":"rust","load":"rust","memory":"rust","cpu_busy":"rust","disk":"rust","containers":"rust","caches":"rust","time_machine_running":"rust","spotlight":"rust","power":"rust","cpu_clock":"rust","gpus":"rust","jobs":"rust","processes":"rust","launchd_failing":"rust"});
    if network {
        report["section_implementations"]["netsec"] = json!("rust");
    }
    Ok(report)
}

pub fn main(args: &[String]) -> ExitCode {
    let args = if let [flag, dir, tail @ ..] = args
        && flag == "--sensor-dir"
    {
        if !std::path::Path::new(dir).is_absolute() {
            return ExitCode::from(2);
        }
        let _ = crate::sample_mac::EMBEDDED_SENSOR_DIR.set(dir.into());
        tail
    } else {
        args
    };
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
