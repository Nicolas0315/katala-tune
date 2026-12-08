use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn launch(arguments: &[&str], base: &std::path::Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_tune"))
        .args(arguments)
        .env("KATALA_TUNE_CONFIG", base.join("config/nodes.json"))
        .env("KATALA_TUNE_DATA_DIR", base.join("data"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn windows_probe_rejects_nonclosed_arguments_before_application_state() {
    let base = std::env::temp_dir().join(format!("kt-probe-cli-{}-{}", std::process::id(), tune_core::db::now_ms()));
    let mut child =
        launch(&["windows-probe-v1", "--helper-sha256", "0", "--benchmark", "2", "--network", "0", "--observe-wsl", "0", "--budget-ms", "120000"], &base);
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            let output = child.wait_with_output().unwrap();
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
            assert!(!base.exists());
            return;
        }
        assert!(Instant::now() < end, "windows probe parser exceeded finite exit window");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(windows)]
#[test]
fn native_embedded_probe_collects_a_real_snapshot_without_application_state() {
    use std::io::Read;
    let base = std::env::temp_dir().join(format!("kt-probe-real-{}-{}", std::process::id(), tune_core::db::now_ms()));
    let hash = tune_core::db::sha256_hex(&std::fs::read(env!("CARGO_BIN_EXE_tune")).unwrap());
    let mut child =
        launch(&["windows-probe-v1", "--helper-sha256", &hash, "--benchmark", "0", "--network", "0", "--observe-wsl", "0", "--budget-ms", "120000"], &base);
    drop(child.stdin.take());
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for (name, pipe) in [("out", Box::new(stdout) as Box<dyn Read + Send>), ("err", Box::new(stderr) as Box<dyn Read + Send>)] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let limit = if name == "out" { 1_048_576 } else { 65_536 };
            let mut bytes = Vec::new();
            let read = pipe.take(limit + 1).read_to_end(&mut bytes);
            let _ = tx.send((name, read.is_ok() && bytes.len() <= limit as usize, bytes));
        });
    }
    drop(tx);
    let end = Instant::now() + Duration::from_secs(125);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("real Windows probe exceeded its finite exit window");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = Vec::new();
    for _ in 0..2 {
        let (name, accepted, bytes) = rx.recv_timeout(Duration::from_secs(2)).expect("both owned pipes must reach EOF");
        assert!(accepted, "probe pipe exceeded its cap or failed");
        if name == "out" {
            out = bytes;
        }
    }
    assert!(status.success(), "real embedded probe must finish successfully: {status:?}");
    let text = String::from_utf8(out).unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(text.lines().last().expect("one snapshot line").trim_start_matches('\u{feff}')).unwrap();
    assert_eq!(snapshot["probe"], "windows");
    assert_eq!(snapshot["probe_version"], 2);
    assert_eq!(snapshot["section_implementations"]["physical_memory"], "rust");
    assert_eq!(snapshot["section_implementations"]["disk"], "rust");
    assert_eq!(snapshot["disk_availability"], "available");
    let fixed = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Where-Object Size | ForEach-Object { @{ mount=$_.DeviceID; total=[int]($_.Size/1GB) } })"#])
        .output().unwrap();
    assert!(fixed.status.success());
    let legacy: Vec<serde_json::Value> = serde_json::from_slice(&fixed.stdout).unwrap();
    let actual = snapshot["disk"].as_array().unwrap();
    assert_eq!(actual.len(), legacy.len());
    for volume in legacy {
        let row = actual.iter().find(|r| r["mount"] == volume["mount"]).expect("fixed drive present");
        assert_eq!(row["total_gb"], volume["total"]);
        assert!(row["free_gb"].as_f64().is_some_and(|n| n >= 0.0));
        assert!(row["free_pct"].as_f64().is_some_and(|n| (0.0..=100.0).contains(&n)));
    }
    assert_eq!(snapshot["section_implementations"]["operating_system"], "rust");
    assert_eq!(snapshot["os_availability"], "available");
    let os_reference=Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command",
        r#"$o=Get-CimInstance Win32_OperatingSystem -Property Caption,BuildNumber,LastBootUpTime;$j=@{label="$($o.Caption) $($o.BuildNumber)";hours=[math]::Round(((Get-Date)-$o.LastBootUpTime).TotalHours,1)}|ConvertTo-Json -Compress;$b=[Text.Encoding]::UTF8.GetBytes($j);[Console]::OpenStandardOutput().Write($b,0,$b.Length)"#]).output().unwrap();
    assert!(os_reference.status.success());
    let os_reference: serde_json::Value = serde_json::from_slice(&os_reference.stdout).unwrap();
    assert_eq!(snapshot["host"]["os"], os_reference["label"]);
    assert!((snapshot["host"]["uptime_h"].as_f64().unwrap() - os_reference["hours"].as_f64().unwrap()).abs() < 0.11);
    assert!(snapshot["memory"]["commit_pct"].as_f64().is_some_and(|v| (0.0..=100.0).contains(&v)));
    assert_eq!(snapshot["section_implementations"]["processor"], "rust");
    assert_eq!(snapshot["section_implementations"]["pagefile"], "rust");
    let hardware=Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command",
        r#"$c=Get-CimInstance Win32_Processor -Property Name,MaxClockSpeed|Select-Object -First 1;$p=@(Get-CimInstance Win32_PageFileUsage -Property AllocatedBaseSize,CurrentUsage,PeakUsage);$j=@{name=$c.Name.Trim();mhz=$c.MaxClockSpeed;count=$p.Count}|ConvertTo-Json -Compress;$b=[Text.Encoding]::UTF8.GetBytes($j);[Console]::OpenStandardOutput().Write($b,0,$b.Length)"#]).output().unwrap();
    assert!(hardware.status.success());
    let hardware: serde_json::Value = serde_json::from_slice(&hardware.stdout).unwrap();
    assert_eq!(snapshot["host"]["cpu"], hardware["name"]);
    assert_eq!(snapshot["host"]["max_mhz"].as_u64(), hardware["mhz"].as_u64());
    assert_eq!(snapshot["cpu_clock"]["nominal_mhz"], snapshot["host"]["max_mhz"]);
    assert_eq!(snapshot["pagefile_count"].as_u64(), hardware["count"].as_u64());
    assert_eq!(snapshot["pagefile_availability"], "available");
    for field in ["pagefile_alloc_mb", "pagefile_used_mb", "pagefile_peak_mb"] {
        if hardware["count"] == 0 {
            assert!(snapshot["memory"][field].is_null());
        } else {
            assert!(snapshot["memory"][field].as_u64().is_some());
        }
    }
    let services = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $rows = @(foreach ($n in 'SysMain','WSearch','DiagTrack') {
                $s = Get-Service $n -ErrorAction SilentlyContinue
                if ($s) { @{name=$n;status=[string]$s.Status;start=[string]$s.StartType} }
            })
            $j=ConvertTo-Json -InputObject $rows -Compress
            $b=[Text.Encoding]::UTF8.GetBytes($j);[Console]::OpenStandardOutput().Write($b,0,$b.Length)
        "#,
        ])
        .output()
        .unwrap();
    assert!(services.status.success());
    let services: serde_json::Value = serde_json::from_slice(&services.stdout).unwrap();
    assert_eq!(snapshot["services"], services);
    assert_eq!(snapshot["section_implementations"]["fixed_services"], "rust");
    let defender = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'SilentlyContinue'
            $mp = Get-MpComputerStatus
            $excl = $null; $pref = Get-MpPreference
            if ($pref -and $pref.ExclusionPath -and ($pref.ExclusionPath -notmatch 'N/A')) { $excl = @($pref.ExclusionPath).Count }
            $j = ConvertTo-Json -InputObject @{realtime=$mp.RealTimeProtectionEnabled; exclusions=$excl} -Compress
            $b = [Text.Encoding]::UTF8.GetBytes($j); [Console]::OpenStandardOutput().Write($b,0,$b.Length)
        "#,
        ])
        .output()
        .unwrap();
    assert!(defender.status.success());
    let defender: serde_json::Value = serde_json::from_slice(&defender.stdout).unwrap();
    assert_eq!(snapshot["section_implementations"]["defender_summary"], "rust");
    assert_eq!(snapshot["defender"], defender);
    let power = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $scheme = (powercfg /getactivescheme) -join ' '
            if ($LASTEXITCODE -ne 0 -or $scheme -notmatch '([0-9a-fA-F-]{36})\s*\((.+)\)') { exit 1 }
            $guid = $Matches[1]; $name = $Matches[2]
            $plans = @(foreach ($line in (powercfg /list)) { if ($line -match '([0-9a-fA-F-]{36})') { $Matches[1].ToLower() } })
            if ($LASTEXITCODE -ne 0 -or $plans.Count -eq 0) { exit 1 }
            $j = ConvertTo-Json -InputObject @{guid=$guid; name=$name; plans=$plans} -Compress
            $b = [Text.Encoding]::UTF8.GetBytes($j); [Console]::OpenStandardOutput().Write($b,0,$b.Length)
        "#,
        ])
        .output()
        .unwrap();
    assert!(power.status.success(), "powercfg reference unavailable");
    let power: serde_json::Value = serde_json::from_slice(&power.stdout).unwrap();
    assert_eq!(snapshot["section_implementations"]["power_plan"], "rust");
    assert!(snapshot["power"]["plan_guid"] == power["guid"], "active power scheme differs");
    assert!(snapshot["power"]["plan_name"] == power["name"], "localized scheme name differs");
    assert!(snapshot["power"]["plans"] == power["plans"], "power scheme enumeration order differs");
    let startup = Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command",
        r#"$ErrorActionPreference='Stop';$items=@(Get-CimInstance Win32_StartupCommand -Property Name | Select-Object -ExpandProperty Name);$j=ConvertTo-Json -InputObject $items -Compress;$b=[Text.Encoding]::UTF8.GetBytes($j);[Console]::OpenStandardOutput().Write($b,0,$b.Length)"#]).output().unwrap();
    assert!(startup.status.success());
    let reference: Vec<String> = serde_json::from_slice(&startup.stdout).unwrap();
    let native: Vec<String> = serde_json::from_value(snapshot["startup_items"].clone()).unwrap();
    assert!(native == reference, "startup names/count/order differ"); // Never emit private names in CI logs.
    assert_eq!(snapshot["startup_availability"], "available");
    assert_eq!(snapshot["section_implementations"]["startup_items"], "rust");
    // Free pages change during a full probe. Compare the stable OS-visible
    // total to the original CIM field, and validate the same-sample ratio.
    let baseline = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize).TotalVisibleMemorySize"])
        .output()
        .unwrap();
    assert!(baseline.status.success());
    let total_kib: f64 = std::str::from_utf8(&baseline.stdout).unwrap().trim().parse().unwrap();
    let mem = &snapshot["memory"];
    let total = mem["total_gb"].as_f64().unwrap();
    let available = mem["free_gb"].as_f64().unwrap();
    let pct = mem["available_pct"].as_f64().unwrap();
    assert_eq!(total, (total_kib / 1048576.0 * 10.0).round_ties_even() / 10.0);
    assert!((0.0..=total).contains(&available) && (0.0..=100.0).contains(&pct));
    assert!((available - total * pct / 100.0).abs() <= 0.11 + total * 0.0005);
    assert!(!base.exists(), "the fixed probe must not initialize private application state");
}

#[test]
fn missing_snapshot_memory_retains_the_previous_observation_in_history() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let db = tune_core::db::Store::open(dir.path()).unwrap();
    let observations = [
        json!({"total_gb":16.0, "free_gb":3.0, "available_pct":18.8}),
        json!({"total_gb":16.0, "free_gb":null, "available_pct":null}),
        json!({"total_gb":null, "free_gb":null, "available_pct":null}),
        json!({"total_gb":16.0, "free_gb":0.0, "available_pct":0.0}),
    ];
    for (i, memory) in observations.iter().enumerate() {
        let data = json!({"probe":"windows","memory":memory});
        let summary = tune_core::engine::summarize(&data, &[]);
        db.add_snapshot("fixture", i as i64 + 1, None, None, &json!([]), &data, &summary).unwrap();
    }
    let points = db.history("fixture", 4).unwrap();
    assert_eq!(points.len(), 4);
    assert_eq!(points[0]["mem_avail"].as_f64(), Some(18.8));
    assert!(points[1]["mem_avail"].is_null() && points[2]["mem_avail"].is_null());
    assert_eq!(points[3]["mem_avail"].as_f64(), Some(0.0));
    let snapshots = db.last_snapshots("fixture", 4).unwrap();
    assert_eq!(snapshots[2].data["memory"], observations[1]);
    assert_eq!(snapshots[3].data["memory"], observations[0]);
}
