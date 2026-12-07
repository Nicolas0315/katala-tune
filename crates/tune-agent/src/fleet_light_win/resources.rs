//! Fixed local providers behind Get-Volume and Get-MpComputerStatus.
use super::{field, rows};
use serde_json::{Value, json};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tune_windows_metrics::wmi::with_namespace;
use windows::Win32::System::Wmi::IWbemClassObject;
use windows::core::BSTR;

fn text(row: &IWbemClassObject, name: &str) -> Option<String> {
    BSTR::try_from(&field(row, name)?).ok().map(|v| v.to_string())
}

fn memory(until: Instant) -> Value {
    // Win32_OperatingSystem reports these four values in KiB.
    let mut memory = Value::Null;
    let result = tune_windows_metrics::wmi::with_local_cim(|svc| {
        rows(svc, "SELECT TotalVisibleMemorySize,FreePhysicalMemory,TotalVirtualMemorySize,FreeVirtualMemory FROM Win32_OperatingSystem", until, |row| {
            let mut values = serde_json::Map::new();
            for key in ["TotalVisibleMemorySize", "FreePhysicalMemory", "TotalVirtualMemorySize", "FreeVirtualMemory"] {
                let kib = text(&row, key).and_then(|value| value.parse::<u64>().ok()).ok_or("missing memory counter")?;
                values.insert(key.into(), json!(kib));
            }
            memory = Value::Object(values);
            Ok(())
        })
    });
    if result.is_err() { Value::Null } else { memory }
}

fn gpu(_: Instant) -> Value {
    let Some(executable) = tune_agent::nvidia_smi() else { return json!([]) };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return Value::Null };
    let args = ["--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw", "--format=csv,noheader"];
    let out = runtime.block_on(crate::network_probe::run(executable, &args));
    if out.status != Some(0) || out.text.trim().is_empty() {
        return Value::Null;
    }
    json!(out.text.lines().collect::<Vec<_>>())
}

fn volumes(until: Instant) -> Value {
    let mut data = Vec::new();
    let mut errors = 0;
    let result = with_namespace(r"ROOT\Microsoft\Windows\Storage", |svc| {
        rows(svc, "SELECT DriveLetter,Size,SizeRemaining FROM MSFT_Volume", until, |row| {
            // CIM char16 is returned as a 16-bit code unit. Unmounted volumes
            // have a null or zero letter and the report only shows drive letters.
            let Some(letter) =
                field(&row, "DriveLetter").and_then(|v| u16::try_from(&v).ok()).and_then(|n| char::from_u32(n.into())).filter(char::is_ascii_alphabetic)
            else {
                return Ok(());
            };
            let total = text(&row, "Size").and_then(|s| s.parse::<u64>().ok());
            if total == Some(0) {
                return Ok(());
            }
            let free = text(&row, "SizeRemaining").and_then(|s| s.parse::<u64>().ok());
            match (total, free) {
                (Some(total), Some(free)) if free <= total => data.push(json!({"drive":letter,"bytes":total,"free":free})),
                _ => errors += 1,
            }
            Ok(())
        })
    });
    json!({"volumes":data,"errors":errors + usize::from(result.is_err())})
}

fn defender(until: Instant) -> Value {
    let mut data = Value::Null;
    let result = with_namespace(r"ROOT\Microsoft\Windows\Defender", |svc| {
        rows(svc, "SELECT AMRunningMode,RealTimeProtectionEnabled,AntivirusSignatureAge,QuickScanEndTime FROM MSFT_MpComputerStatus", until, |row| {
            let mode = text(&row, "AMRunningMode").ok_or("missing mode")?;
            let realtime = field(&row, "RealTimeProtectionEnabled").and_then(|v| bool::try_from(&v).ok()).ok_or("missing protection state")?;
            let age = field(&row, "AntivirusSignatureAge").and_then(|v| u32::try_from(&v).ok()).ok_or("missing signature age")?;
            data = json!({"mode":mode,"realtime":realtime,"age":age,"last_quick":text(&row, "QuickScanEndTime")});
            Ok(())
        })
    });
    if result.is_err() { Value::Null } else { data }
}

pub(crate) fn report() {
    let until = Instant::now() + Duration::from_secs(8);
    let (tx, rx) = mpsc::channel();
    for (key, read) in [("storage", volumes as fn(Instant) -> Value), ("defender", defender), ("memory_kib", memory), ("gpu_lines", gpu)] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((key, read(until)));
        });
    }
    drop(tx);
    let mut report = json!({"schema":"fleet_light_windows_resources_v1","storage":null,"defender":null,"memory_kib":null,"gpu_lines":null});
    while let Ok((key, value)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        report[key] = value;
    }
    println!("{report}");
}
