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

fn filetime(value: &str) -> Option<i64> {
    // The existing collector renders boot in local civil time. FILETIME keeps
    // the CIM offset and microseconds until that final locale conversion.
    const EPOCH_MICROS: i64 = 11_644_473_600_000_000;
    let micros = tune_windows_metrics::dmtf_datetime(value)?.timestamp_micros();
    micros.checked_add(EPOCH_MICROS)?.checked_mul(10).filter(|ticks| *ticks >= 0)
}

fn operating_system(until: Instant) -> Value {
    let mut report = Value::Null;
    let result = tune_windows_metrics::wmi::with_local_cim(|svc| {
        rows(
            svc,
            "SELECT Caption,Version,LastBootUpTime,TotalVisibleMemorySize,FreePhysicalMemory,TotalVirtualMemorySize,FreeVirtualMemory FROM Win32_OperatingSystem",
            until,
            |row| {
                let memory = ["TotalVisibleMemorySize", "FreePhysicalMemory", "TotalVirtualMemorySize", "FreeVirtualMemory"]
                    .into_iter()
                    .map(|key| Some((key.to_owned(), json!(text(&row, key)?.parse::<u64>().ok()?))))
                    .collect::<Option<serde_json::Map<_, _>>>();
                let label = |key, max| text(&row, key).filter(|v| !v.trim().is_empty() && v.len() <= max && !v.chars().any(char::is_control));
                report = json!({"identity":{"caption":label("Caption",256),"version":label("Version",64),"boot_filetime":text(&row,"LastBootUpTime").as_deref().and_then(filetime)},"memory_kib":memory});
                Ok(())
            },
        )
    });
    if result.is_err() { Value::Null } else { report }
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
    for (key, read) in [("storage", volumes as fn(Instant) -> Value), ("defender", defender), ("os", operating_system), ("gpu_lines", gpu)] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((key, read(until)));
        });
    }
    drop(tx);
    let mut report = json!({"schema":"fleet_light_windows_resources_v1","storage":null,"defender":null,"memory_kib":null,"identity":null,"gpu_lines":null});
    while let Ok((key, value)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        if key == "os" {
            report["memory_kib"] = value["memory_kib"].clone();
            report["identity"] = value["identity"].clone();
        } else {
            report[key] = value;
        }
    }
    println!("{report}");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boot_offset_and_microseconds_survive_the_cim_conversion() {
        assert_eq!(filetime("19700101090000.123456+540"), Some(116_444_736_001_234_560));
        assert_eq!(filetime("19691231190000.123456-300"), filetime("19700101000000.123456+000"));
        assert!(filetime("20260101000000.000000+***").is_none());
    }
}
