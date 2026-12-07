//! Fixed-drive capacity. Only logical drive names and byte counters cross the worker boundary.
use serde::{Deserialize, Serialize};
#[cfg(any(windows, test))]
use std::time::Duration;

// Keep at least three quarters of the remaining diagnostic time for the other
// observations. The absolute cap matches the existing firmware WMI budget.
#[cfg(any(windows, test))]
const MAX_WORKER_TIME: Duration = Duration::from_secs(17);

#[cfg(any(windows, test))]
fn volume_budget(remaining: Duration) -> Duration {
    (remaining / 4).min(MAX_WORKER_TIME)
}

#[derive(Default, Serialize, Deserialize)]
pub struct Volumes {
    disks: Vec<(char, u64, Option<u64>)>,
    complete: bool,
}

impl Volumes {
    pub fn bind(&self, script: &str) -> Option<String> {
        let (before, after) = script.split_once("$nativeVolumes = $null # standalone fixed drives")?;
        let mut rows = Vec::new();
        let mut complete = self.complete;
        for &(drive, total, free) in &self.disks {
            // The PowerShell literal contains only a drive letter and numeric fields.
            if !drive.is_ascii_alphabetic() || total == 0 {
                complete = false;
                continue;
            }
            let gib = 1024.0_f64.powi(3);
            let size = (total as f64 / gib).round_ties_even();
            let (space, pct) = match free.filter(|n| *n <= total) {
                Some(n) => ((n as f64 / gib).round_ties_even().to_string(), ((n as f64 / total as f64 * 100.0 * 10.0).round_ties_even() / 10.0).to_string()),
                None => {
                    complete = false;
                    ("$null".into(), "$null".into())
                }
            };
            rows.push(format!("[pscustomobject]@{{mount=\"{drive}:\";total_gb={size};free_gb={space};free_pct={pct}}}"));
        }
        let status = if complete {
            "available"
        } else if rows.is_empty() {
            "unavailable"
        } else {
            "partial"
        };
        Some(format!("{before}$nativeVolumes = @{{disks=@({});status=\"{status}\"}}{after}", rows.join(",")))
    }
}

#[cfg(windows)]
pub fn collect(budget: std::time::Duration) -> Volumes {
    let Ok(exe) = std::env::current_exe() else { return Volumes::default() };
    let mut command = std::process::Command::new(exe);
    command.arg("windows-volume-worker");
    read_worker(command, volume_budget(budget)).unwrap_or_default()
}

#[cfg(windows)]
fn read_worker(mut command: std::process::Command, budget: Duration) -> Option<Volumes> {
    use std::{io::Read, os::windows::process::CommandExt, process::Stdio, time::Instant};
    if budget.is_zero() {
        return None;
    }
    let deadline = Instant::now() + budget;
    let mut child = command.creation_flags(0x0800_0000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut buf = Vec::new();
    child.stdout.take()?.take(4097).read_to_end(&mut buf).ok()?;
    if buf.len() > 4096 {
        return None;
    }
    let report: Volumes = serde_json::from_slice(&buf).ok()?;
    (report.disks.len() <= 26).then_some(report)
}

#[cfg(windows)]
pub fn worker() -> std::process::ExitCode {
    use crate::wmi::{with_local_cim, wmi_error};
    use std::{io::Write, process::ExitCode};
    use windows::{
        Win32::System::{Variant::VARIANT, Wmi::*},
        core::{BSTR, PCWSTR},
    };
    // The standalone worker also expires if its invoking client exits.
    std::thread::spawn(|| {
        std::thread::sleep(MAX_WORKER_TIME);
        std::process::exit(124)
    });
    #[allow(unsafe_code)]
    fn field(row: &IWbemClassObject, name: &str) -> Option<VARIANT> {
        let field: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut value = VARIANT::default();
        // SAFETY: field is NUL-terminated and value owns initialized VARIANT storage.
        unsafe { row.Get(PCWSTR(field.as_ptr()), 0, &mut value, None, None) }.ok()?;
        Some(value)
    }
    let read_deadline = std::time::Instant::now() + MAX_WORKER_TIME - Duration::from_secs(3);
    let result = with_local_cim(|svc| {
        let sql = "SELECT DeviceID,Size,FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3";
        // SAFETY: svc and the enumerator stay in the initialized worker apartment.
        #[allow(unsafe_code)]
        let items =
            unsafe { svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(sql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) }.map_err(wmi_error)?;
        let mut report = Volumes { disks: Vec::new(), complete: true };
        loop {
            let mut item = [None];
            let mut count = 0;
            #[allow(unsafe_code)]
            let hr = unsafe { items.Next(2000, &mut item, &mut count) };
            if hr.0 == WBEM_S_TIMEDOUT.0 && std::time::Instant::now() < read_deadline {
                continue;
            }
            if hr.is_err() || hr.0 == WBEM_S_TIMEDOUT.0 {
                report.complete = false;
                break;
            }
            let Some(row) = item[0].take() else { break };
            let drive = field(&row, "DeviceID").and_then(|v| BSTR::try_from(&v).ok()).map(|v| v.to_string());
            let letter =
                drive.as_deref().and_then(|id| id.strip_suffix(':')).filter(|s| s.len() == 1).and_then(|s| s.chars().next()).filter(char::is_ascii_alphabetic);
            // WMI exposes CIM uint64 as decimal BSTR. Parse that representation to
            // keep a NULL/empty property distinct from a measured zero.
            let bytes = |key| field(&row, key).and_then(|v| BSTR::try_from(&v).ok()).and_then(|v| v.to_string().parse::<u64>().ok());
            match (letter, bytes("Size")) {
                (Some(_), Some(0)) => {} // legacy provider omits zero-sized drives
                (Some(letter), Some(total)) if report.disks.len() < 26 => report.disks.push((letter, total, bytes("FreeSpace"))),
                _ => {
                    report.complete = false;
                }
            }
        }
        Ok(report)
    });
    let Ok(out) = serde_json::to_vec(&result.unwrap_or_default()) else { return ExitCode::FAILURE };
    if out.len() > 4096 || std::io::stdout().write_all(&out).is_err() { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slow_volumes_leave_the_other_snapshot_observations_time_to_run() {
        assert_eq!(volume_budget(Duration::from_secs(120)), Duration::from_secs(17));
        assert_eq!(volume_budget(Duration::from_secs(8)), Duration::from_secs(2));
    }
    #[cfg(windows)]
    #[test]
    fn stalled_worker_is_reaped_and_returns_an_unavailable_section() {
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30"]);
        let started = std::time::Instant::now();
        let result = read_worker(cmd, Duration::from_millis(100));
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(result.unwrap_or_default().bind(SCRIPT).unwrap().contains("status=\"unavailable\""));
    }
    const SCRIPT: &str = "$nativeVolumes = $null # standalone fixed drives";
    #[test]
    fn distinguishes_empty_inventory_missing_space_and_real_zero() {
        let gib = 1u64 << 30;
        let empty = Volumes { disks: vec![], complete: true }.bind(SCRIPT).unwrap();
        assert!(empty.contains("disks=@();status=\"available\""));
        assert!(Volumes::default().bind(SCRIPT).unwrap().contains("status=\"unavailable\""));
        let mixed = Volumes { disks: vec![('C', 8 * gib, Some(0)), ('D', 5 * gib / 2, None)], complete: true }.bind(SCRIPT).unwrap();
        assert!(mixed.contains("mount=\"C:\";total_gb=8;free_gb=0;free_pct=0"));
        assert!(mixed.contains("mount=\"D:\";total_gb=2;free_gb=$null;free_pct=$null"));
        assert!(mixed.contains("status=\"partial\""));
    }
}
