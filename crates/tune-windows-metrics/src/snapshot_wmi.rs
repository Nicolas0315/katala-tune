//! Bounded snapshot worker for fixed-volume capacity and operating-system measurements.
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
pub struct Report {
    #[serde(skip)]
    power_plan: crate::power_plan::PowerPlan,
    #[serde(skip)]
    defender: crate::defender::Summary,
    #[serde(skip)]
    services: Vec<crate::services::Row>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    os: Option<crate::operating_system::OperatingSystem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu: Option<crate::cpu_pagefile::Processor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pagefiles: Option<crate::cpu_pagefile::PageFiles>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    startup: Option<crate::startup::Startup>,
    disks: Vec<(char, u64, Option<u64>)>,
    complete: bool,
}

pub const MAX_SNAPSHOT_BYTES: usize = 1_048_576;

impl Report {
    pub fn add_services(&self, snapshot: &mut serde_json::Value) {
        snapshot["services"] = serde_json::json!(&self.services);
        snapshot["section_implementations"]["fixed_services"] = serde_json::json!("rust");
    }
    pub fn add_defender(&self, snapshot: &mut serde_json::Value) {
        snapshot["defender"] = serde_json::json!(self.defender);
        snapshot["section_implementations"]["defender_summary"] = serde_json::json!("rust");
    }

    pub fn add_power_plan(&mut self, snapshot: &mut serde_json::Value) {
        let plan = std::mem::take(&mut self.power_plan);
        let (guid, name) = plan.active.unzip();
        snapshot["power"]["plan_guid"] = serde_json::json!(guid);
        snapshot["power"]["plan_name"] = serde_json::json!(name);
        snapshot["power"]["plans"] = serde_json::json!(plan.plans);
        snapshot["section_implementations"]["power_plan"] = serde_json::json!("rust");
    }

    /// Merge names as JSON data, after PowerShell exits; never put private values in
    /// its generated script, command line, environment, or temporary script file.
    pub fn add_startup(&mut self, snapshot: &mut serde_json::Value) {
        let items = self.startup.take();
        let status = match items.as_ref() {
            Some(s) if s.complete => "available",
            Some(s) if !s.names.is_empty() => "partial",
            _ => "unavailable",
        };
        snapshot["startup_availability"] = serde_json::json!(status);
        snapshot["startup_items"] = if status == "unavailable" { serde_json::Value::Null } else { serde_json::json!(items.map(|s| s.names)) };
        snapshot["section_implementations"]["startup_items"] = serde_json::json!("rust");
    }

    pub fn bind(&self, script: &str) -> Option<String> {
        let absent = crate::operating_system::OperatingSystem::default();
        let script = self.os.as_ref().unwrap_or(&absent).bind(script)?;
        let processor = crate::cpu_pagefile::Processor::default();
        let paging = crate::cpu_pagefile::PageFiles::default();
        let (before, after) = script.split_once("$nativeCpu = $null # standalone processor")?;
        let script = format!("{before}$nativeCpu = {}{after}", self.cpu.as_ref().unwrap_or(&processor).literal());
        let (before, after) = script.split_once("$nativePageFiles = $null # standalone paging files")?;
        let script = format!("{before}$nativePageFiles = {}{after}", self.pagefiles.as_ref().unwrap_or(&paging).literal());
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
pub fn collect(budget: std::time::Duration) -> Report {
    let Ok(exe) = std::env::current_exe() else { return Report::default() };
    let mut command = std::process::Command::new(exe);
    command.arg("windows-snapshot-wmi-stream");
    read_worker(command, volume_budget(budget)).unwrap_or_default()
}

#[cfg(windows)]
fn read_worker(mut command: std::process::Command, budget: Duration) -> Option<Report> {
    use std::{io::Read, os::windows::process::CommandExt, process::Stdio, time::Instant};
    if budget.is_zero() {
        return None;
    }
    let deadline = Instant::now() + budget;
    let mut child = command.creation_flags(0x0800_0000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    // A blocked provider must not lose sections which already finished. Drain
    // the pipe while the worker runs, including when its output exceeds the OS pipe buffer.
    let pipe = child.stdout.take()?;
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.take(MAX_STREAM as u64 + 1).read_to_end(&mut bytes);
        let _ = send.send(read.ok().and_then(|_| last_report(&bytes)));
    });
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    recv.recv_timeout(Duration::from_millis(250)).ok().flatten()
}

#[cfg(any(test, windows))]
const MAX_FRAME: usize = 8192;
#[cfg(any(test, windows))]
const MAX_FINAL_FRAME: usize = MAX_SNAPSHOT_BYTES + MAX_FRAME;
#[cfg(any(test, windows))]
const MAX_STREAM: usize = MAX_FINAL_FRAME + 1280 + 4 * (MAX_FRAME + 1) + MAX_FINAL_FRAME + 1;

#[cfg(any(test, windows))]
fn last_report(bytes: &[u8]) -> Option<Report> {
    // A partial final write is ignored. Only fully flushed, bounded frames are authoritative.
    let bytes = &bytes[..bytes.len().min(MAX_STREAM)];
    // A separate frame keeps localized names out of both the PowerShell script
    // and repeated WMI frames. A timed-out WMI provider cannot discard it.
    let (power_plan, bytes) = if let Some(rest) = bytes.strip_prefix(b"{\"power_plan\":") {
        let end = rest.iter().position(|b| *b == b'\n')?;
        (rest[..end].strip_suffix(b"}").filter(|line| line.len() <= MAX_FINAL_FRAME).and_then(|line| serde_json::from_slice(line).ok()), &rest[end + 1..])
    } else {
        (None, bytes)
    };
    let mut defender = None;
    let mut services = None;
    let mut wmi_frames = 0;
    let mut report = bytes
        .split_inclusive(|b| *b == b'\n')
        .take(7)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\n")?;
            if let Some(payload) = line.strip_prefix(br#"{"fixed_services":"#).and_then(|line| line.strip_suffix(b"}")) {
                if payload.len() <= 1024 {
                    services = serde_json::from_slice(payload).ok();
                }
                return None;
            }
            if let Some(payload) = line.strip_prefix(br#"{"defender_summary":"#).and_then(|line| line.strip_suffix(b"}")) {
                if payload.len() <= 128 {
                    defender = serde_json::from_slice(payload).ok();
                }
                return None;
            }
            let index = wmi_frames;
            wmi_frames += 1;
            if index >= 5 || line.len() > if index == 4 { MAX_FINAL_FRAME } else { MAX_FRAME } {
                return None;
            }
            serde_json::from_slice::<Report>(line).ok().filter(|r| r.disks.len() <= 26)
        })
        .last();
    if let Some(rows) = services {
        report.get_or_insert_with(Report::default).services = rows;
    }
    if let Some(summary) = defender {
        report.get_or_insert_with(Report::default).defender = summary;
    }
    if let Some(power_plan) = power_plan {
        report.get_or_insert_with(Report::default).power_plan = power_plan;
    }
    report
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq)]
pub enum Scope {
    Disks,
    DisksAndOs,
    Full,
}

#[cfg(windows)]
fn emit(report: &Report, stream: bool) -> Result<(), &'static str> {
    use std::io::Write;
    let mut bytes = serde_json::to_vec(report).map_err(|_| "encoding")?;
    if bytes.len() > if report.startup.is_some() { MAX_FINAL_FRAME } else { MAX_FRAME } {
        return Err("size");
    }
    if stream {
        bytes.push(b'\n');
    }
    let mut out = std::io::stdout().lock();
    out.write_all(&bytes).and_then(|_| out.flush()).map_err(|_| "output")
}

#[cfg(windows)]
pub fn worker(scope: Scope) -> std::process::ExitCode {
    use crate::wmi::with_local_cim;
    use std::process::ExitCode;
    // The standalone worker also expires if its invoking client exits.
    std::thread::spawn(|| {
        std::thread::sleep(MAX_WORKER_TIME);
        std::process::exit(124)
    });
    let read_deadline = std::time::Instant::now() + MAX_WORKER_TIME - Duration::from_secs(3);
    let stream = scope == Scope::Full;
    if stream {
        use std::io::Write;
        let mut plan = serde_json::to_vec(&crate::power_plan::collect()).unwrap_or_default();
        if plan.len() > MAX_FINAL_FRAME {
            plan = b"null".to_vec();
        }
        let mut out = std::io::stdout().lock();
        if out.write_all(br#"{"power_plan":"#).and_then(|_| out.write_all(&plan)).and_then(|_| out.write_all(b"}\n")).and_then(|_| out.flush()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    // SCM has no WMI dependency. Publish its rows before a slow CIM class can
    // exhaust the worker deadline and discard this independent observation.
    if stream {
        use std::io::Write;
        let services = crate::services::collect();
        let mut out = std::io::stdout().lock();
        if serde_json::to_writer(&mut out, &serde_json::json!({"fixed_services":services})).is_err() || writeln!(out).and_then(|()| out.flush()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    let result = with_local_cim(|svc| {
        let mut report = Report::default();
        if scope != Scope::Disks {
            report.os = crate::operating_system::collect(svc);
        }
        if stream {
            emit(&report, true)?;
        }
        collect_disks(svc, read_deadline, &mut report);
        if stream {
            emit(&report, true)?;
            report.cpu = crate::cpu_pagefile::processor(svc);
            emit(&report, true)?;
            report.pagefiles = crate::cpu_pagefile::pagefiles(svc);
            emit(&report, true)?;
            report.startup = crate::startup::collect(svc);
        }
        Ok(report)
    });
    if emit(&result.unwrap_or_default(), stream).is_err() {
        return ExitCode::FAILURE;
    }
    if stream {
        use std::io::Write;
        let summary = crate::defender::collect();
        let mut out = std::io::stdout().lock();
        if serde_json::to_writer(&mut out, &serde_json::json!({"defender_summary":summary})).is_err() || writeln!(out).and_then(|()| out.flush()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn collect_disks(svc: &windows::Win32::System::Wmi::IWbemServices, read_deadline: std::time::Instant, report: &mut Report) {
    use crate::wmi::{query, text};
    use windows::Win32::System::Wmi::WBEM_S_TIMEDOUT;
    let sql = "SELECT DeviceID,Size,FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3";
    let Ok(items) = query(svc, sql) else { return };
    report.complete = true;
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
        let drive = text(&row, "DeviceID");
        let letter =
            drive.as_deref().and_then(|id| id.strip_suffix(':')).filter(|s| s.len() == 1).and_then(|s| s.chars().next()).filter(char::is_ascii_alphabetic);
        // WMI exposes CIM uint64 as decimal BSTR. Parse that representation to
        // keep a NULL/empty property distinct from a measured zero.
        let bytes = |key| text(&row, key).and_then(|v| v.parse::<u64>().ok());
        match (letter, bytes("Size")) {
            (Some(_), Some(0)) => {} // legacy provider omits zero-sized drives
            (Some(letter), Some(total)) if report.disks.len() < 26 => report.disks.push((letter, total, bytes("FreeSpace"))),
            _ => {
                report.complete = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn earlier_scm_frame_survives_interrupted_wmi_and_preserves_the_final_startup_budget() {
        let mut bytes = b"{\"fixed_services\":[{\"name\":\"SysMain\",\"status\":\"Running\",\"start\":\"Automatic\"}]}\n".to_vec();
        let mut interrupted = bytes.clone();
        interrupted.extend_from_slice(b"{\"os\":");
        let mut snapshot = serde_json::json!({});
        last_report(&interrupted).unwrap().add_services(&mut snapshot);
        assert_eq!(snapshot["services"][0]["name"], "SysMain");
        bytes.extend(b"{\"disks\":[],\"complete\":false}\n".repeat(4));
        let final_frame = serde_json::json!({"disks":[],"complete":true,"startup":{"complete":true,"names":["x".repeat(MAX_FRAME+9)]}});
        bytes.extend(serde_json::to_vec(&final_frame).unwrap());
        bytes.push(b'\n');
        let mut report = last_report(&bytes).unwrap();
        report.add_services(&mut snapshot);
        report.add_startup(&mut snapshot);
        assert_eq!(snapshot["services"][0]["name"], "SysMain");
        assert_eq!(snapshot["startup_availability"], "available");
    }

    #[test]
    fn missing_service_and_unreadable_start_keep_the_old_row_shape_and_order() {
        let rows = serde_json::json!([{"name":"SysMain","status":"Paused","start":""},{"name":"DiagTrack","status":"Stopped","start":"Manual"}]);
        let frame = serde_json::json!({"fixed_services":rows});
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.push(b'\n');
        let mut snapshot = serde_json::json!({});
        last_report(&bytes).unwrap().add_services(&mut snapshot);
        assert_eq!(snapshot["services"], rows);
        let mut unavailable = serde_json::json!({});
        Report::default().add_services(&mut unavailable);
        assert_eq!(unavailable["services"], serde_json::json!([]));
    }

    #[test]
    fn defender_preserves_false_and_missing_independently_of_an_earlier_provider_failure() {
        let bytes = b"{\"disks\":[],\"complete\":false}\n{\"defender_summary\":{\"realtime\":false,\"exclusions\":null}}\n";
        let mut snapshot = serde_json::json!({});
        last_report(bytes).unwrap().add_defender(&mut snapshot);
        assert_eq!(snapshot["defender"], serde_json::json!({"realtime":false,"exclusions":null}));
        last_report(&bytes[..bytes.len() - 1]).unwrap().add_defender(&mut snapshot);
        assert_eq!(snapshot["defender"], serde_json::json!({"realtime":null,"exclusions":null}));
    }

    #[test]
    fn power_plan_survives_a_later_provider_timeout_and_preserves_order_and_package_fields() {
        let frame = serde_json::json!({"power_plan":{"active":["b","節電 (試験)"],"plans":["b","a"]}});
        let mut bytes = serde_json::to_vec(&frame).unwrap();
        bytes.extend_from_slice(b"\n{not-yet-flushed");
        let mut snapshot = serde_json::json!({"power":{"package_w":0}});
        last_report(&bytes).unwrap().add_power_plan(&mut snapshot);
        assert_eq!(snapshot["power"], serde_json::json!({"package_w":0,"plan_guid":"b","plan_name":"節電 (試験)","plans":["b","a"]}));
        Report::default().add_power_plan(&mut snapshot);
        assert_eq!(snapshot["power"], serde_json::json!({"package_w":0,"plan_guid":null,"plan_name":null,"plans":[]}));
    }

    #[test]
    fn startup_fifth_frame_preserves_long_lists_partial_names_and_empty_success() {
        let earlier = b"{\"disks\":[],\"complete\":true}\n".repeat(4);
        for (source, status, names) in [
            (serde_json::json!({"names":[],"complete":true}), "available", Some(0)),
            (serde_json::json!({"names":["one"],"complete":false}), "partial", Some(1)),
            (serde_json::json!({"names":[],"complete":false}), "unavailable", None),
            (serde_json::json!({"names":["a".repeat(MAX_FRAME+5)],"complete":true}), "available", Some(1)),
        ] {
            let mut stream = earlier.clone();
            let frame = serde_json::json!({"disks":[],"complete":true,"startup":source});
            stream.extend(serde_json::to_vec(&frame).unwrap());
            stream.push(b'\n');
            let mut snapshot = serde_json::json!({});
            last_report(&stream).unwrap().add_startup(&mut snapshot);
            assert_eq!(snapshot["startup_availability"], status);
            assert_eq!(snapshot["startup_items"].as_array().map(Vec::len), names);
            stream.pop();
            let mut incomplete = last_report(&stream).unwrap();
            assert!(incomplete.complete);
            incomplete.add_startup(&mut snapshot);
            assert!(snapshot["startup_items"].is_null());
        }
    }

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
    #[test]
    fn failed_later_subqueries_keep_completed_os_and_disk() {
        let previous = r#"{"os":{"label":"Synthetic","uptime_h":2.0,"commit_pct":0.0,"complete":true},"disks":[["C",128,0]],"complete":true}"#;
        for suffix in ["", r#"{"cpu":"incomplete"#, "invalid\n", &"x".repeat(MAX_FRAME * 5)] {
            let payload = format!("{previous}\n{suffix}");
            let report = last_report(payload.as_bytes()).unwrap();
            assert_eq!(report.disks, vec![('C', 128, Some(0))]);
            assert!(report.cpu.is_none() && report.pagefiles.is_none());
            assert_eq!(serde_json::to_value(report).unwrap()["os"]["label"], "Synthetic");
        }
    }

    #[cfg(windows)]
    #[test]
    fn later_blocked_provider_preserves_the_two_previous_sections() {
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args(["-NoLogo","-NoProfile","-NonInteractive","-Command",r#"[Console]::WriteLine('{"os":{"label":"Synthetic","uptime_h":2.0,"commit_pct":0.0,"complete":true},"disks":[["C",128,0]],"complete":true}');[Console]::Out.Flush();Start-Sleep -Seconds 30"#]);
        let report = read_worker(cmd, Duration::from_secs(3)).expect("completed sections before provider stall");
        assert_eq!(report.disks, vec![('C', 128, Some(0))]);
        assert!(report.cpu.is_none() && report.pagefiles.is_none());
        assert_eq!(serde_json::to_value(report).unwrap()["os"]["label"], "Synthetic");
    }

    const SCRIPT: &str = "$nativeCpu = $null # standalone processor\n$nativePageFiles = $null # standalone paging files\n$nativeOs = $null # standalone operating system\n$nativeVolumes = $null # standalone fixed drives";
    #[test]
    fn distinguishes_empty_inventory_missing_space_and_real_zero() {
        let gib = 1u64 << 30;
        let empty = Report { disks: vec![], complete: true, ..Default::default() }.bind(SCRIPT).unwrap();
        assert!(empty.contains("disks=@();status=\"available\""));
        assert!(Report::default().bind(SCRIPT).unwrap().contains("status=\"unavailable\""));
        let mixed = Report { disks: vec![('C', 8 * gib, Some(0)), ('D', 5 * gib / 2, None)], complete: true, ..Default::default() }.bind(SCRIPT).unwrap();
        assert!(mixed.contains("mount=\"C:\";total_gb=8;free_gb=0;free_pct=0"));
        assert!(mixed.contains("mount=\"D:\";total_gb=2;free_gb=$null;free_pct=$null"));
        assert!(mixed.contains("status=\"partial\""));
    }
}
