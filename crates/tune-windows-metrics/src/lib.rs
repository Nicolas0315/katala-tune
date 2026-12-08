//! Windows physical memory as visible to the OS, sampled once per snapshot.
mod cpu_pagefile;
pub mod defender;
mod operating_system;
mod power_plan;
#[cfg(windows)]
pub use operating_system::dmtf_datetime;
pub mod services;
pub mod snapshot_wmi;
mod startup;
#[cfg(windows)]
pub mod wmi;

#[derive(Clone, Copy)]
pub struct PhysicalMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn physical_memory() -> Option<PhysicalMemory> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    // SAFETY: status owns a writable MEMORYSTATUSEX with its required size.
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0 && status.ullTotalPhys > 0)
        .then_some(PhysicalMemory { total_bytes: status.ullTotalPhys, available_bytes: status.ullAvailPhys })
}

/// Bind only locally observed numbers to the embedded PS5.1 provider. Standalone
/// use of the original script still queries the OS itself. An unavailable native
/// observation stays null and does not trigger a second physical-memory query.
pub fn bind_physical_memory(script: &str, memory: Option<PhysicalMemory>) -> Option<String> {
    const MARKER: &str = "$physicalMemory = $null # standalone physical memory";
    let (before, after) = script.split_once(MARKER)?;
    let total = memory.filter(|m| m.total_bytes >= 1024).map(|m| (m.total_bytes / 1024) as f64);
    let available = memory.filter(|m| m.total_bytes >= 1024 && m.available_bytes <= m.total_bytes).map(|m| (m.available_bytes / 1024) as f64);
    let ratio = total.zip(available).map(|(t, a)| a / t * 100.0);
    let gib_kib = 1024.0 * 1024.0;
    let literal = |value: Option<f64>| match value {
        Some(n) => format!("[double]{}", (n * 10.0).round_ties_even() / 10.0),
        None => "$null".into(),
    };
    let values =
        format!("total_gb={};free_gb={};available_pct={}", literal(total.map(|n| n / gib_kib)), literal(available.map(|n| n / gib_kib)), literal(ratio));
    Some(format!("{before}$physicalMemory = @{{{values}}}{after}"))
}

// Only numeric UTF-16 units enter the generated PowerShell source.
fn powershell_text(value: Option<&str>) -> String {
    value.map(|s| format!("(-join [char[]]@({}))", s.encode_utf16().map(|u| u.to_string()).collect::<Vec<_>>().join(","))).unwrap_or_else(|| "$null".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_keeps_gib_even_rounding_zero_available_and_missing_distinct() {
        let bind = |m| bind_physical_memory("$physicalMemory = $null # standalone physical memory", m).unwrap();
        assert_eq!(
            bind(Some(PhysicalMemory { total_bytes: 16 << 30, available_bytes: 3 << 30 })),
            "$physicalMemory = @{total_gb=[double]16;free_gb=[double]3;available_pct=[double]18.8}"
        );
        assert!(bind(Some(PhysicalMemory { total_bytes: 16 << 30, available_bytes: 0 })).contains("free_gb=[double]0;available_pct=[double]0"));
        assert!(bind(Some(PhysicalMemory { total_bytes: 1 << 30, available_bytes: 2 << 30 })).contains("total_gb=[double]1;free_gb=$null;available_pct=$null"));
        assert!(bind(Some(PhysicalMemory { total_bytes: 0, available_bytes: 0 })).contains("total_gb=$null;free_gb=$null;available_pct=$null"));
        assert!(bind(None).contains("total_gb=$null;free_gb=$null;available_pct=$null"));
    }
}

/// A Windows process identity and its cumulative kernel plus user CPU time.
/// Both counters come from the same process record in the same OS snapshot.
#[derive(Clone, Copy, Debug)]
pub struct ProcessCpu {
    pub created: i64,
    pub ticks_100ns: i64,
}

impl ProcessCpu {
    pub fn one_core_percent(self, previous: Self, elapsed: std::time::Duration) -> Option<f64> {
        if self.created <= 0 || self.created != previous.created || previous.ticks_100ns < 0 || self.ticks_100ns < previous.ticks_100ns || elapsed.is_zero() {
            return None;
        }
        Some((self.ticks_100ns - previous.ticks_100ns) as f64 / (elapsed.as_secs_f64() * 10_000_000.0) * 100.0)
    }
}

#[cfg(test)]
mod process_tests {
    use super::ProcessCpu;
    use std::time::Duration;
    #[test]
    fn distinguishes_observed_idle_from_unknown_lifetime_and_decreasing_cpu() {
        let before = ProcessCpu { created: 10, ticks_100ns: 50 };
        let pct = |created, ticks_100ns| ProcessCpu { created, ticks_100ns }.one_core_percent(before, Duration::from_secs(1));
        assert_eq!(pct(10, 5_000_050), Some(50.0));
        assert_eq!(pct(10, 50), Some(0.0));
        assert_eq!(pct(11, 5_000_050), None);
        assert_eq!(pct(0, 5_000_050), None);
        assert_eq!(pct(10, 49), None);
        assert_eq!(before.one_core_percent(before, Duration::ZERO), None);
    }
}
