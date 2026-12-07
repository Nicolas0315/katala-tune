//! The OS label, local-clock uptime and virtual-memory commit used by Windows snapshots.
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
pub(super) struct OperatingSystem {
    label: Option<String>,
    uptime_h: Option<f64>,
    commit_pct: Option<f64>,
    complete: bool,
}

impl OperatingSystem {
    #[cfg(any(windows, test))]
    fn from_fields(
        caption: Option<&str>,
        build: Option<&str>,
        boot: Option<&str>,
        total_kib: Option<u64>,
        free_kib: Option<u64>,
        now: chrono::NaiveDateTime,
    ) -> Self {
        use chrono::{FixedOffset, Local, NaiveDateTime, TimeZone};
        let caption = caption.filter(|v| !v.trim().is_empty() && v.len() <= 256);
        let build = build.filter(|v| !v.trim().is_empty() && v.len() <= 64);
        let label = match (caption, build) {
            (Some(c), Some(b)) => Some(format!("{c} {b}")),
            (Some(v), None) | (None, Some(v)) => Some(v.to_owned()),
            _ => None,
        };
        let one_decimal = |n: f64| (n * 10.0).round_ties_even() / 10.0;
        let uptime_h = boot.and_then(|s| {
            // DMTF datetime ends in a signed displacement in minutes. The old
            // CIM DateTime subtraction uses local civil time at both ends.
            if !s.is_ascii() || s.len() != 25 || !matches!(s.as_bytes()[21], b'+' | b'-') {
                return None;
            }
            let local = NaiveDateTime::parse_from_str(&s[..21], "%Y%m%d%H%M%S%.f").ok()?;
            let offset = FixedOffset::east_opt(s[21..].parse::<i32>().ok()? * 60)?;
            let at = offset.from_local_datetime(&local).single()?.with_timezone(&Local).naive_local();
            Some(one_decimal((now - at).num_milliseconds() as f64 / 3_600_000.0))
        });
        let commit_pct = total_kib.zip(free_kib).filter(|(t, f)| *t > 0 && f <= t).map(|(t, f)| one_decimal((1.0 - f as f64 / t as f64) * 100.0));
        Self { label, uptime_h, commit_pct, complete: caption.is_some() && build.is_some() && uptime_h.is_some() && commit_pct.is_some() }
    }

    pub(super) fn bind(&self, script: &str) -> Option<String> {
        let (before, after) = script.split_once("$nativeOs = $null # standalone operating system")?;
        // PowerShell sees only numeric UTF-16 code units, including for quotes,
        // newlines, $(), and non-ASCII captions. No provider text becomes code.
        let label = self
            .label
            .as_ref()
            .map(|s| format!("(-join [char[]]@({}))", s.encode_utf16().map(|unit| unit.to_string()).collect::<Vec<_>>().join(",")))
            .unwrap_or_else(|| "$null".into());
        let number = |n: Option<f64>| n.map(|v| v.to_string()).unwrap_or_else(|| "$null".into());
        let status = if self.complete {
            "available"
        } else if self.label.is_some() || self.uptime_h.is_some() || self.commit_pct.is_some() {
            "partial"
        } else {
            "unavailable"
        };
        Some(format!(
            "{before}$nativeOs = @{{label={label};uptime_h={};commit_pct={};status=\"{status}\"}}{after}",
            number(self.uptime_h),
            number(self.commit_pct)
        ))
    }
}

#[cfg(windows)]
pub(super) fn collect(svc: &windows::Win32::System::Wmi::IWbemServices) -> Option<OperatingSystem> {
    use windows::{Win32::System::Wmi::*, core::BSTR};
    let sql = "SELECT Caption,BuildNumber,LastBootUpTime,TotalVirtualMemorySize,FreeVirtualMemory FROM Win32_OperatingSystem";
    // SAFETY: the query and its single object remain in the worker's own apartment.
    #[allow(unsafe_code)]
    let rows = unsafe { svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(sql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) }.ok()?;
    let mut item = [None];
    let mut count = 0;
    #[allow(unsafe_code)]
    let hr = unsafe { rows.Next(2000, &mut item, &mut count) };
    if hr.is_err() || count != 1 {
        return None;
    }
    let row = item[0].as_ref()?;
    let text = |key| crate::wmi::text(row, key);
    Some(OperatingSystem::from_fields(
        text("Caption").as_deref(),
        text("BuildNumber").as_deref(),
        text("LastBootUpTime").as_deref(),
        text("TotalVirtualMemorySize").and_then(|v| v.parse().ok()),
        text("FreeVirtualMemory").and_then(|v| v.parse().ok()),
        chrono::Local::now().naive_local(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Local, TimeZone, Utc};

    const SCRIPT: &str = "$nativeOs = $null # standalone operating system";

    #[test]
    fn local_boot_clock_and_virtual_commit_preserve_the_cim_values() {
        let boot = Utc.with_ymd_and_hms(2026, 6, 2, 5, 0, 0).unwrap().with_timezone(&Local).naive_local();
        let now = boot + chrono::Duration::minutes(90);
        let report = OperatingSystem::from_fields(Some("Windows edition"), Some("123"), Some("20260602140000.000000+540"), Some(400), Some(320), now);
        assert_eq!(report.label.as_deref(), Some("Windows edition 123"));
        assert_eq!(report.uptime_h, Some(1.5));
        assert_eq!(report.commit_pct, Some(20.0));
        assert!(report.complete);
        for (total, free, pct) in [
            (Some(100), Some(100), Some(0.0)),
            (Some(100), Some(0), Some(100.0)),
            (Some(100), None, None),
            (Some(100), Some(110), None),
            (Some(0), Some(0), None),
        ] {
            let partial = OperatingSystem::from_fields(None, Some("123"), Some("20260602140000.000000+***"), total, free, now);
            assert_eq!(partial.label.as_deref(), Some("123"));
            assert_eq!(partial.uptime_h, None);
            assert_eq!(partial.commit_pct, pct);
            assert!(partial.bind(SCRIPT).unwrap().contains("status=\"partial\""));
        }
        assert!(OperatingSystem::default().bind(SCRIPT).unwrap().contains("status=\"unavailable\""));
    }

    #[test]
    fn provider_text_is_only_transported_as_numeric_utf16_units() {
        let label = "Windows 雪 🪟 \"'$([Math]::Abs(-3))\n";
        let report = OperatingSystem { label: Some(label.into()), ..Default::default() };
        let script = report.bind(SCRIPT).unwrap();
        assert!(script.is_ascii() && !script.contains("Math") && !script.contains("Windows"));
        let (_, units) = script.split_once("[char[]]@(").unwrap();
        let (units, _) = units.split_once("))").unwrap();
        let decoded: Vec<u16> = units.split(',').map(|n| n.parse().unwrap()).collect();
        assert_eq!(String::from_utf16(&decoded).unwrap(), label);
    }
}
