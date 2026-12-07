//! First physical processor and aggregate paging-file usage. No file names are selected.
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Processor {
    name: Option<String>,
    mhz: Option<u32>,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct PageFiles {
    // None means the enumeration did not complete. Some(0) is a successful empty query.
    count: Option<u32>,
    allocated: Option<u64>,
    used: Option<u64>,
    peak: Option<u64>,
}

impl Processor {
    pub(super) fn literal(&self) -> String {
        let status = match (self.name.is_some(), self.mhz.is_some()) {
            (true, true) => "available",
            (false, false) => "unavailable",
            _ => "partial",
        };
        format!(
            "@{{name={};mhz={};status=\"{status}\"}}",
            crate::powershell_text(self.name.as_deref()),
            self.mhz.map(|n| n.to_string()).unwrap_or_else(|| "$null".into())
        )
    }
}

impl PageFiles {
    #[cfg(any(windows, test))]
    fn add(&mut self, fields: [Option<u32>; 3]) {
        let n = self.count.unwrap_or(0);
        for (sum, input) in [(&mut self.allocated, fields[0]), (&mut self.used, fields[1]), (&mut self.peak, fields[2])] {
            let prior = if n == 0 { Some(0_u64) } else { *sum };
            *sum = prior.zip(input).and_then(|(s, v)| s.checked_add(u64::from(v)));
        }
        self.count = Some(n + 1);
    }
    pub(super) fn literal(&self) -> String {
        let status = match self.count {
            None => "unavailable",
            Some(0) => "available",
            Some(_) if self.allocated.is_some() && self.used.is_some() && self.peak.is_some() => "available",
            _ => "partial",
        };
        let number = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "$null".into());
        format!(
            "@{{count={};AllocatedBaseSize={};CurrentUsage={};PeakUsage={};status=\"{status}\"}}",
            number(self.count.map(u64::from)),
            number(self.allocated),
            number(self.used),
            number(self.peak)
        )
    }
}

#[cfg(windows)]
pub(super) fn processor(svc: &windows::Win32::System::Wmi::IWbemServices) -> Option<Processor> {
    let rows = crate::wmi::query(svc, "SELECT Name,MaxClockSpeed FROM Win32_Processor").ok()?;
    let mut item = [None];
    let mut count = 0;
    // SAFETY: exactly one slot and its count live through the bounded query.
    #[allow(unsafe_code)]
    let hr = unsafe { rows.Next(2000, &mut item, &mut count) };
    if hr.is_err() || count != 1 {
        return None;
    }
    let row = item[0].as_ref()?;
    let name = crate::wmi::text(row, "Name").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty() && s.len() <= 512);
    let mhz = crate::wmi::uint32(row, "MaxClockSpeed");
    Some(Processor { name, mhz })
}

#[cfg(windows)]
pub(super) fn pagefiles(svc: &windows::Win32::System::Wmi::IWbemServices) -> Option<PageFiles> {
    use windows::Win32::System::Wmi::WBEM_S_TIMEDOUT;
    let rows = crate::wmi::query(svc, "SELECT AllocatedBaseSize,CurrentUsage,PeakUsage FROM Win32_PageFileUsage").ok()?;
    let mut totals = PageFiles { count: Some(0), ..Default::default() };
    loop {
        let mut item = [None];
        let mut count = 0;
        // SAFETY: the enumerator stays in its worker apartment; storage is live until Next returns.
        #[allow(unsafe_code)]
        let hr = unsafe { rows.Next(2000, &mut item, &mut count) };
        if hr.is_err() || hr.0 == WBEM_S_TIMEDOUT.0 {
            return None;
        }
        if count == 0 {
            return Some(totals);
        }
        let row = item[0].as_ref()?;
        let number = |key| crate::wmi::uint32(row, key);
        totals.add([number("AllocatedBaseSize"), number("CurrentUsage"), number("PeakUsage")]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_missing_and_zero_are_distinct_and_each_aggregate_is_complete() {
        let mut totals = PageFiles { count: Some(0), ..Default::default() };
        assert!(totals.literal().contains("count=0;AllocatedBaseSize=$null"));
        assert!(totals.literal().contains("status=\"available\""));
        assert!(PageFiles::default().literal().contains("count=$null"));
        totals.add([Some(8), Some(0), Some(0)]);
        assert_eq!((totals.allocated, totals.used, totals.peak), (Some(8), Some(0), Some(0)));
        totals.add([Some(4), None, Some(2)]);
        totals.add([Some(1), Some(1), Some(2)]);
        assert_eq!((totals.count, totals.allocated, totals.used, totals.peak), (Some(3), Some(13), None, Some(4)));
        assert!(totals.literal().contains("status=\"partial\""));
    }
}
