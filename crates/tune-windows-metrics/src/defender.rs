//! Snapshot projection. Exclusion strings stay inside the local provider worker.
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Summary {
    pub realtime: Option<bool>,
    pub exclusions: Option<u32>,
}

#[cfg(windows)]
pub fn realtime(row: &windows::Win32::System::Wmi::IWbemClassObject) -> Option<bool> {
    bool::try_from(&crate::wmi::field(row, "RealTimeProtectionEnabled")?).ok()
}

#[cfg(windows)]
pub(crate) fn collect() -> Summary {
    use std::time::{Duration, Instant};
    use windows::Win32::System::Wmi::IWbemServices;
    let deadline = Instant::now() + Duration::from_secs(2);
    let first = |svc: &IWbemServices, sql: &str| {
        let items = crate::wmi::query(svc, sql).ok()?;
        let mut count = 0;
        let mut rows = [None];
        let ms = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
        // SAFETY: WMI writes at most one owned interface into this slot.
        #[allow(unsafe_code)]
        unsafe { items.Next(ms, &mut rows, &mut count) }.ok().ok()?;
        rows[0].take()
    };
    crate::wmi::with_namespace(r"ROOT\Microsoft\Windows\Defender", |svc| {
        let realtime = first(svc, "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus").as_ref().and_then(realtime);
        let exclusions =
            first(svc, "SELECT ExclusionPath FROM MSFT_MpPreference").as_ref().and_then(|row| count_exclusions(&crate::wmi::field(row, "ExclusionPath")?));
        Ok(Summary { realtime, exclusions })
    })
    .unwrap_or_default()
}

#[cfg(any(windows, test))]
fn is_placeholder(text: &[u16]) -> bool {
    text.windows(3).any(|w| matches!(w, [78 | 110, 47, 65 | 97]))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn count_exclusions(value: &windows::Win32::System::Variant::VARIANT) -> Option<u32> {
    use windows::{
        Win32::System::{
            Ole::{SafeArrayGetDim, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound},
            Variant::{VT_ARRAY, VT_BSTR},
        },
        core::BSTR,
    };
    // SAFETY: only inspect the SAFEARRAY member of a by-value BSTR array.
    let raw = unsafe { &value.Anonymous.Anonymous };
    if raw.vt != (VT_ARRAY | VT_BSTR) {
        return None;
    }
    let array = unsafe { raw.Anonymous.parray };
    if array.is_null() || unsafe { SafeArrayGetDim(array) } != 1 {
        return None;
    }
    let first = unsafe { SafeArrayGetLBound(array, 1) }.ok()?;
    let last = unsafe { SafeArrayGetUBound(array, 1) }.ok()?;
    let count = u32::try_from(i64::from(last) - i64::from(first) + 1).ok()?;
    let mut empty_matches = 0;
    for index in first..=last {
        let mut item = BSTR::new();
        // SAFETY: index is within this array's single dimension. OLE copies
        // the element into an owned BSTR, dropped on this iteration.
        unsafe { SafeArrayGetElement(array, &index, (&raw mut item).cast()) }.ok()?;
        if is_placeholder(&item) {
            continue;
        }
        if !item.is_empty() {
            return Some(count);
        }
        // PowerShell treats two matching empty strings as a truthy collection.
        empty_matches += 1;
        if empty_matches == 2 {
            return Some(count);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn ps_placeholder_is_a_case_insensitive_substring() {
        for (s, expected) in [("N/A", true), ("redacted n/A by provider", true), ("alpha", false), ("", false)] {
            assert_eq!(super::is_placeholder(&s.encode_utf16().collect::<Vec<_>>()), expected);
        }
    }
}
