//! Only the public item name is selected. Commands, users and locations never leave WMI.
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Startup {
    pub(super) names: Vec<String>,
    pub(super) complete: bool,
}

#[cfg(windows)]
pub(super) fn collect(svc: &windows::Win32::System::Wmi::IWbemServices) -> Option<Startup> {
    use windows::Win32::System::Wmi::WBEM_S_TIMEDOUT;
    let items = crate::wmi::query(svc, "SELECT Name FROM Win32_StartupCommand").ok()?;
    let mut startup = Startup { names: Vec::new(), complete: true };
    let mut bytes = 0;
    loop {
        let mut slot = [None];
        let mut count = 0;
        // SAFETY: both output slots remain live in this worker's COM apartment.
        #[allow(unsafe_code)]
        let hr = unsafe { items.Next(2000, &mut slot, &mut count) };
        if hr.is_err() || hr.0 == WBEM_S_TIMEDOUT.0 {
            startup.complete = false;
            break;
        }
        if count == 0 {
            break;
        }
        let Some(name) = slot[0].as_ref().and_then(|row| crate::wmi::text(row, "Name")) else {
            startup.complete = false;
            continue;
        };
        // Bound collection by the same JSON-output ceiling as the Windows probe.
        // Track encoded size: a name can contain quotes, control characters or Unicode.
        bytes += serde_json::to_vec(&name).ok()?.len() + 1;
        if bytes >= super::snapshot_wmi::MAX_SNAPSHOT_BYTES {
            startup.complete = false;
            break;
        }
        startup.names.push(name);
    }
    Some(startup)
}
