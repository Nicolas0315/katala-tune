//! Read the active scheme and enumerate scheme identifiers in the provider's order.
use serde::{Deserialize, Serialize};

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct PowerPlan {
    pub active: Option<(String, String)>,
    pub plans: Vec<String>,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn collect() -> PowerPlan {
    use std::{
        mem::size_of,
        ptr::{null, null_mut},
    };
    use windows_sys::{
        Win32::{
            Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, LocalFree},
            System::Power::{ACCESS_SCHEME, PowerEnumerate, PowerGetActiveScheme, PowerReadFriendlyName},
        },
        core::GUID,
    };

    fn guid_string(id: &GUID) -> String {
        let [a, b, c, d, e, f, g, h] = id.data4;
        format!("{:08x}-{:04x}-{:04x}-{a:02x}{b:02x}-{c:02x}{d:02x}{e:02x}{f:02x}{g:02x}{h:02x}", id.data1, id.data2, id.data3)
    }
    fn active() -> Option<(String, String)> {
        let mut allocated = null_mut();
        // SAFETY: the API allocates a GUID on success. Copy it before releasing the local allocation.
        if unsafe { PowerGetActiveScheme(null_mut(), &mut allocated) } != ERROR_SUCCESS || allocated.is_null() {
            return None;
        }
        let id = unsafe { *allocated };
        unsafe {
            LocalFree(allocated.cast());
        }
        let mut size = 0;
        // Both optional GUIDs are null for the scheme's localized display name.
        let result = unsafe { PowerReadFriendlyName(null_mut(), &id, null(), null(), null_mut(), &mut size) };
        if !matches!(result, ERROR_SUCCESS | ERROR_MORE_DATA) || size == 0 || size % 2 != 0 || size as usize > crate::snapshot_wmi::MAX_SNAPSHOT_BYTES {
            return None;
        }
        let mut name = vec![0u16; size as usize / 2];
        // SAFETY: size is in bytes and the buffer is UTF-16 aligned.
        if unsafe { PowerReadFriendlyName(null_mut(), &id, null(), null(), name.as_mut_ptr().cast(), &mut size) } != ERROR_SUCCESS || size % 2 != 0 {
            return None;
        }
        let words = name.get(..size as usize / 2)?;
        let name = String::from_utf16(words.strip_suffix(&[0]).unwrap_or(words)).ok()?;
        (!name.is_empty()).then(|| (guid_string(&id), name))
    }
    let active = active();
    let mut plans = Vec::new();
    // Each quoted GUID consumes at least 38 JSON bytes. Keep the existing snapshot ceiling.
    for index in 0..(crate::snapshot_wmi::MAX_SNAPSHOT_BYTES / 39) as u32 {
        let mut id = GUID::default();
        let mut size = size_of::<GUID>() as u32;
        // SAFETY: ACCESS_SCHEME writes one GUID into the aligned buffer.
        let result = unsafe { PowerEnumerate(null_mut(), null(), null(), ACCESS_SCHEME, index, (&raw mut id).cast(), &mut size) };
        if result != ERROR_SUCCESS || size as usize != size_of::<GUID>() {
            break;
        }
        plans.push(guid_string(&id));
    }
    PowerPlan { active, plans }
}
