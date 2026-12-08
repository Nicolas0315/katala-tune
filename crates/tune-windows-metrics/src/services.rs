//! Read only the named Windows services that the snapshot exposes.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(crate) struct Row {
    name: String,
    status: String,
    start: String,
}

#[cfg(windows)]
mod native {
    use super::Row;
    use std::{mem::size_of, ptr};
    use windows_sys::Win32::{Foundation::GetLastError, System::Services::*};

    /// Reuse the SCM's maximum 8 KiB configuration buffer across service reads.
    pub struct ConfigBuffer(Vec<QUERY_SERVICE_CONFIGW>);
    impl Default for ConfigBuffer {
        fn default() -> Self {
            Self(vec![QUERY_SERVICE_CONFIGW::default(); 8192usize.div_ceil(size_of::<QUERY_SERVICE_CONFIGW>())])
        }
    }
    impl ConfigBuffer {
        /// # Safety
        /// The caller owns a live service handle with SERVICE_QUERY_CONFIG access.
        #[allow(unsafe_code)]
        pub unsafe fn start(&mut self, service: SC_HANDLE) -> Result<u32, u32> {
            let mut needed = 0;
            if unsafe { QueryServiceConfigW(service, self.0.as_mut_ptr(), 8192, &mut needed) } == 0 {
                Err(unsafe { GetLastError() })
            } else {
                Ok(self.0[0].dwStartType)
            }
        }
    }

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }

    pub fn status(raw: u32) -> Option<&'static str> {
        Some(match raw {
            SERVICE_STOPPED => "Stopped",
            SERVICE_START_PENDING => "StartPending",
            SERVICE_STOP_PENDING => "StopPending",
            SERVICE_RUNNING => "Running",
            SERVICE_CONTINUE_PENDING => "ContinuePending",
            SERVICE_PAUSE_PENDING => "PausePending",
            SERVICE_PAUSED => "Paused",
            _ => return None,
        })
    }
    fn start(raw: u32) -> Option<&'static str> {
        Some(match raw {
            SERVICE_BOOT_START => "Boot",
            SERVICE_SYSTEM_START => "System",
            SERVICE_AUTO_START => "Automatic",
            SERVICE_DEMAND_START => "Manual",
            SERVICE_DISABLED => "Disabled",
            _ => return None,
        })
    }
    #[allow(unsafe_code)]
    pub(crate) fn collect() -> Vec<Row> {
        // SAFETY: use only the local manager, its active database and read rights.
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Vec::new();
        }
        let manager = Handle(manager);
        let mut config = ConfigBuffer::default();
        let mut rows = Vec::new();
        for name in ["SysMain", "WSearch", "DiagTrack"] {
            let key: Vec<_> = name.encode_utf16().chain([0]).collect();
            let open = |rights| {
                let raw = unsafe { OpenServiceW(manager.0, key.as_ptr(), rights) };
                if raw.is_null() { None } else { Some(Handle(raw)) }
            };
            // A denied configuration read must not hide a visible service.
            let Some(service) = open(SERVICE_QUERY_STATUS) else { continue };
            let mut state = SERVICE_STATUS::default();
            let read = unsafe { QueryServiceStatus(service.0, &mut state) };
            let status = if read != 0 { status(state.dwCurrentState).unwrap_or("") } else { "" };
            let mode = open(SERVICE_QUERY_CONFIG).and_then(|s| unsafe { config.start(s.0) }.ok()).and_then(start).unwrap_or("");
            rows.push(Row { name: name.into(), status: status.into(), start: mode.into() });
        }
        rows
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn pending_states_and_start_modes_use_the_legacy_enum_names() {
            assert_eq!(
                [1, 2, 3, 4, 5, 6, 7].map(status),
                ["Stopped", "StartPending", "StopPending", "Running", "ContinuePending", "PausePending", "Paused"].map(Some)
            );
            assert_eq!([0, 1, 2, 3, 4].map(start), ["Boot", "System", "Automatic", "Manual", "Disabled"].map(Some));
            assert_eq!(status(0), None);
            assert_eq!(start(8), None);
        }
    }
}
#[cfg(windows)]
pub(crate) use native::collect;
#[cfg(windows)]
pub use native::{ConfigBuffer, status};
