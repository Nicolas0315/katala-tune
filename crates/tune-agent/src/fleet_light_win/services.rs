//! Read the local Service Control Manager without opening running services or
//! requesting the right to change service configuration.
use crate::logs_win::scm_events;
use serde_json::json;
use std::{
    mem::{size_of, size_of_val},
    ptr,
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_MUI_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError},
    System::{
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        Services::*,
    },
};

const EXEMPT: [&str; 14] = [
    "sppsvc",
    "gupdate",
    "edgeupdate",
    "mapsbroker",
    "wbiosrvc",
    "bits",
    "wuauserv",
    "trustedinstaller",
    "remoteregistry",
    "tiledatamodelsvc",
    "googleupdater",
    "microsoftedgeelevation",
    "dcsvc",
    "cdpsvc",
];

fn status(raw: u32) -> Option<&'static str> {
    match raw {
        SERVICE_STOPPED => Some("Stopped"),
        SERVICE_START_PENDING => Some("StartPending"),
        SERVICE_STOP_PENDING => Some("StopPending"),
        SERVICE_CONTINUE_PENDING => Some("ContinuePending"),
        SERVICE_PAUSE_PENDING => Some("PausePending"),
        SERVICE_PAUSED => Some("Paused"),
        _ => None,
    }
}

struct ScHandle(SC_HANDLE);
impl Drop for ScHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub(crate) enum Observation {
    Service(String, &'static str),
    Event(u16),
    Example(u16, String),
    Error,
    Finished,
}

#[derive(Clone)]
pub(crate) struct Observations {
    tx: mpsc::Sender<(Instant, Observation)>,
    deadline: Instant,
}

impl Observations {
    pub(crate) fn send(&self, value: Observation) -> Result<(), ()> {
        let now = Instant::now();
        if now > self.deadline {
            return Err(());
        }
        self.tx.send((now, value)).map_err(|_| ())
    }
}

// QueryServiceConfigW may fail to localize a display name even when the
// service configuration is readable. The SCM Start DWORD does not require MUI.
#[allow(unsafe_code)]
fn start_without_display_name(name: &str, error: u32) -> Option<u32> {
    if !matches!(error, ERROR_FILE_NOT_FOUND | ERROR_MUI_FILE_NOT_FOUND) || name.contains(['\\', '/']) {
        return None;
    }
    let key: Vec<_> = format!(r"SYSTEM\CurrentControlSet\Services\{name}").encode_utf16().chain([0]).collect();
    let (mut start, mut bytes) = (0u32, 4);
    let result = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), windows_sys::core::w!("Start"), RRF_RT_REG_DWORD, ptr::null_mut(), (&raw mut start).cast(), &mut bytes)
    };
    (result == ERROR_SUCCESS && bytes == 4 && start <= SERVICE_DISABLED).then_some(start)
}

#[allow(unsafe_code)]
fn stopped(tx: &Observations) -> Option<()> {
    let raw = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT) };
    if raw.is_null() {
        return None;
    }
    let manager = ScHandle(raw);
    // The SCM accepts at most 256 KiB per enumeration and at most 8 KiB of
    // configuration per service. Both buffers are aligned and reused.
    let mut page = vec![ENUM_SERVICE_STATUS_PROCESSW::default(); 256 * 1024 / size_of::<ENUM_SERVICE_STATUS_PROCESSW>()];
    let mut config = vec![QUERY_SERVICE_CONFIGW::default(); 8192usize.div_ceil(size_of::<QUERY_SERVICE_CONFIGW>())];
    let bytes = size_of_val(page.as_slice());
    let mut resume = 0;
    loop {
        let (mut needed, mut n) = (0, 0);
        let ok = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                page.as_mut_ptr().cast(),
                bytes as u32,
                &mut needed,
                &mut n,
                &mut resume,
                ptr::null(),
            )
        } != 0;
        if (!ok && (unsafe { GetLastError() } != ERROR_MORE_DATA || n == 0)) || n as usize > page.len() {
            return None;
        }
        for item in &page[..n as usize] {
            if item.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING {
                continue;
            }
            let Some(state) = status(item.ServiceStatusProcess.dwCurrentState) else {
                tx.send(Observation::Error).ok()?;
                continue;
            };
            let start = page.as_ptr() as usize;
            let point = item.lpServiceName as usize;
            let length = point.checked_sub(start).filter(|offset| *offset < bytes && offset.is_multiple_of(2)).map(|offset| (bytes - offset) / 2);
            let Some(length) = length else {
                tx.send(Observation::Error).ok()?;
                continue;
            };
            let units = unsafe { std::slice::from_raw_parts(item.lpServiceName, length) };
            let Some(name) = units.iter().position(|x| *x == 0).and_then(|end| String::from_utf16(&units[..end]).ok()) else {
                tx.send(Observation::Error).ok()?;
                continue;
            };
            if name.is_empty() || name.chars().any(char::is_control) {
                tx.send(Observation::Error).ok()?;
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if EXEMPT.iter().any(|s| lower.starts_with(s)) {
                continue;
            }
            let raw = unsafe { OpenServiceW(manager.0, item.lpServiceName, SERVICE_QUERY_CONFIG) };
            if raw.is_null() {
                tx.send(Observation::Error).ok()?;
                continue;
            }
            let service = ScHandle(raw);
            let start = if unsafe { QueryServiceConfigW(service.0, config.as_mut_ptr(), 8192, &mut needed) } != 0 {
                Some(config[0].dwStartType)
            } else {
                start_without_display_name(&name, unsafe { GetLastError() })
            };
            match start {
                Some(SERVICE_AUTO_START) => tx.send(Observation::Service(name, state)).ok()?,
                None => tx.send(Observation::Error).ok()?,
                Some(_) => {}
            }
        }
        if ok {
            return Some(());
        }
    }
}

pub(crate) fn report() {
    let deadline = Instant::now() + Duration::from_secs(8);
    let (tx, rx) = mpsc::channel();
    let tx = Observations { tx, deadline };
    for read in [stopped as fn(&Observations) -> Option<()>, scm_events] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            if read(&tx).is_some() {
                let _ = tx.send(Observation::Finished);
            }
        });
    }
    drop(tx);
    println!("{}", receive(rx, deadline));
}

fn receive(rx: mpsc::Receiver<(Instant, Observation)>, deadline: Instant) -> serde_json::Value {
    let mut services = Vec::new();
    let mut groups: Vec<(u16, usize, Vec<String>)> = Vec::new();
    let mut errors = 2;
    // A descheduled receiver still owns all rows observed before its deadline.
    while let Ok((at, point)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if at > deadline {
            continue;
        }
        match point {
            Observation::Service(name, state) => services.push((name, state)),
            Observation::Error => errors += 1,
            Observation::Finished => errors -= 1,
            Observation::Event(id) => {
                if let Some(row) = groups.iter_mut().find(|row| row.0 == id) {
                    row.1 += 1;
                } else {
                    groups.push((id, 1, Vec::new()));
                }
            }
            Observation::Example(id, label) => {
                if let Some(row) = groups.iter_mut().find(|row| row.0 == id && row.2.len() < 4 && !row.2.contains(&label)) {
                    row.2.push(label);
                }
            }
        }
    }
    json!({"schema":"fleet_light_windows_services_v1","services":services,"events":groups,"errors":errors})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_display_resources_do_not_turn_access_denial_or_unknown_services_into_start_modes() {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        assert_eq!(start_without_display_name("EventLog", ERROR_ACCESS_DENIED), None);
        assert_eq!(start_without_display_name(r"EventLog\Parameters", ERROR_FILE_NOT_FOUND), None);
        assert_eq!(start_without_display_name("KatalaFixtureMissingService", ERROR_MUI_FILE_NOT_FOUND), None);
    }
    #[test]
    fn delayed_receiver_drains_timely_results_from_both_workers() {
        let deadline = Instant::now();
        let (tx, rx) = mpsc::channel();
        for (at, point) in [
            (deadline, Observation::Finished),
            (deadline + Duration::from_secs(1), Observation::Error),
            (deadline, Observation::Service("fixture".into(), "Stopped")),
            (deadline, Observation::Finished),
        ] {
            assert!(tx.send((at, point)).is_ok());
        }
        let report = receive(rx, deadline);
        assert_eq!(report["errors"], 0);
        assert_eq!(report["services"], json!([["fixture", "Stopped"]]));
    }
    #[test]
    fn states_match_service_controller_strings_and_exclusions_are_prefixes() {
        assert_eq!(status(SERVICE_PAUSE_PENDING), Some("PausePending"));
        assert!(status(SERVICE_RUNNING).is_none());
        assert!(EXEMPT.iter().any(|p| "cdpsvc_suffix".starts_with(p)));
        assert!(!EXEMPT.iter().any(|p| "mybitsservice".starts_with(p)));
    }
}
