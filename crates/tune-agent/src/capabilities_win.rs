//! Read-only firmware properties from local WMI and the UEFI SecureBoot variable.
use serde_json::{Value, json};
use std::{io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{Instant, timeout_at},
};
use windows::{
    Win32::System::{
        Com::*,
        Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
        Variant::VARIANT,
        Wmi::*,
    },
    core::{BSTR, PCWSTR},
};

type Result<T> = std::result::Result<T, &'static str>;
fn wmi_error(e: windows::core::Error) -> &'static str {
    match e.code().0 as u32 {
        0x80070005 | 0x80041003 | 0x80070522 => "permission_denied",
        0x8004100c | 0x80004001 => "unsupported",
        _ => "error",
    }
}

// All COM objects and VARIANTs stay on this worker thread. No provider error
// messages, object paths, or unselected properties reach the report.
#[allow(unsafe_code)]
fn inventory(output: &mut Value) -> Result<()> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    // SAFETY: this standalone worker initializes COM before creating any COM objects.
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok() }.map_err(wmi_error)?;
    let _apartment = Apartment;
    unsafe { CoInitializeSecurity(None, -1, None, None, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE, None) }.map_err(wmi_error)?;
    let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(wmi_error)?;
    let empty = BSTR::new();
    let svc = unsafe { locator.ConnectServer(&BSTR::from(r"ROOT\CIMV2"), &empty, &empty, &empty, 0, &empty, None) }.map_err(wmi_error)?;
    unsafe {
        CoSetProxyBlanket(&svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE)
    }
    .map_err(wmi_error)?;
    let mut failure = None;
    for (sql, properties) in [
        ("SELECT Manufacturer,Model FROM Win32_ComputerSystem", [("Manufacturer", "manufacturer"), ("Model", "model")]),
        ("SELECT Manufacturer,Product FROM Win32_BaseBoard", [("Manufacturer", "baseboard_manufacturer"), ("Product", "baseboard_product")]),
        ("SELECT SMBIOSBIOSVersion,ReleaseDate FROM Win32_BIOS", [("SMBIOSBIOSVersion", "bios_version"), ("ReleaseDate", "bios_date")]),
    ] {
        let query = || -> Result<Option<IWbemClassObject>> {
            let rows = unsafe { svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(sql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) }
                .map_err(wmi_error)?;
            let mut rows_out = [None, None];
            let mut count = 0;
            let hr = unsafe { rows.Next(5000, &mut rows_out, &mut count) };
            hr.ok().map_err(wmi_error)?;
            if hr.0 == WBEM_S_TIMEDOUT.0 {
                return Err("error");
            }
            Ok(if count == 1 { rows_out[0].take() } else { None })
        };
        match query() {
            Ok(Some(row)) => {
                for (field, key) in properties {
                    let mut val = VARIANT::default();
                    let field: Vec<_> = field.encode_utf16().chain(Some(0)).collect();
                    if unsafe { row.Get(PCWSTR(field.as_ptr()), 0, &mut val, None, None) }.is_err() {
                        continue;
                    }
                    if let Ok(text) = BSTR::try_from(&val) {
                        let text = text.to_string();
                        let value = if key == "bios_date" { bios_date(&text, &chrono::Local) } else { Some(text) };
                        if let Some(s) = value.filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)) {
                            output[key] = json!(s);
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(reason) => {
                if failure.is_none() || reason == "permission_denied" || (reason == "unsupported" && failure != Some("permission_denied")) {
                    failure = Some(reason)
                }
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

// Get-CimInstance presents a DMTF timestamp as local time before formatting its date.
fn bios_date(value: &str, zone: &impl chrono::TimeZone) -> Option<String> {
    use chrono::{FixedOffset, NaiveDateTime, TimeZone};
    let bytes = value.as_bytes();
    if bytes.len() != 25 || bytes[14] != b'.' || !bytes[..14].iter().chain(&bytes[15..21]).chain(&bytes[22..]).all(u8::is_ascii_digit) {
        return None;
    }
    let sign = match bytes[21] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let offset = FixedOffset::east_opt(sign * value[22..].parse::<i32>().ok()? * 60)?;
    let wall_time = NaiveDateTime::parse_from_str(&value[..14], "%Y%m%d%H%M%S").ok()?;
    let instant = offset.from_local_datetime(&wall_time).single()?;
    Some(instant.with_timezone(zone).date_naive().format("%Y-%m-%d").to_string())
}

#[allow(unsafe_code)]
fn secure_boot() -> &'static str {
    use windows_sys::Win32::{
        Foundation::*,
        Security::*,
        System::{
            SystemInformation::{FirmwareTypeBios, GetFirmwareType},
            Threading::{GetCurrentThread, OpenThreadToken},
            WindowsProgramming::GetFirmwareEnvironmentVariableW,
        },
    };
    fn state(code: u32) -> &'static str {
        match code {
            ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD | ERROR_NOT_ALL_ASSIGNED => "permission_denied",
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_ENVVAR_NOT_FOUND => "unsupported",
            _ => "error",
        }
    }
    // SAFETY: each writable Win32 pointer refers to a live, correctly sized object.
    // Only the already assigned privilege in this short-lived worker can be enabled.
    unsafe {
        let mut firmware = 0;
        if GetFirmwareType(&mut firmware) == 0 {
            return state(GetLastError());
        }
        if firmware == FirmwareTypeBios {
            return "unsupported";
        }
        struct ThreadIdentity;
        impl Drop for ThreadIdentity {
            fn drop(&mut self) {
                unsafe {
                    RevertToSelf();
                }
            }
        }
        if ImpersonateSelf(SecurityImpersonation) == 0 {
            return state(GetLastError());
        }
        let _identity = ThreadIdentity;
        let mut token = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, 1, &mut token) == 0 {
            return state(GetLastError());
        }
        let mut id = LUID::default();
        let privilege = if LookupPrivilegeValueW(std::ptr::null(), windows_sys::w!("SeSystemEnvironmentPrivilege"), &mut id) == 0 {
            GetLastError()
        } else {
            let requested = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: id, Attributes: SE_PRIVILEGE_ENABLED }] };
            SetLastError(ERROR_SUCCESS);
            let ok = AdjustTokenPrivileges(token, 0, &requested, 0, std::ptr::null_mut(), std::ptr::null_mut());
            let error = GetLastError();
            if ok == 0 && error == ERROR_SUCCESS { ERROR_ACCESS_DENIED } else { error }
        };
        CloseHandle(token);
        if privilege != ERROR_SUCCESS {
            return state(privilege);
        }
        let mut byte = 0u8;
        let n = GetFirmwareEnvironmentVariableW(
            windows_sys::w!("SecureBoot"),
            windows_sys::w!("{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"),
            (&mut byte as *mut u8).cast(),
            1,
        );
        match (n, byte) {
            (0, _) => state(GetLastError()),
            (1, 1) => "enabled",
            (1, 0) => "disabled",
            _ => "error",
        }
    }
}

pub fn report() -> Value {
    let mut out = json!({"schema":"katala_capabilities.v1","platform":"win32","implementation":"rust","inventory_status":"ok"});
    if let Err(reason) = inventory(&mut out) {
        out["inventory_status"] = json!("error");
        out["inventory_reason"] = json!(reason);
    }
    out["secure_boot"] = json!({"state":secure_boot()});
    out
}

async fn pipe(input: impl AsyncRead + Unpin, limit: u64) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(limit + 1).read_to_end(&mut buf).await?;
    if buf.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(buf)
}
fn envelope(exit: bool, pipes: bool, lifecycle: &str, report: Value) -> Value {
    json!({"schema":"katala_capabilities_envelope.v1","platform":"win32","worker_exit_confirmed":exit,"pipes_completed":pipes,"lifecycle":lifecycle,"report":report})
}
pub async fn supervise() -> Value {
    let Ok(exe) = std::env::current_exe() else { return envelope(false, false, "cleanup_unconfirmed", Value::Null) };
    let mut cmd = Command::new(exe);
    cmd.arg("firmware-worker");
    supervise_worker(cmd, Duration::from_secs(17)).await
}
async fn supervise_worker(mut command: Command, budget: Duration) -> Value {
    const UNCONFIRMED: &str = "cleanup_unconfirmed";
    let start = Instant::now();
    let Ok(mut child) = command.creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn() else {
        return envelope(false, false, UNCONFIRMED, Value::Null);
    };
    let stdout = tokio::spawn(pipe(child.stdout.take().expect("piped stdout"), 65536));
    let stderr = tokio::spawn(pipe(child.stderr.take().expect("piped stderr"), 8192));
    let (status, timed_out) = match timeout_at(start + budget, child.wait()).await {
        Ok(Ok(status)) => (Some(status), false),
        failed => {
            let _ = child.start_kill();
            (timeout_at(Instant::now() + Duration::from_secs(2), child.wait()).await.ok().and_then(|r| r.ok()), failed.is_err())
        }
    };
    let pipes_end = Instant::now() + Duration::from_secs(2);
    let stdout = timeout_at(pipes_end, stdout).await.ok().and_then(|r| r.ok()).and_then(|r| r.ok());
    let stderr = timeout_at(pipes_end, stderr).await.ok().and_then(|r| r.ok()).and_then(|r| r.ok());
    let done = stdout.is_some() && stderr.is_some();
    let Some(status) = status else { return envelope(false, done, UNCONFIRMED, Value::Null) };
    if !done {
        return envelope(true, false, UNCONFIRMED, Value::Null);
    }
    if timed_out {
        return envelope(true, true, "timeout_cleanup_confirmed", Value::Null);
    }
    if status.success()
        && let Some(v) = stdout.and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        && v["schema"] == "katala_capabilities.v1"
        && v["platform"] == "win32"
    {
        return envelope(true, true, "completed", v);
    }
    envelope(true, true, "worker_failed", Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn worker_timeout_and_failure_confirm_child_exit_and_eof() {
        for (script, budget, expected) in [
            ("Start-Sleep -Seconds 30", Duration::from_millis(100), "timeout_cleanup_confirmed"),
            ("[Console]::Out.Write('sensitive-fixture');exit 1", Duration::from_secs(10), "worker_failed"),
        ] {
            let mut cmd = Command::new("powershell.exe");
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
            let r = supervise_worker(cmd, budget).await;
            assert_eq!(r["lifecycle"], expected);
            assert_eq!(r["pipes_completed"], true);
            assert_eq!(r["worker_exit_confirmed"], true);
            assert_eq!(r["report"], Value::Null);
            assert!(!r.to_string().contains("sensitive-fixture"));
        }
    }
    #[test]
    fn bios_date_matches_local_calendar_day_and_rejects_unknown_cim_time() {
        let west = chrono::FixedOffset::west_opt(8 * 3600).unwrap();
        assert_eq!(bios_date("20261207000000.000000+000", &west).as_deref(), Some("2026-12-06"));
        assert_eq!(bios_date("20261206233000.000000-540", &chrono::Utc).as_deref(), Some("2026-12-07"));
        assert!(bios_date("********000000.000000+000", &west).is_none());
        assert!(bios_date("20261301000000.000000+000", &west).is_none());
    }
}
