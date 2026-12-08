//! Local WMI security context shared by bounded Windows workers.
use windows::{
    Win32::Foundation::RPC_E_TOO_LATE,
    Win32::System::{
        Com::*,
        Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
        Variant::{VARIANT, VT_BSTR, VT_I4, VT_UI4},
        Wmi::*,
    },
    core::{BSTR, PCWSTR},
};

pub fn wmi_error(e: windows::core::Error) -> &'static str {
    match e.code().0 as u32 {
        0x80070005 | 0x80041003 | 0x80070522 => "permission_denied",
        0x8004100c | 0x80004001 => "unsupported",
        _ => "error",
    }
}

pub fn with_local_cim<T>(read: impl FnOnce(&IWbemServices) -> Result<T, &'static str>) -> Result<T, &'static str> {
    with_namespace(r"ROOT\CIMV2", read)
}

pub fn with_standard_cim<T>(read: impl FnOnce(&IWbemServices) -> Result<T, &'static str>) -> Result<T, &'static str> {
    with_namespace(r"ROOT\StandardCimv2", read)
}

#[allow(unsafe_code)]
pub fn with_namespace<T>(name: &str, read: impl FnOnce(&IWbemServices) -> Result<T, &'static str>) -> Result<T, &'static str> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    // SAFETY: this standalone worker initializes COM before creating any COM objects.
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok() }.map_err(wmi_error)?;
    let _apartment = Apartment;
    // COM security belongs to the process. Another worker (or the host) may
    // already have initialized it. Each connection still sets its proxy blanket.
    if let Err(error) = unsafe { CoInitializeSecurity(None, -1, None, None, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE, None) }
        && error.code() != RPC_E_TOO_LATE
    {
        return Err(wmi_error(error));
    }
    let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(wmi_error)?;
    let empty = BSTR::new();
    let svc = unsafe { locator.ConnectServer(&BSTR::from(name), &empty, &empty, &empty, 0, &empty, None) }.map_err(wmi_error)?;
    unsafe {
        CoSetProxyBlanket(&svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE)
    }
    .map_err(wmi_error)?;
    read(&svc)
}

#[allow(unsafe_code)]
pub(crate) fn field(row: &IWbemClassObject, name: &str) -> Option<VARIANT> {
    let field: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut value = VARIANT::default();
    // SAFETY: field is terminated and value owns initialized VARIANT storage.
    unsafe { row.Get(PCWSTR(field.as_ptr()), 0, &mut value, None, None) }.ok()?;
    Some(value)
}

#[allow(unsafe_code)]
pub(crate) fn text(row: &IWbemClassObject, name: &str) -> Option<String> {
    let v = field(row, name)?;
    // All selected CIM strings, datetimes and uint64 decimal strings are VT_BSTR.
    (unsafe { v.Anonymous.Anonymous.vt } == VT_BSTR).then(|| BSTR::try_from(&v).ok().map(|s| s.to_string())).flatten()
}

#[allow(unsafe_code)]
pub(crate) fn uint32(row: &IWbemClassObject, name: &str) -> Option<u32> {
    let v = field(row, name)?;
    // SAFETY: WMI represents a CIM uint32 as VT_I4 or VT_UI4. Match the tag
    // before reading its corresponding union member; VT_EMPTY and VT_NULL stay missing.
    unsafe {
        let raw = &v.Anonymous.Anonymous;
        match raw.vt {
            VT_I4 => Some(raw.Anonymous.lVal as u32),
            VT_UI4 => Some(raw.Anonymous.ulVal),
            _ => None,
        }
    }
}

#[allow(unsafe_code)]
pub(crate) fn query(svc: &IWbemServices, sql: &str) -> windows::core::Result<IEnumWbemClassObject> {
    // SAFETY: the service, query and returned enumerator belong to the same COM apartment.
    unsafe { svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(sql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) }
}

#[cfg(test)]
mod tests {
    use super::with_local_cim;
    use std::sync::Barrier;

    #[test]
    fn concurrent_workers_connect_with_process_wide_security() {
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    start.wait();
                    with_local_cim(|_| Ok(())).expect("connect to local CIM");
                });
            }
        });
    }
}
