//! Local WMI security context shared by bounded Windows workers.
use windows::{
    Win32::System::{
        Com::*,
        Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
        Variant::VARIANT,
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

#[allow(unsafe_code)]
pub fn with_local_cim<T>(read: impl FnOnce(&IWbemServices) -> Result<T, &'static str>) -> Result<T, &'static str> {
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
    read(&svc)
}

#[allow(unsafe_code)]
pub(crate) fn text(row: &IWbemClassObject, name: &str) -> Option<String> {
    let field: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut value = VARIANT::default();
    // SAFETY: field is terminated and value owns initialized VARIANT storage.
    unsafe { row.Get(PCWSTR(field.as_ptr()), 0, &mut value, None, None) }.ok()?;
    BSTR::try_from(&value).ok().map(|v| v.to_string())
}
