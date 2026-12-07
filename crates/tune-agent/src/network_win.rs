//! Passive, local IP Helper API observations. Addresses never enter the serialized report.
#![allow(unsafe_code)] // Win32 calls and traversal of their owned address/route buffers; invariants are documented at each call.
use serde_json::{Value, json};
use std::{ffi::OsString, mem::size_of, net::IpAddr, os::windows::ffi::OsStringExt, path::PathBuf, ptr, time::Duration};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR},
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS},
    System::SystemInformation::GetSystemDirectoryW,
};

pub(super) fn system_curl() -> Option<PathBuf> {
    let mut buf = [0u16; 32768];
    // The Win32 function writes at most buf.len() UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (len > 0 && len < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..len])).join("curl.exe"))
}

fn usable(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() && ip.octets()[0] < 224,
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_loopback() && !ip.is_unicast_link_local() && !ip.is_multicast(),
    }
}

// Input points into the live IP Helper buffer. Check the socket family and its length before casting.
unsafe fn address(a: SOCKET_ADDRESS) -> Option<IpAddr> {
    let p = a.lpSockaddr;
    if p.is_null() || a.iSockaddrLength < 2 {
        return None;
    }
    unsafe {
        match (*p).sa_family {
            AF_INET if a.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>() => {
                Some(IpAddr::from((*p.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes()))
            }
            AF_INET6 if a.iSockaddrLength as usize >= size_of::<SOCKADDR_IN6>() => Some(IpAddr::from((*p.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Adapters {
    up: usize,
    ip: bool,
    dns: bool,
    gateway: bool,
}

fn adapters() -> Option<Adapters> {
    let mut bytes = 15 * 1024u32;
    // The reference enumerates IP-enabled interfaces. INCLUDE_ALL_INTERFACES would also count NDIS filter layers.
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    for _ in 0..3 {
        if bytes == 0 || bytes > 16 * 1024 * 1024 {
            return None;
        }
        // u64 satisfies the ABI alignment of IP_ADAPTER_ADDRESSES on supported Windows targets.
        let mut buffer = vec![0u64; (bytes as usize).div_ceil(size_of::<u64>())];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // All linked list pointers are supplied by Windows and live only while buffer is owned here.
        unsafe {
            match GetAdaptersAddresses(AF_UNSPEC.into(), flags, ptr::null(), first, &mut bytes) {
                ERROR_BUFFER_OVERFLOW => continue,
                ERROR_NO_DATA => return Some(Adapters::default()),
                NO_ERROR => (),
                _ => return None,
            }
            let mut summary = Adapters::default();
            let mut current = first;
            while let Some(nic) = current.as_ref() {
                current = nic.Next;
                if nic.OperStatus != IfOperStatusUp || nic.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                summary.up += 1;
                summary.dns |= !nic.FirstDnsServerAddress.is_null();
                let mut ip = nic.FirstUnicastAddress;
                while let Some(item) = ip.as_ref() {
                    summary.ip |= address(item.Address).is_some_and(usable);
                    ip = item.Next;
                }
                let mut gw = nic.FirstGatewayAddress;
                while let Some(item) = gw.as_ref() {
                    summary.gateway |= address(item.Address).is_some_and(|ip| !ip.is_unspecified());
                    gw = item.Next;
                }
            }
            return Some(summary);
        }
    }
    None
}

fn routes() -> Option<bool> {
    let mut table = ptr::null_mut();
    // The API allocates the variable-length table. Free it after the last access.
    unsafe {
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts(ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(), (*table).NumEntries as usize);
        let default = rows.iter().any(|row| matches!(row.DestinationPrefix.Prefix.si_family, AF_INET | AF_INET6) && row.DestinationPrefix.PrefixLength == 0);
        FreeMibTable(table.cast());
        Some(default)
    }
}

async fn bounded<T: Send + 'static>(slot: &'static tokio::sync::Semaphore, read: impl FnOnce() -> Option<T> + Send + 'static) -> Option<T> {
    // The native call cannot be interrupted. Keep its permit until the thread returns,
    // even when this request has timed out and its receiver has been dropped.
    let permit = slot.try_acquire().ok()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _permit = permit;
            let _ = tx.send(read());
        })
        .ok()?;
    tokio::time::timeout(Duration::from_secs(5), rx).await.ok()?.ok()?
}

pub(super) async fn inspect() -> Value {
    static ADAPTERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    static ROUTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let (nic, route) = tokio::join!(bounded(&ADAPTERS, adapters), bounded(&ROUTES, routes));
    json!({"schema":"katala_network_check.v1","platform":"win32","interfaces_up":nic.as_ref().map(|n| n.up),
        "ip_address_present":nic.as_ref().map(|n| n.ip),"dns_configured":nic.as_ref().map(|n| n.dns),
        "gateway_configured":nic.as_ref().map(|n| n.gateway),"default_route_present":route})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelling_a_read_keeps_the_slot_until_the_native_thread_returns() {
        static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(bounded(&SLOT, move || {
            let _ = entered.send(());
            wait.recv().ok()
        }));
        started.await.unwrap();
        task.abort();
        let _ = task.await;
        assert!(bounded(&SLOT, || -> Option<()> { panic!("previous native read is still running") }).await.is_none());
        release.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(5), SLOT.acquire()).await.unwrap().unwrap();
        drop(permit);
        assert_eq!(bounded(&SLOT, || Some(3)).await, Some(3));
    }
    #[test]
    fn windows_addresses_match_the_reference_including_reserved_v4() {
        for s in ["0.0.0.0", "127.0.0.1", "169.254.1.1", "224.1.1.1", "240.1.2.3", "255.255.255.255", "fe90::1", "::ffff:169.254.1.1", "::1", "::"] {
            assert!(!usable(s.parse().unwrap()), "{s}");
        }
        for s in ["192.0.2.1", "2001:db8::1"] {
            assert!(usable(s.parse().unwrap()));
        }
    }
}
