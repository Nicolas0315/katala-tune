//! Aggregate Windows health counters. Only fixed local reads run, and process
//! command lines, event bodies, socket addresses and window captions never leave.
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tune_windows_metrics::wmi::{with_local_cim, wmi_error};
use windows::{
    Win32::System::{Variant::VARIANT, Wmi::*},
    core::{BSTR, PCWSTR},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM},
    NetworkManagement::IpHelper::*,
    Storage::FileSystem::GetDiskFreeSpaceExW,
    System::SystemInformation::GetTickCount64,
    UI::WindowsAndMessaging::*,
};

mod cpu_rank;
pub(super) mod network;
pub(super) mod processes;
pub(super) mod resources;
pub(crate) mod services;
pub(super) mod tasks;

type Fields = Vec<(&'static str, u64)>;
const EXEMPT: [&str; 16] = [
    "csrss.exe",
    "winlogon.exe",
    "wininit.exe",
    "explorer.exe",
    "services.exe",
    "lsass.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
];

#[allow(unsafe_code)]
fn rows(svc: &IWbemServices, sql: &str, until: Instant, mut visit: impl FnMut(IWbemClassObject) -> Result<(), &'static str>) -> Result<(), &'static str> {
    let rows =
        unsafe { svc.ExecQuery(&BSTR::from("WQL"), &BSTR::from(sql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None) }.map_err(wmi_error)?;
    while Instant::now() < until {
        let mut batch = [const { None }; 16];
        let mut count = 0;
        let status = unsafe { rows.Next(500, &mut batch, &mut count) };
        status.ok().map_err(wmi_error)?;
        for row in batch.into_iter().take(count as usize) {
            visit(row.ok_or("empty process record")?)?;
        }
        if status.0 == WBEM_S_FALSE.0 {
            return Ok(());
        }
    }
    Err("timeout")
}

#[allow(unsafe_code)]
fn field(row: &IWbemClassObject, name: &str) -> Option<VARIANT> {
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    let mut value = VARIANT::default();
    unsafe { row.Get(PCWSTR(name.as_ptr()), 0, &mut value, None, None) }.ok()?;
    Some(value)
}

fn process_counts() -> Result<Fields, &'static str> {
    let until = Instant::now() + Duration::from_secs(8);
    with_local_cim(|svc| {
        let mut counts = Vec::new();
        let mut processes = HashMap::new();
        let snapshot = rows(svc, "SELECT Name,ProcessId,ParentProcessId FROM Win32_Process", until, |row| {
            let number = |k| field(&row, k).and_then(|v| u32::try_from(&v).ok());
            let name = field(&row, "Name").and_then(|v| BSTR::try_from(&v).ok()).ok_or("name")?.to_string().to_ascii_lowercase();
            processes.insert(number("ProcessId").ok_or("pid")?, (number("ParentProcessId").ok_or("ppid")?, name));
            Ok(())
        });
        if snapshot.is_ok() {
            let count = |predicate: &dyn Fn(&(u32, String)) -> bool| processes.values().filter(|p| predicate(p)).count() as u64;
            counts.extend([
                ("procs", processes.len() as u64),
                ("orphans", count(&|(parent, name)| *parent != 0 && !processes.contains_key(parent) && !EXEMPT.contains(&name.as_str()))),
                ("codex_procs", count(&|(_, n)| n.starts_with("codex"))),
                ("claude_procs", count(&|(_, n)| n == "claude.exe")),
            ]);
        }
        // Keep command lines out of the general process enumeration. Failure
        // reading a restricted herdr process leaves the other counts intact.
        let mut servers = 0;
        let read = rows(svc, "SELECT CommandLine FROM Win32_Process WHERE Name='herdr.exe'", until, |row| {
            let value = field(&row, "CommandLine").and_then(|v| BSTR::try_from(&v).ok()).ok_or("unavailable command line")?;
            servers += u64::from(value.to_string().to_ascii_lowercase().contains(" server"));
            Ok(())
        });
        if read.is_ok() {
            counts.push(("herdr_servers", servers));
        }
        Ok(counts)
    })
}

#[allow(unsafe_code)]
fn hung_windows() -> Option<u64> {
    // Get-Process uses the first visible, unowned top-level window per process.
    unsafe extern "system" fn visit(w: HWND, ctx: LPARAM) -> i32 {
        let seen = unsafe { &mut *(ctx as *mut HashMap<u32, bool>) };
        if unsafe { IsWindowVisible(w) } != 0 && unsafe { GetWindow(w, GW_OWNER) }.is_null() {
            let mut pid = 0;
            unsafe {
                GetWindowThreadProcessId(w, &mut pid);
            }
            seen.entry(pid).or_insert_with(|| unsafe { IsHungAppWindow(w) } != 0);
        }
        1
    }
    let mut seen = HashMap::<u32, bool>::new();
    (unsafe { EnumWindows(Some(visit), (&mut seen as *mut _) as LPARAM) } != 0).then(|| seen.values().filter(|h| **h).count() as u64)
}

#[allow(unsafe_code)]
fn tcp_rows(mut visit: impl FnMut(u32, u32)) -> Option<()> {
    use std::mem::size_of;
    for ipv6 in [false, true] {
        let read = |p: *mut u32, n: &mut u32| unsafe { if ipv6 { GetTcp6Table2(p.cast(), n, 0) } else { GetTcpTable2(p.cast(), n, 0) } };
        let mut bytes = 0;
        if read(std::ptr::null_mut(), &mut bytes) != 122 {
            return None;
        }
        let states = (0..3).find_map(|_| {
            if !(4..=32 * 1024 * 1024).contains(&bytes) {
                return None;
            }
            let mut storage = vec![0u32; (bytes as usize).div_ceil(4)];
            if read(storage.as_mut_ptr(), &mut bytes) != 0 {
                return None;
            }
            let n = *storage.first()? as usize;
            let words = if ipv6 { size_of::<MIB_TCP6ROW2>() } else { size_of::<MIB_TCPROW2>() } / 4;
            let offset = if ipv6 { std::mem::offset_of!(MIB_TCP6ROW2, State) } else { std::mem::offset_of!(MIB_TCPROW2, dwState) } / 4;
            let owner = if ipv6 { std::mem::offset_of!(MIB_TCP6ROW2, dwOwningPid) } else { std::mem::offset_of!(MIB_TCPROW2, dwOwningPid) } / 4;
            let rows = storage.get(1..1 + n.checked_mul(words)?)?;
            for row in rows.chunks_exact(words) {
                visit(row[offset], row[owner]);
            }
            Some(())
        });
        states?;
    }
    Some(())
}

fn tcp_counts() -> Option<Fields> {
    let mut counts = [0u64; 3];
    tcp_rows(|state, _| {
        if let Some(i) = [MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_TIME_WAIT, MIB_TCP_STATE_CLOSE_WAIT].iter().position(|s| *s == state as i32) {
            counts[i] += 1;
        }
    })?;
    Some(["established", "time_wait", "close_wait"].into_iter().zip(counts).collect())
}

#[allow(unsafe_code)]
pub fn report() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(124);
    });
    let mut failures = HashSet::new();
    println!("fleet_light_windows_health_v1");
    println!("KV host={}", gethostname::gethostname().to_string_lossy());
    println!("KV uptime_h={}", (unsafe { GetTickCount64() } as f64 / 3_600_000.).round_ties_even());
    if let Some(mem) = tune_windows_metrics::physical_memory() {
        println!("KV mem_free_gb={:.1}", (mem.available_bytes as f64 / 1073741824. * 10.).round_ties_even() / 10.);
    } else {
        failures.insert("memory");
    }
    let disk = std::env::var("SystemDrive").ok().filter(|s| s.len() == 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':').and_then(|s| {
        let root: Vec<_> = format!("{s}\\").encode_utf16().chain(Some(0)).collect();
        let mut free = 0;
        (unsafe { GetDiskFreeSpaceExW(root.as_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), &mut free) } != 0).then_some(free)
    });
    if let Some(free) = disk {
        println!("KV sysdrive_free_gb={}", (free as f64 / 1073741824.).round_ties_even());
    } else {
        failures.insert("disk");
    }
    if let Some(values) = tcp_counts() {
        for (key, value) in values {
            println!("KV {key}={value}");
        }
    } else {
        failures.insert("tcp");
    }
    if let Some(n) = hung_windows() {
        println!("KV hung_windows={n}");
    } else {
        failures.insert("windows");
    }
    // Publish fast measurements before a potentially stalled COM or event provider.
    let processes = process_counts().unwrap_or_default();
    for (key, source) in [("procs", "process"), ("herdr_servers", "herdr")] {
        if !processes.iter().any(|v| v.0 == key) {
            failures.insert(source);
        }
    }
    for (key, value) in processes {
        println!("KV {key}={value}");
    }
    for (key, n) in crate::logs_win::health_counts() {
        if let Some(n) = n {
            println!("KV {key}={n}");
        } else {
            failures.insert(key);
        }
    }
    let mut failures: Vec<_> = failures.into_iter().collect();
    failures.sort_unstable();
    for key in &failures {
        println!("unavailable {key}");
    }
    println!("KV collect_errors={}", failures.len());
}
