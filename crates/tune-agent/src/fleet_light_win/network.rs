//! Local observations used by the detailed fleet report. No socket addresses,
//! DNS records, adapter addresses, or peer list enter the report.
use super::{field, rows, tcp_rows};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows::Win32::System::Wmi::{IWbemClassObject, IWbemServices};
use windows::core::BSTR;

const BUDGET: Duration = Duration::from_secs(8);

fn state_name(state: u32) -> String {
    let names = [
        "Unknown",
        "Closed",
        "Listen",
        "SynSent",
        "SynReceived",
        "Established",
        "FinWait1",
        "FinWait2",
        "CloseWait",
        "Closing",
        "LastAck",
        "TimeWait",
        "DeleteTCB",
    ];
    names.get(state as usize).map_or_else(|| state.to_string(), |s| s.to_string())
}

fn tcp() -> Option<Value> {
    let mut states = BTreeMap::<u32, u64>::new();
    let mut owners = BTreeMap::<u32, u64>::new();
    tcp_rows(|state, pid| {
        *states.entry(state).or_default() += 1;
        if state == 5 {
            *owners.entry(pid).or_default() += 1;
        }
    })?;
    let states: BTreeMap<_, _> = states.into_iter().map(|(s, n)| (state_name(s), n)).collect();
    let mut owners: Vec<_> = owners.into_iter().collect();
    owners.sort_unstable_by_key(|(pid, count)| (std::cmp::Reverse(*count), *pid));
    owners.truncate(12);
    Some(json!({"states":states,"owners":owners}))
}

fn string(row: &IWbemClassObject, key: &str) -> Option<String> {
    BSTR::try_from(&field(row, key)?).ok().map(|s| s.to_string())
}

fn number(row: &IWbemClassObject, key: &str) -> Option<u64> {
    string(row, key)?.parse().ok()
}

fn count(svc: &IWbemServices, query: &str, until: Instant) -> Option<u64> {
    let mut n = 0u64;
    rows(svc, query, until, |_| {
        n += 1;
        Ok(())
    })
    .ok()?;
    Some(n)
}

// The defaults of Get-NetAdapter cover visible interfaces, including virtual
// ones. Get-NetAdapterStatistics uses this same per-adapter CIM provider.
fn adapters(svc: &IWbemServices, until: Instant) -> Option<Value> {
    let mut up = Vec::new();
    let interfaces = rows(svc, "SELECT Name,TransmitLinkSpeed FROM MSFT_NetAdapter WHERE Hidden=FALSE AND InterfaceOperationalStatus=1", until, |row| {
        up.push((string(&row, "Name").ok_or("adapter name")?, number(&row, "TransmitLinkSpeed")));
        Ok(())
    });
    if interfaces.is_err() && up.is_empty() {
        return None;
    }
    let mut stats = BTreeMap::new();
    let result = rows(
        svc,
        "SELECT Name,ReceivedBytes,SentBytes,ReceivedPacketErrors,OutboundPacketErrors,ReceivedDiscardedPackets FROM MSFT_NetAdapterStatisticsSettingData",
        until,
        |row| {
            if let Some(name) = string(&row, "Name") {
                stats.insert(
                    name,
                    ["ReceivedBytes", "SentBytes", "ReceivedPacketErrors", "OutboundPacketErrors", "ReceivedDiscardedPackets"].map(|k| number(&row, k)),
                );
            }
            Ok(())
        },
    );
    let mut missing = usize::from(result.is_err()) + usize::from(interfaces.is_err());
    let adapters = up
        .into_iter()
        .map(|(name, speed)| {
            let values = stats.get(&name).copied().unwrap_or([None; 5]);
            if speed.is_none() || values.iter().any(Option::is_none) {
                missing += 1;
            }
            json!({"name":name,"speed":speed,"rx":values[0],"tx":values[1],"rx_err":values[2],"tx_err":values[3],"rx_disc":values[4]})
        })
        .collect::<Vec<_>>();
    Some(json!({"rows":adapters,"errors":missing}))
}

pub(crate) fn report() {
    // Emit feature identity before providers run. A partial native result must
    // never trigger the expensive compatibility collector a second time.
    println!("fleet_light_windows_network_v1");
    let until = Instant::now() + BUDGET;
    let (tx, rx) = mpsc::channel();
    // These providers are independent. A blocked TCP or DNS provider must not
    // consume the budget for the interfaces or discard already observed rows.
    for (key, query) in [("bound", "SELECT State FROM MSFT_NetTCPConnection WHERE State=100"), ("dns", "SELECT Type FROM MSFT_DNSClientCache")] {
        let sender = tx.clone();
        std::thread::spawn(move || {
            let n = tune_windows_metrics::wmi::with_standard_cim(|svc| Ok(count(svc, query, until))).ok().flatten();
            let _ = sender.send((key, json!(n)));
        });
    }
    let interfaces = tx.clone();
    std::thread::spawn(move || {
        let records = tune_windows_metrics::wmi::with_standard_cim(|svc| Ok(adapters(svc, until))).ok().flatten();
        let _ = interfaces.send(("adapters", json!(records)));
    });
    let sockets = tx.clone();
    std::thread::spawn(move || {
        let _ = sockets.send(("tcp", json!(tcp())));
    });
    std::thread::spawn(move || {
        let line = (|| {
            let path = std::env::var_os("PATH")?;
            let executable = std::env::split_paths(&path).filter(|p| p.is_absolute()).map(|p| p.join("tailscale.exe")).find(|p| p.is_file())?;
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
            let out = runtime.block_on(crate::network_probe::run(executable, &["status", "--self", "--peers=false"]));
            (out.status == Some(0)).then(|| out.text.lines().next().map(str::to_owned)).flatten()
        })();
        let _ = tx.send(("tailscale", json!(line)));
    });
    let mut result = json!({"tcp":null,"bound":null,"adapters":null,"dns":null,"tailscale":null});
    while let Ok((key, value)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        result[key] = value;
    }
    for line in render(&result) {
        println!("{line}");
    }
}

fn speed(bps: u64) -> String {
    for (scale, unit) in [(1_000_000_000_000, "Tbps"), (1_000_000_000, "Gbps"), (1_000_000, "Mbps"), (1000, "Kbps")] {
        if bps >= scale {
            return if bps.is_multiple_of(scale) { format!("{} {unit}", bps / scale) } else { format!("{:.1} {unit}", bps as f64 / scale as f64) };
        }
    }
    format!("{bps} bps")
}

fn render(data: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let mut errors = 0;
    let tcp = &data["tcp"];
    if let Some(states) = tcp["states"].as_object() {
        let mut counts: Vec<_> = states.iter().filter_map(|(s, n)| Some((s.as_str(), n.as_u64()?))).collect();
        match data["bound"].as_u64() {
            Some(n) if n > 0 => counts.push(("Bound", n)),
            None => {
                errors += 1;
                lines.push("Bound count unavailable".into());
            }
            _ => {}
        }
        counts.sort_by_key(|(s, n)| (std::cmp::Reverse(*n), *s));
        for (s, n) in counts {
            lines.push(format!("{n:5} {s}"));
        }
        let count = |s: &str| states.get(s).and_then(Value::as_u64).unwrap_or(0);
        lines.push(format!("KV established={} time_wait={} close_wait={}", count("Established"), count("TimeWait"), count("CloseWait")));
    } else {
        errors += 1;
        lines.push("TCP connections unavailable".into());
        if let Some(n) = data["bound"].as_u64().filter(|n| *n > 0) {
            lines.push(format!("{n:5} Bound"));
        }
    }
    lines.push("-- established by process:".into());
    if let Some(owners) = tcp["owners"].as_array() {
        for row in owners {
            lines.push(format!("KT_NETWORK_OWNER {} {}", row[1], row[0]));
        }
    }
    lines.push("-- adapters (up):".into());
    let adapters = &data["adapters"];
    if let Some(rows) = adapters["rows"].as_array() {
        errors += adapters["errors"].as_u64().unwrap_or(1);
        for row in rows {
            let missing = "unavailable";
            let gb = |k: &str| row[k].as_u64().map_or_else(|| missing.into(), |n| format!("{:.1}GB", n as f64 / (1u64 << 30) as f64));
            let counter = |k: &str| row[k].as_u64().map_or_else(|| missing.into(), |n| n.to_string());
            let rate = row["speed"].as_u64().map_or_else(|| missing.into(), speed);
            let name = row["name"].as_str().unwrap_or(missing).replace(['\r', '\n'], " ");
            lines.push(format!(
                "{name:<28} {rate:<10} rx={} tx={} rx_err={} tx_err={} rx_disc={}",
                gb("rx"),
                gb("tx"),
                counter("rx_err"),
                counter("tx_err"),
                counter("rx_disc")
            ));
        }
    } else {
        errors += 1;
        lines.push("Adapters unavailable".into());
    }
    lines.push("-- tailscale:".into());
    if let Some(s) = data["tailscale"].as_str() {
        lines.push(s.to_owned());
    } else {
        errors += 1;
        lines.push("unavailable".into());
    }
    let dns = data["dns"].as_u64().map_or_else(
        || {
            errors += 1;
            "unavailable".into()
        },
        |n| n.to_string(),
    );
    lines.push(format!("-- DNS cache entries: {dns}"));
    lines.push(format!("KT_NETWORK_ERRORS {errors}"));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_unobserved_from_empty_and_retains_known_sections() {
        let report = render(&json!({"tcp":{"states":{"Established":1},"owners":[[23,1]]},"bound":1,"adapters":null,"dns":0,"tailscale":null}));
        for line in ["    1 Bound", "KV established=1 time_wait=0 close_wait=0", "KT_NETWORK_OWNER 1 23", "-- DNS cache entries: 0", "KT_NETWORK_ERRORS 2"] {
            assert!(report.iter().any(|s| s == line));
        }
        let missing = render(&json!({}));
        assert!(!missing.iter().any(|s| s.starts_with("KV established=")));
        assert!(missing.iter().any(|s| s == "-- DNS cache entries: unavailable"));
        assert_eq!(speed(99_999), "100.0 Kbps");
        assert_eq!(speed(10_000_000_000), "10 Gbps");
    }
}
