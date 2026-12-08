//! Single local process census for the detailed Windows report. Only selected
//! agent rows need creation time and working set. Command lines are never sent.
use super::{field, rows};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    sync::mpsc,
    time::{Duration, Instant},
};
use tune_windows_metrics::wmi::with_local_cim;
use windows::core::BSTR;

fn agent(name: &str) -> bool {
    matches!(
        name,
        "claude.exe"
            | "codex.exe"
            | "codex-code-mode-host.exe"
            | "herdr.exe"
            | "opencode.exe"
            | "cursor-agent.exe"
            | "agy.exe"
            | "grok.exe"
            | "ollama.exe"
            | "lms.exe"
            | "lm studio.exe"
            | "chatgpt.exe"
    )
}

fn servers(mut expected: HashSet<u32>, until: Instant) -> Option<u64> {
    if expected.is_empty() {
        return Some(0);
    }
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let count = with_local_cim(|svc| {
            let mut total = 0;
            rows(svc, "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='herdr.exe'", until, |row| {
                let pid = field(&row, "ProcessId").and_then(|v| u32::try_from(&v).ok()).ok_or("pid")?;
                if expected.remove(&pid) {
                    let line = field(&row, "CommandLine").and_then(|v| BSTR::try_from(&v).ok()).ok_or("unavailable command line")?;
                    total += u64::from(line.to_string().to_ascii_lowercase().contains(" server"));
                }
                Ok(())
            })?;
            expected.is_empty().then_some(total).ok_or("process exited")
        });
        let _ = tx.send(count);
    });
    rx.recv_timeout(until.saturating_duration_since(Instant::now())).ok()?.ok()
}

fn project(processes: Vec<tune_agent::FleetProcess>, until: Instant) -> Value {
    // .NET Framework ProcessInfo uses these fields from the same NT records,
    // including Idle and processes that cannot be opened for a CPU-time query.
    let totals = (!processes.is_empty()).then(|| {
        let threads: u64 = processes.iter().map(|p| u64::from(p.threads)).sum();
        let handles: u64 = processes.iter().map(|p| u64::from(p.handles)).sum();
        json!({"processes":processes.len(),"threads":threads,"handles":handles})
    });
    let cpu = super::cpu_rank::collect(&processes);
    let mut herdr = HashSet::new();
    let mut data = Vec::with_capacity(processes.len());
    let mut errors = 0u64;
    for p in processes {
        if p.image.is_empty() || p.image.contains(['/', '\\']) || p.image.chars().any(char::is_control) {
            errors += 1;
            data.push(vec![json!(p.pid), json!(p.parent), json!(p.session), Value::Null]);
            continue;
        }
        let name = p.image.to_ascii_lowercase();
        if name == "herdr.exe" {
            herdr.insert(p.pid);
        }
        let mut row = vec![json!(p.pid), json!(p.parent), json!(p.session), json!(p.image)];
        if agent(&name) {
            row.extend([json!(p.created), json!(p.working_set)]);
        }
        data.push(row);
    }
    let complete = errors == 0;
    let count = complete.then(|| servers(herdr, until)).flatten();
    json!({"schema":"fleet_light_windows_processes_v1","rows":data,"totals":totals,"cpu_ranking":cpu,"complete":complete,"herdr_servers":count,"errors":errors + u64::from(complete && count.is_none())})
}

pub(crate) fn report() {
    let until = Instant::now() + Duration::from_secs(8);
    let data = match tune_agent::fleet_process_snapshot() {
        Ok(processes) => project(processes, until),
        Err(_) => {
            json!({"schema":"fleet_light_windows_processes_v1","rows":null,"totals":null,"cpu_ranking":null,"complete":false,"herdr_servers":null,"errors":1})
        }
    };
    println!("{data}");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_agent_only_fields_preserve_idle_without_emitting_command_lines() {
        let row = |pid, name: &str| tune_agent::FleetProcess {
            pid,
            parent: 0,
            session: 1,
            image: name.to_string(),
            created: 12,
            cpu_ticks: None,
            threads: pid,
            handles: u32::MAX,
            working_set: 34,
        };
        let d = project(vec![row(0, "System Idle Process"), row(9, "CoDeX.exe"), row(7, r"C:\unexpected.exe")], Instant::now());
        assert_eq!(d["rows"], json!([[0, 0, 1, "System Idle Process"], [9, 0, 1, "CoDeX.exe", 12, 34], [7, 0, 1, null]]));
        assert!(d["herdr_servers"].is_null());
        assert_eq!(d["errors"], 1);
        assert_eq!(d["totals"], json!({"processes":3,"threads":16,"handles":3*u64::from(u32::MAX)}));
        assert!(project(Vec::new(), Instant::now()).get("totals").unwrap().is_null());
    }
}
