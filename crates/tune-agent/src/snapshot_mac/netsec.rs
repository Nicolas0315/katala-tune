//! Passive socket and protection metadata, collected only for a ledger-enabled Mac.
use super::jobs;
use crate::probe::run;
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::LazyLock,
    time::{Duration, Instant, UNIX_EPOCH},
};

const PARTS: [&str; 5] = ["listen", "firewall", "gatekeeper", "xprotect", "launchd"];

pub(super) fn failed(reason: String) -> Value {
    let errors: serde_json::Map<_, _> = PARTS.iter().map(|key| ((*key).to_owned(), json!(reason))).collect();
    json!({"v":1,"listen":[],"outbound":[],"defense":{},"persist":[],"errors":errors})
}

static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^v?\d+(\.\d+)+([-+_][0-9A-Za-z.]+)?$").unwrap());
static XP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Version:\s*(\S+)(?:\s+Installed:\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}))?").unwrap());
static FW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"State = (\d)").unwrap());

fn name(pid: u32) -> Option<String> {
    let mut bytes = [0u8; 4096];
    // SAFETY: the buffer is writable for the advertised size, and its pointer never escapes.
    #[allow(unsafe_code)]
    let size = unsafe { libc::proc_pidpath(pid.try_into().ok()?, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
    if size <= 0 {
        return None;
    }
    let path = String::from_utf8_lossy(&bytes[..size as usize]);
    let mut parts = path.trim_end_matches('\0').split('/').filter(|s| !s.is_empty()).rev();
    let basename = parts.next()?;
    Some(if VERSION.is_match(basename) { parts.find(|p| *p != "versions" && !VERSION.is_match(p)).unwrap_or(basename) } else { basename }.to_owned())
}

fn endpoint(raw: &str, v4: bool) -> (&str, Option<u32>) {
    raw.rsplit_once(if v4 { ':' } else { '.' }).map_or((raw, None), |(a, p)| (a, p.parse().ok()))
}

fn connections(text: &str, lookup: impl Fn(u32) -> Option<String>) -> (Vec<Value>, Vec<Value>) {
    let mut proc = "?".to_owned();
    let mut pid = None;
    let mut listening = Vec::new();
    let mut established = Vec::new();
    let mut local_ports = HashSet::new();
    for line in text.lines().filter(|s| !s.is_empty() && !s.starts_with(',')) {
        let columns: Vec<_> = line.rsplitn(3, ',').collect();
        let head = columns.last().copied().unwrap_or_default();
        let state = columns.get(columns.len().wrapping_sub(2)).copied().unwrap_or_default();
        let kind = head.split_once(' ').filter(|(k, _)| matches!(*k, "tcp4" | "tcp6" | "tcp46" | "udp4" | "udp6" | "udp46"));
        let Some((kind, rest)) = kind else {
            let (label, number) = head.rsplit_once('.').unwrap_or(("", head));
            pid = number.parse::<u32>().ok();
            proc = pid.and_then(&lookup).unwrap_or_else(|| {
                if !label.is_empty() {
                    label
                } else if !head.is_empty() {
                    head
                } else {
                    "?"
                }
                .to_owned()
            });
            continue;
        };
        let (local, remote) = rest.split_once("<->").unwrap_or((rest, ""));
        let v4 = kind.ends_with('4');
        let (la, lp) = endpoint(local, v4);
        let (ra, rp) = endpoint(remote, v4);
        let tcp = kind.starts_with("tcp");
        if tcp && state == "Listen" || !tcp && matches!(remote, "*:*" | "*.*") {
            if let Some(port) = lp.filter(|n| *n > 0) {
                if tcp {
                    local_ports.insert(port);
                }
                if listening.len() < 600 {
                    listening.push(json!({"proto":if tcp{"tcp"}else{"udp"},"addr":la,"port":port,"pid":pid,"proc":proc}));
                }
            }
        } else if tcp
            && state == "Established"
            && let Some(port) = rp.filter(|n| *n > 0)
            && !ra.starts_with("127.")
            && !ra.starts_with("::ffff:127.")
            && !matches!(ra, "::1" | "localhost")
        {
            established.push((proc.clone(), ra, port, lp));
        }
    }
    let mut counts = BTreeMap::new();
    for (p, a, port, local) in established {
        if local.is_none_or(|l| !local_ports.contains(&l)) {
            *counts.entry((p, a, port)).or_insert(0u32) += 1;
        }
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|(a, n), (b, m)| m.cmp(n).then(a.cmp(b)));
    let outgoing = counts.into_iter().take(400).map(|((p, a, port), n)| json!({"proc":p,"addr":a,"port":port,"n":n})).collect();
    (listening, outgoing)
}

async fn checked(cmd: &str, args: &[&str], deadline: Instant, cap: u64) -> Result<String, String> {
    let budget = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or("skipped: time budget")?.min(Duration::from_secs(cap));
    let out = run(cmd, args, None, budget).await;
    if out.timed_out {
        return Err(format!("timeout {:.0}s", budget.as_secs_f64()));
    }
    if !out.started {
        return Err(out.err);
    }
    if !out.ok && out.out.is_empty() {
        return Err(format!("exit {}: {}", out.code.unwrap_or(-1), out.err.trim().chars().take(120).collect::<String>()));
    }
    Ok(out.out)
}

async fn part(key: &str, out: &mut Value, deadline: Instant) -> Result<(), String> {
    let defense = &mut out["defense"];
    match key {
        "listen" => {
            let raw = checked("/usr/bin/nettop", &["-L", "1", "-n", "-x", "-J", "state"], deadline, 8).await?;
            let (listeners, peers) = connections(&raw, name);
            out["listen"] = json!(listeners);
            out["outbound"] = json!(peers);
        }
        "firewall" => {
            let firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw";
            let raw = checked(firewall, &["--getglobalstate"], deadline, 5).await?;
            defense["firewall"] = json!(FW.captures(&raw).and_then(|m| m[1].parse::<u32>().ok()).or_else(|| if raw.contains("disabled") {
                Some(0)
            } else if raw.contains("enabled") {
                Some(1)
            } else {
                None
            }));
            let s = checked(firewall, &["--getstealthmode"], deadline, 5).await?;
            defense["stealth"] = json!(if s.contains(" is on") {
                Some(true)
            } else if s.contains(" is off") {
                Some(false)
            } else {
                None
            });
        }
        "gatekeeper" => {
            let s = checked("/usr/sbin/spctl", &["--status"], deadline, 5).await?;
            defense["gatekeeper"] = json!(if s.contains("assessments enabled") {
                Some(true)
            } else if s.contains("assessments disabled") {
                Some(false)
            } else {
                None
            });
        }
        "xprotect" => {
            let mut version = None;
            let mut at = None;
            if let Ok(raw) = checked("/usr/bin/xprotect", &["version"], deadline, 5).await
                && let Some(m) = XP.captures(&raw)
            {
                version = Some(m[1].to_owned());
                at = m.get(2).and_then(|x| chrono::DateTime::parse_from_str(x.as_str(), "%Y-%m-%d %H:%M:%S %z").ok()).map(|x| x.timestamp_millis());
            }
            if version.is_none() {
                for filename in [
                    "/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
                    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
                ] {
                    let path = Path::new(filename);
                    if let Some(v) = jobs::fields(path) {
                        version = v["CFBundleShortVersionString"].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
                        at = std::fs::metadata(path)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as i64);
                        break;
                    }
                }
            }
            defense["xprotect_version"] = json!(version.ok_or("XProtect の版が読めない")?);
            defense["xprotect_at"] = json!(at);
        }
        "launchd" => {
            let mut entries = Vec::new();
            for (dir, scope) in jobs::directories() {
                let files = match jobs::plists(&dir) {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.to_string()),
                };
                for path in files {
                    let fields = jobs::fields(&path).unwrap_or_default();
                    let (label, program) = jobs::label_and_program(&path, &fields);
                    entries.push(json!({"kind":"launchd","key":format!("{scope}:{label}"),"program":program}));
                    if entries.len() == 3000 {
                        break;
                    }
                }
                if entries.len() == 3000 {
                    break;
                }
            }
            out["persist"] = json!(entries);
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn thread_millis() -> Option<u64> {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: this call writes a single timespec to a valid pointer on the current thread.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    (rc == 0).then(|| t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000)
}

pub(super) async fn read(enabled: bool) -> Result<Option<Value>, String> {
    if !enabled {
        return Ok(None);
    }
    tokio::task::spawn_blocking(|| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        rt.block_on(async {
            let start = Instant::now();
            let cpu = thread_millis();
            let deadline = start + Duration::from_secs(15);
            let mut out = json!({"v":1,"listen":[],"outbound":[],"defense":{},"persist":[],"errors":{},"parts_ms":{}});
            for key in PARTS {
                let at = Instant::now();
                if at >= deadline {
                    out["errors"][key] = json!("skipped: time budget");
                    continue;
                }
                if let Err(error) = part(key, &mut out, deadline).await {
                    out["errors"][key] = json!(error.chars().take(200).collect::<String>());
                }
                out["parts_ms"][key] = json!(at.elapsed().as_millis() as u64);
            }
            out["elapsed_ms"] = json!(start.elapsed().as_millis() as u64);
            out["cpu_ms"] = json!(cpu.zip(thread_millis()).map(|(a, b)| b.saturating_sub(a)));
            Ok(Some(out))
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_failure_marks_each_mac_section_unobserved() {
        let report = failed("worker timed out".into());
        for part in ["listen", "firewall", "gatekeeper", "xprotect", "launchd"] {
            assert_eq!(report["errors"][part], "worker timed out");
        }
    }
    #[test]
    fn listeners_and_outbound_metadata_match_the_legacy_parser() {
        let source = "shared.15,,\ntcp4 *:8000<->*:*,Listen,\ntcp4 192.0.2.1:8000<->203.0.113.5:50000,Established,\ntcp4 192.0.2.1:50000<->198.51.100.99:443,Established,\ntcp4 192.0.2.1:50001<->198.51.100.99:443,Established,\ntcp6 ::1.50000<->::1.443,Established,\nudp6 *.55000<->*.*,,\nunknown.20,,\ntcp6 fe80::1%en0.55555<->2001:db8::c0de.80,Established,";
        let result=std::process::Command::new("/usr/bin/python3").args(["-c","import json,sys,runpy; m=runpy.run_path(sys.argv[1]); print(json.dumps(m['parse_nettop'](sys.argv[2],lambda pid: 'known' if pid==15 else None)))",
            concat!(env!("CARGO_MANIFEST_DIR"),"/../../test/fixtures/mac_probe.py"),source]).output().unwrap();
        assert!(result.status.success());
        assert_eq!(json!(connections(source, |pid| (pid == 15).then(|| "known".into()))), serde_json::from_slice::<Value>(&result.stdout).unwrap());
    }
}
