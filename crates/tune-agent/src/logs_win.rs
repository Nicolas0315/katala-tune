//! Incremental, read-only projections of the three Windows event channels and NeonMonitor.
use chrono::{Local, NaiveDateTime, TimeZone};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::SystemTime,
};
use tune_log_text::{normalized_message, redact};
#[cfg(windows)]
mod eventlog;

#[derive(Default)]
struct Event {
    id: u32,
    record: u64,
    stamp: i64,
    level: u8,
    provider: String,
    message: String,
    fields: HashMap<String, String>,
}
trait EventLog {
    fn query(&mut self, channel: &str, filter: &str, newest_first: bool, limit: usize) -> Result<Vec<Event>, &'static str>;
}
const FIRST_WINDOW: &str = "TimeCreated[timediff(@SystemTime) <= 259200000]";
const SECURITY_BATCH: usize = 300;
const WARN: &[&str] = &[
    "Microsoft-Windows-WHEA-Logger",
    "Display",
    "nvlddmkm",
    "disk",
    "Ntfs",
    "stornvme",
    "storahci",
    "Microsoft-Windows-Kernel-Power",
    "Microsoft-Windows-Resource-Exhaustion-Detector",
    "Microsoft-Windows-Kernel-Boot",
    "volmgr",
    "BugCheck",
];
fn include_system_event(event: &Event) -> bool {
    event.level != 3 || WARN.iter().any(|provider| event.provider.eq_ignore_ascii_case(provider))
}
fn after(record: i64) -> String {
    if record > 0 { format!("EventRecordID > {record}") } else { FIRST_WINDOW.to_string() }
}
fn system_events(log: &mut impl EventLog, system: bool, cursor: i64) -> Value {
    let (channel, levels) = if system { ("System", "(Level=1 or Level=2 or Level=3 or EventID=6006)") } else { ("Application", "(Level=1 or Level=2)") };
    let mut events = match log.query(channel, &format!("*[System[{levels} and {}]]", after(cursor)), true, 2000) {
        Ok(events) => events,
        Err(error) => return json!({"error":error}),
    };
    events.retain(|e| !system || include_system_event(e));
    events.sort_by_key(|e| e.record);
    let next = events.last().map(|e| (e.record as i128).max(cursor.into())).unwrap_or(cursor.into());
    let shutdown: Vec<_> = events.iter().filter(|e| e.id == 6006 && e.provider.eq_ignore_ascii_case("EventLog")).map(|e| e.stamp).collect();
    let mut grouped: Vec<Value> = Vec::new();
    let mut index = HashMap::new();
    for e in events {
        let stopping =
            e.provider.eq_ignore_ascii_case("Service Control Manager") && shutdown.iter().any(|t| *t >= e.stamp && *t < e.stamp.saturating_add(60_000));
        let msg = redact(&e.message);
        let key = (e.provider.to_lowercase(), e.id, stopping, normalized_message(&msg));
        if let Some(&i) = index.get(&key) {
            let row: &mut Value = &mut grouped[i];
            row["count"] = json!(row["count"].as_u64().unwrap_or(1) + 1);
            row["ts"] = json!(e.stamp);
            continue;
        }
        let level = if stopping {
            "info"
        } else {
            match e.level {
                1 => "critical",
                2 => "error",
                3 => "warn",
                _ => "info",
            }
        };
        index.insert(key, grouped.len());
        grouped.push(
            json!({"uid":e.record.to_string(),"ts":e.stamp,"level":level,"provider":redact(&e.provider),"event_id":e.id.to_string(),"message":msg,"count":1}),
        );
    }
    grouped.sort_by_key(|r| r["ts"].as_i64());
    let cut = grouped.len().saturating_sub(300);
    let dropped: u64 = grouped.drain(..cut).filter_map(|r| r["count"].as_u64()).sum();
    json!({"cursor":next.to_string(),"rows":grouped,"dropped":dropped})
}
fn security_events(log: &mut impl EventLog, saved: i64, stamp: i64) -> Value {
    let saved_cursor = if saved > 0 && stamp > 0 { format!("{saved}:{stamp}") } else { saved.to_string() };
    let denied = |err| if err == "no-permission" { json!({"note":err,"cursor":saved_cursor,"rows":[],"dropped":0}) } else { json!({"error":err}) };
    let anchor = |log: &mut dyn EventLog| -> Result<bool, &'static str> {
        Ok(log.query("Security", &format!("*[System[EventRecordID={saved}]]"), true, 1)?.first().is_some_and(|e| e.stamp == stamp))
    };
    let mut resume = saved > 0 && stamp > 0;
    loop {
        if resume {
            match anchor(log) {
                Ok(true) => {}
                Ok(false) => {
                    resume = false;
                    continue;
                }
                Err(e) => return denied(e),
            }
        }
        let query = format!(
            "*[System[{}] and (System[EventID=4625] or (System[EventID=4624] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='8' or Data[@Name='LogonType']='10']))]",
            after(if resume { saved } else { 0 })
        );
        let mut events = match log.query("Security", &query, false, SECURITY_BATCH + 1) {
            Ok(v) => v,
            Err(e) => return denied(e),
        };
        if resume {
            match anchor(log) {
                Ok(true) => {}
                Ok(false) => {
                    resume = false;
                    continue;
                }
                Err(e) => return denied(e),
            }
        }
        events.truncate(SECURITY_BATCH);
        let cursor = events.last().map(|e| format!("{}:{}", e.record, e.stamp)).unwrap_or_else(|| if resume { saved_cursor.clone() } else { "0".into() });
        let mut rows = Vec::new();
        for e in events {
            let field = |k: &str| e.fields.get(k).map(String::as_str).unwrap_or("");
            let user = field("TargetUserName");
            let addr = field("IpAddress").trim();
            let addr = if addr.is_empty() || addr == "-" {
                "local"
            } else if addr.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("::ffff:")) {
                &addr[7..]
            } else {
                addr
            };
            let ty = field("LogonType");
            let (level, message) = if e.id == 4624 {
                if user.ends_with('$') || user.eq_ignore_ascii_case("ANONYMOUS LOGON") || matches!(addr, "local" | "127.0.0.1" | "::1") {
                    continue;
                }
                ("info", format!("logon ok: type {ty}, account {user}, from {addr}, {}", field("AuthenticationPackageName")))
            } else {
                ("warn", format!("logon failed: type {ty}, account {user}, from {addr}, status {}/{}", field("Status"), field("SubStatus")))
            };
            rows.push(json!({"uid":format!("{}:{}",e.record,e.stamp),"ts":e.stamp,"level":level,"provider":redact(addr),"event_id":e.id.to_string(),"message":redact(&message)}));
        }
        return json!({"cursor":cursor,"rows":rows,"dropped":0});
    }
}
fn neon(dir: &Path, offset: i64) -> Value {
    let path = dir.join("guard.log");
    let installed = dir.is_dir();
    let empty = |n: i64| json!({"cursor":n.to_string(),"rows":[],"dropped":0,"meta":{"installed":installed}});
    let read = || -> std::io::Result<Value> {
        let mut file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut v = empty(offset);
                v["note"] = json!(if installed { "no-guard-log" } else { "not-found-for-account" });
                return Ok(v);
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let offset = if offset < 0 || offset as u64 > meta.len() { 0 } else { offset };
        file.seek(SeekFrom::Start(offset as u64))?;
        let mut buf = Vec::new();
        file.take(meta.len().saturating_sub(offset as u64).min(262144)).read_to_end(&mut buf)?;
        let Some(last) = buf.iter().rposition(|b| *b == b'\n') else { return Ok(empty(offset)) };
        let fallback = meta.modified()?.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        let mut position = offset;
        let mut rows = Vec::new();
        for line in buf[..=last].split_inclusive(|b| *b == b'\n') {
            let uid = position;
            position += line.len() as i64;
            let text = String::from_utf8_lossy(&line[..line.len() - 1]);
            let text = text.trim_end_matches('\r');
            if text.trim().is_empty() {
                continue;
            }
            let time = text
                .strip_prefix('[')
                .unwrap_or(text)
                .get(..19)
                .and_then(|s| {
                    let s = s.replace('/', "-").replace('T', " ");
                    let d = NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S").ok()?;
                    Local.from_local_datetime(&d).latest().map(|t| t.timestamp_millis())
                })
                .unwrap_or(fallback);
            let lower = text.to_lowercase();
            let level = if ["error", "fail", "exception", "失敗"].iter().any(|s| lower.contains(s)) {
                "error"
            } else if ["kill", "terminat", "強制終了"].iter().any(|s| lower.contains(s)) {
                "warn"
            } else {
                "info"
            };
            rows.push(json!({"uid":uid.to_string(),"ts":time,"level":level,"provider":"NeonMonitor","event_id":null,"message":redact(text)}));
        }
        Ok(json!({"cursor":position.to_string(),"rows":rows,"dropped":0,"meta":{"installed":installed}}))
    };
    read().unwrap_or_else(|_| json!({"error":"neon-read-failed"}))
}

#[cfg(windows)]
pub use eventlog::locale_worker;

#[cfg(windows)]
pub fn run(args: &[String]) -> std::process::ExitCode {
    let parse = |s: &str| s.parse::<i64>().ok().filter(|n| n.to_string() == s);
    let options = args.iter().skip(1).map(|s| parse(s)).collect::<Option<Vec<_>>>();
    let Some(options) = options else { return std::process::ExitCode::from(2) };
    // This deadline covers locale selection as well as blocking event
    // providers, filesystem reads and stdout when a controller disconnects.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(80));
        std::process::exit(124)
    });
    let mut log = eventlog::Windows::default();
    let data = match (args.first().map(String::as_str), options.as_slice()) {
        (Some("logs-events"), [sys, app, off]) if options.iter().all(|n| (-9007199254740991..=9007199254740991).contains(n)) => {
            let neon = std::env::var_os("APPDATA")
                .map(|v| neon(&Path::new(&v).join("NeonMonitor"), *off))
                .unwrap_or_else(|| json!({"error":"account-directory-unavailable"}));
            json!({"probe":"win_logs","implementation":"rust","sources":{"win_system":system_events(&mut log,true,*sys),"win_application":system_events(&mut log,false,*app),"neonmonitor":neon}})
        }
        (Some("logs-logons"), [record, stamp]) if *record >= 0 && *stamp >= 0 => {
            json!({"probe":"win_logons","implementation":"rust","sources":{"win_security":security_events(&mut log,*record,*stamp)}})
        }
        _ => return std::process::ExitCode::from(2),
    };
    let Ok(output) = serde_json::to_vec(&data) else { return std::process::ExitCode::FAILURE };
    use std::io::Write;
    if output.len() > 4 * 1024 * 1024 || std::io::stdout().lock().write_all(&output).is_err() {
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(windows)]
pub(crate) use eventlog::{application, boot_history, scm::read as scm_events, system_log};

#[cfg(windows)]
pub(crate) fn health_counts() -> impl Iterator<Item = (&'static str, Option<usize>)> {
    let errors = "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime)<=86400000]]]";
    let dirty = "*[System[(EventID=41 or EventID=6008) and TimeCreated[timediff(@SystemTime)<=604800000]]]";
    [
        ("dirty_boots_7d", "System", dirty, usize::MAX, false),
        ("sys_errors_24h", "System", errors, 2000, false),
        ("app_crashes_24h", "Application", errors, 2000, true),
    ]
    .into_iter()
    .map(|(key, channel, xpath, limit, crashes)| (key, eventlog::health_count(channel, xpath, limit, crashes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct Fixture(VecDeque<Result<Vec<Event>, &'static str>>);
    impl EventLog for Fixture {
        fn query(&mut self, _: &str, _: &str, _: bool, _: usize) -> Result<Vec<Event>, &'static str> {
            self.0.pop_front().expect("unexpected Event Log query")
        }
    }
    fn event(record: u64, stamp: i64, id: u32) -> Event {
        Event { record, stamp, id, level: 2, provider: "Display".into(), ..Default::default() }
    }
    #[test]
    fn system_replay_groups_sanitized_events_and_preserves_first_uid() {
        let a = Event { message: "device 12 password=private-fixture".into(), ..event(11, 1000, 41) };
        let b = Event { message: "device 14 password=other-fixture".into(), ..event(12, 1200, 41) };
        let hidden = Event { level: 3, provider: "Unselected".into(), ..event(13, 1234, 99) };
        let v = system_events(&mut Fixture([Ok(vec![hidden, b, a])].into()), true, 10);
        assert_eq!(v["cursor"], "12");
        assert_eq!(v["rows"].as_array().unwrap().len(), 1);
        assert_eq!(v["rows"][0]["uid"], "11");
        assert_eq!(v["rows"][0]["ts"], 1200);
        assert_eq!(v["rows"][0]["count"], 2);
        assert!(!v.to_string().contains("private-fixture"));
        assert!(!v.to_string().contains("other-fixture"));
    }
    #[test]
    fn suppressed_system_warnings_do_not_advance_the_last_retained_record() {
        let retained = Event { level: 3, provider: "display".into(), ..event(15, 100, 101) };
        let ignored = Event { level: 3, provider: "fixture-other-provider".into(), ..event(16, 101, 102) };
        assert!(include_system_event(&retained));
        assert!(!include_system_event(&ignored));
        let report = system_events(&mut Fixture([Ok(vec![ignored, retained])].into()), true, 14);
        assert_eq!(report["cursor"], "15");
        assert_eq!(report["rows"].as_array().unwrap().len(), 1);
        assert_eq!(report["rows"][0]["uid"], "15");
    }
    #[test]
    fn security_rechecks_anchor_after_read_and_keeps_cursor_on_permission_loss() {
        let v = security_events(&mut Fixture([Ok(vec![event(5, 50, 4624)]), Ok(vec![event(9, 90, 4625)]), Err("no-permission")].into()), 5, 50);
        assert_eq!(v["cursor"], "5:50");
        assert_eq!(v["rows"], json!([]));
        assert_eq!(v["note"], "no-permission");
        let filtered = Event { fields: HashMap::from([("IpAddress".into(), "::1".into())]), ..event(21, 210, 4624) };
        let mut log = Fixture([Ok(vec![event(5, 50, 4624)]), Ok(vec![event(9, 90, 4625)]), Ok(vec![event(5, 55, 4624)]), Ok(vec![filtered])].into());
        let v = security_events(&mut log, 5, 50);
        assert!(log.0.is_empty());
        assert_eq!(v["cursor"], "21:210");
        assert_eq!(v["rows"], json!([]));
    }
    #[test]
    fn neon_replays_complete_lines_and_recovers_after_truncation() {
        let dir = std::env::temp_dir().join(format!(
            "katala-neon-fixture-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos()
        ));
        assert_eq!(neon(&dir, 9)["note"], "not-found-for-account");
        fs::create_dir(&dir).unwrap();
        assert_eq!(neon(&dir, 9)["note"], "no-guard-log");
        fs::write(dir.join("guard.log"), "失敗 password=fixture-value\r\nunterminated").unwrap();
        let a = neon(&dir, 0);
        assert_eq!(a["rows"][0]["uid"], "0");
        assert_eq!(a["rows"][0]["level"], "error");
        assert!(!a.to_string().contains("fixture-value"));
        let offset = a["cursor"].as_str().unwrap().parse().unwrap();
        assert_eq!(neon(&dir, offset)["rows"], json!([]));
        fs::write(dir.join("guard.log"), "new\n").unwrap();
        let b = neon(&dir, offset);
        assert_eq!(b["rows"][0]["uid"], "0");
        assert_eq!(b["cursor"], "4");
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(windows, test))]
mod reference_tests {
    use super::*;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    fn oracle(name: &str, script: &str, setup: &str) -> Value {
        // Only the fixed Get-WinEvent override below can supply events. The
        // NeonMonitor input is absent in an isolated APPDATA fixture.
        let missing = std::env::temp_dir().join(format!("katala-absent-log-fixture-{}-{name}", std::process::id()));
        assert!(!missing.exists());
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", "& ([scriptblock]::Create([Console]::In.ReadToEnd()))"])
            .env("APPDATA", missing)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = format!("{setup}\n& {{\n{}\n}}", script.trim_start_matches('\u{feff}'));
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "fixture oracle failed");
        serde_json::from_slice(&output.stdout).expect("fixture oracle report")
    }
    #[test]
    fn both_retired_providers_and_native_sources_agree_for_fixed_events() {
        let clock = 1_800_000_000_000i64;
        let setup = r#"
function Get-WinEvent {
    param($LogName,$FilterXPath,$MaxEvents,[switch]$Oldest,$ErrorAction)
    if($LogName -eq 'System'){
        foreach($r in 12,11){[pscustomobject]@{Id=41;RecordId=$r;Level=2;ProviderName='Display';Message="device $r";TimeCreated=([DateTimeOffset]::FromUnixTimeMilliseconds(1800000000000+$r)).LocalDateTime}}
    } elseif ($LogName -eq 'Security'){
        $e=[pscustomobject]@{Id=4625;RecordId=22;TimeCreated=([DateTimeOffset]::FromUnixTimeMilliseconds(1800000000000)).LocalDateTime}
        $e|Add-Member ScriptMethod ToXml { '<Event><EventData><Data Name="LogonType">3</Data><Data Name="TargetUserName">fixture</Data><Data Name="IpAddress">::ffff:192.0.2.1</Data><Data Name="Status">a</Data><Data Name="SubStatus">b</Data></EventData></Event>' }
        return $e
    } elseif ($LogName -ne 'Application'){throw 'unrequested channel'}
}
"#;
        let old = oracle("events", include_str!("../../../test/fixtures/reference/win_logs.ps1"), setup);
        let input = vec![
            Event { record: 12, stamp: clock + 12, id: 41, level: 2, provider: "Display".into(), message: "device 12".into(), ..Default::default() },
            Event { record: 11, stamp: clock + 11, id: 41, level: 2, provider: "Display".into(), message: "device 11".into(), ..Default::default() },
        ];
        assert_eq!(system_events(&mut FixtureLog(vec![input]), true, 0), old["sources"]["win_system"]);
        assert_eq!(system_events(&mut FixtureLog(vec![vec![]]), false, 0), old["sources"]["win_application"]);
        let old = oracle("security", include_str!("../../../test/fixtures/reference/win_logons.ps1"), setup);
        let fields = [("LogonType", "3"), ("TargetUserName", "fixture"), ("IpAddress", "::ffff:192.0.2.1"), ("Status", "a"), ("SubStatus", "b")]
            .into_iter()
            .map(|(a, b)| (a.into(), b.into()))
            .collect();
        let e = Event { record: 22, stamp: clock, id: 4625, fields, ..Default::default() };
        assert_eq!(security_events(&mut FixtureLog(vec![vec![e]]), 0, 0), old["sources"]["win_security"]);
    }
    struct FixtureLog(Vec<Vec<Event>>);
    impl EventLog for FixtureLog {
        fn query(&mut self, _: &str, _: &str, _: bool, _: usize) -> Result<Vec<Event>, &'static str> {
            Ok(self.0.pop().unwrap())
        }
    }
}
