//! Event handles, localized messages and XML stay on the owning Windows thread.
use super::{Event, EventLog};
use std::{collections::HashMap, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError},
    Globalization::SetThreadUILanguage,
    System::{
        Console::{GetConsoleOutputCP, GetConsoleProcessList, SetConsoleOutputCP},
        EventLog::*,
    },
};

struct Handle(EVT_HANDLE);
impl Drop for Handle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
// Windows PowerShell selects its event provider language with SetThreadUILanguage(0)
// after configuring the log transport for UTF-8. Let Windows choose the language
// from the machine's installed resources using the same console filter.
#[allow(unsafe_code)]
pub fn locale_worker() -> std::process::ExitCode {
    use std::process::ExitCode;
    let mut attached = 0;
    // CREATE_NO_WINDOW gives this helper its own invisible console. A direct
    // invocation attached to an existing shell must leave that console alone.
    unsafe {
        let original = GetConsoleOutputCP();
        if original == 0 || GetConsoleProcessList(&mut attached, 1) != 1 || attached != std::process::id() || SetConsoleOutputCP(65001) == 0 {
            return ExitCode::FAILURE;
        }
        let locale = SetThreadUILanguage(0);
        if SetConsoleOutputCP(original) == 0 || locale == 0 {
            return ExitCode::FAILURE;
        }
        println!("{locale}");
    }
    ExitCode::SUCCESS
}

#[allow(unsafe_code)]
fn configure_provider_locale() -> Option<()> {
    use std::{os::windows::process::CommandExt, process::Command};
    // The SSH launcher may already have a UTF-8 console. Only thread-local
    // language selection is needed in that case.
    if unsafe { GetConsoleOutputCP() } == 65001 {
        return (unsafe { SetThreadUILanguage(0) } != 0).then_some(());
    }
    let output = Command::new(std::env::current_exe().ok()?).arg("logs-locale").creation_flags(0x0800_0000).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let locale: u16 = std::str::from_utf8(&output.stdout).ok()?.trim().parse().ok()?;
    (locale != 0 && unsafe { SetThreadUILanguage(locale) } != 0).then_some(())
}

fn terminated(buffer: &[u16], used: usize) -> Option<&[u16]> {
    let written = buffer.get(..used)?;
    let end = written.iter().position(|&unit| unit == 0)?;
    Some(&written[..end])
}

const MAX_UNITS: usize = 524288;
fn error(code: u32) -> &'static str {
    if code == ERROR_ACCESS_DENIED { "no-permission" } else { "event-log-read-failed" }
}
#[derive(Default)]
pub(super) struct Windows {
    locale_ready: bool,
    publishers: HashMap<String, Option<Handle>>,
}
#[allow(unsafe_code)]
impl Windows {
    fn xml(e: &Handle) -> Result<String, &'static str> {
        let (mut bytes, mut count) = (0, 0);
        // SAFETY: the first call sizes the UTF-16 buffer owned for the second call.
        unsafe {
            if EvtRender(0, e.0, EvtRenderEventXml, 0, ptr::null_mut(), &mut bytes, &mut count) != 0
                || GetLastError() != ERROR_INSUFFICIENT_BUFFER
                || bytes == 0
                || bytes as usize > MAX_UNITS * 2
            {
                return Err("event-log-render-failed");
            }
            let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
            if EvtRender(0, e.0, EvtRenderEventXml, bytes, buf.as_mut_ptr().cast(), &mut bytes, &mut count) == 0 {
                return Err("event-log-render-failed");
            }
            String::from_utf16(terminated(&buf, (bytes / 2) as usize).ok_or("event-log-render-failed")?).map_err(|_| "event-log-render-failed")
        }
    }
    fn publisher(&mut self, provider: &str) -> Option<&Handle> {
        self.publishers
            .entry(provider.to_owned())
            .or_insert_with(|| {
                let id = wide(provider);
                // SAFETY: id is NUL-terminated and EvtClose owns the returned handle.
                // EventLogReader requests locale zero so the provider can fall back
                // to an available message resource on the configured thread.
                let h = unsafe { EvtOpenPublisherMetadata(0, id.as_ptr(), ptr::null(), 0, 0) };
                (h != 0).then(|| Handle(h))
            })
            .as_ref()
    }
    fn message(&mut self, provider: &str, e: &Handle) -> Option<String> {
        let metadata = self.publisher(provider)?;
        let mut chars = 0;
        // SAFETY: the documented two-call pattern uses units of UTF-16 characters here.
        unsafe {
            if EvtFormatMessage(metadata.0, e.0, 0, 0, ptr::null(), EvtFormatMessageEvent, 0, ptr::null_mut(), &mut chars) != 0
                || GetLastError() != ERROR_INSUFFICIENT_BUFFER
                || chars == 0
                || chars as usize > MAX_UNITS
            {
                return None;
            }
            let mut buf = vec![0u16; chars as usize];
            if EvtFormatMessage(metadata.0, e.0, 0, 0, ptr::null(), EvtFormatMessageEvent, chars, buf.as_mut_ptr(), &mut chars) == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(terminated(&buf, chars as usize)?))
        }
    }
}
#[allow(unsafe_code)]
impl EventLog for Windows {
    fn query(&mut self, channel: &str, filter: &str, newest: bool, limit: usize) -> Result<Vec<Event>, &'static str> {
        if channel != "Security" && !self.locale_ready {
            configure_provider_locale().ok_or("event-log-render-failed")?;
            self.locale_ready = true;
        }
        let name = wide(channel);
        let xpath = wide(filter);
        // SAFETY: both strings live through the fixed local channel query.
        let result = unsafe {
            EvtQuery(0, name.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | if newest { EvtQueryReverseDirection } else { EvtQueryForwardDirection })
        };
        if result == 0 {
            return Err(error(unsafe { GetLastError() }));
        }
        let result = Handle(result);
        let mut out = Vec::new();
        while out.len() < limit {
            let mut handles = [0; 16];
            let mut count = 0;
            let wanted = (limit - out.len()).min(handles.len()) as u32;
            // SAFETY: wanted bounds the number of owned handles written to this buffer.
            if unsafe { EvtNext(result.0, wanted, handles.as_mut_ptr(), 5000, 0, &mut count) } == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(error(code));
            }
            if count == 0 || count > wanted {
                return Err("event-log-read-failed");
            }
            let batch = handles[..count as usize].iter().copied().map(Handle).collect::<Vec<_>>();
            for handle in batch {
                let xml = Self::xml(&handle)?;
                let doc = roxmltree::Document::parse(&xml).map_err(|_| "event-log-render-failed")?;
                let root = doc.root_element();
                let section = |field| root.children().find(|n| n.has_tag_name(field));
                let sys = section("System").ok_or("event-log-render-failed")?;
                let system = |field| sys.children().find(|n| n.has_tag_name(field));
                let numeric = |k| system(k).and_then(|n| n.text()).ok_or("event-log-render-failed");
                let stamp = system("TimeCreated")
                    .and_then(|n| n.attribute("SystemTime"))
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .ok_or("event-log-render-failed")?
                    .timestamp_millis();
                let provider = system("Provider").and_then(|n| n.attribute("Name")).ok_or("event-log-render-failed")?;
                let mut e = Event {
                    provider: provider.into(),
                    record: numeric("EventRecordID")?.parse().map_err(|_| "event-log-render-failed")?,
                    id: numeric("EventID")?.parse().map_err(|_| "event-log-render-failed")?,
                    level: numeric("Level")?.parse().map_err(|_| "event-log-render-failed")?,
                    stamp,
                    ..Default::default()
                };
                if channel == "Security" {
                    if let Some(data) = section("EventData") {
                        for n in data.children().filter(|n| n.has_tag_name("Data")) {
                            if let Some(key @ ("TargetUserName" | "IpAddress" | "LogonType" | "AuthenticationPackageName" | "Status" | "SubStatus")) =
                                n.attribute("Name")
                            {
                                e.fields.insert(key.into(), n.text().unwrap_or("").into());
                            }
                        }
                    }
                } else if channel != "System" || super::include_system_event(&e) {
                    // Discarded warnings still count toward the original 2,000-event
                    // query limit. They do not need localized publisher messages.
                    let msg = self.message(provider, &handle).filter(|m| !m.is_empty()).unwrap_or_else(|| {
                        let values: Vec<_> = section("EventData")
                            .or_else(|| section("UserData"))
                            .into_iter()
                            .flat_map(|n| n.descendants())
                            .filter(|n| n.is_element() && !n.children().any(|c| c.is_element()))
                            .map(|n| n.text().unwrap_or(""))
                            .collect();
                        format!("(no message) {}", values.join(" "))
                    });
                    e.message = tune_log_text::redact(&msg);
                }
                out.push(e);
            }
        }
        Ok(out)
    }
}

fn visit(channel: &str, xpath: &str, limit: usize, mut observe: impl FnMut(&Handle) -> Option<()>) -> Option<()> {
    enumerate(&open_query(channel, xpath)?, limit, |handle| observe(&handle))
}

#[allow(unsafe_code)]
fn open_query(channel: &str, xpath: &str) -> Option<Handle> {
    let query = unsafe { EvtQuery(0, wide(channel).as_ptr(), wide(xpath).as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) };
    (query != 0).then(|| Handle(query))
}

#[allow(unsafe_code)]
fn enumerate(query: &Handle, limit: usize, mut observe: impl FnMut(Handle) -> Option<()>) -> Option<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut visited = 0;
    while visited < limit && std::time::Instant::now() < deadline {
        let mut handles = [0; 32];
        let wanted = (limit - visited).min(handles.len()) as u32;
        let mut n = 0;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let timeout = remaining.as_millis().min(500) as u32;
        if unsafe { EvtNext(query.0, wanted, handles.as_mut_ptr(), timeout, 0, &mut n) } == 0 {
            match unsafe { GetLastError() } {
                // A wait slice expired. The same enumerator can still finish
                // (including a valid empty channel) within its overall budget.
                ERROR_TIMEOUT => continue,
                ERROR_NO_MORE_ITEMS => return Some(()),
                _ => return None,
            }
        }
        if n == 0 || n > wanted {
            return None;
        }
        let batch: Vec<_> = handles[..n as usize].iter().copied().map(Handle).collect();
        visited += batch.len();
        for handle in batch {
            observe(handle)?;
        }
    }
    (visited == limit).then_some(())
}

/// Health counters need event IDs only. Do not format messages or retain event bodies.
pub(super) fn health_count(channel: &str, xpath: &str, limit: usize, crashes_only: bool) -> Option<usize> {
    let mut total = 0;
    visit(channel, xpath, limit, |handle| {
        let matches = if crashes_only {
            let xml = Windows::xml(handle).ok()?;
            let doc = roxmltree::Document::parse(&xml).ok()?;
            let sys = doc.root_element().children().find(|x| x.has_tag_name("System"))?;
            let id = sys.children().find(|x| x.has_tag_name("EventID"))?.text()?;
            matches!(id, "1000" | "1002")
        } else {
            true
        };
        total += usize::from(matches);
        Some(())
    })?;
    Some(total)
}

fn boot_row(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let sys = doc.root_element().children().find(|n| n.has_tag_name("System"))?;
    let field = |key| sys.children().find(|n| n.has_tag_name(key));
    let time = chrono::DateTime::parse_from_rfc3339(field("TimeCreated")?.attribute("SystemTime")?).ok()?;
    let id = field("EventID")?.text()?;
    let provider = field("Provider")?.attribute("Name")?;
    if !matches!(id, "6005" | "6006" | "41" | "6008" | "1074") || provider.is_empty() || provider.chars().any(char::is_control) {
        return None;
    }
    Some(format!("{} id={id} provider={provider}", time.with_timezone(&chrono::Local).format("%m-%d %H:%M")))
}

// Get-WinEvent receives (Get-Date).AddDays(-7), a local calendar date. Windows
// chooses standard time in an autumn overlap and the pre-transition offset for
// the skipped spring hour when converting that wall time to UTC.
fn calendar_start(days: u64) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{Days, Local, TimeZone, Timelike};
    // FilterHashtable serializes StartTime to yyyy-MM-ddTHH:mm:ss.000Z.
    let target = Local::now().naive_local().checked_sub_days(Days::new(days))?.with_nanosecond(0)?;
    if let Some(stamp) = Local.from_local_datetime(&target).latest() {
        return Some(stamp.to_utc());
    }
    let previous = Local.from_local_datetime(&target.checked_sub_days(Days::new(1))?).latest()?;
    Some(previous.offset().from_local_datetime(&target).single()?.to_utc())
}

pub(crate) fn boot_history() {
    println!("fleet_light_windows_boot_v1");
    let mut errors = 0;
    if let Some(start) = calendar_start(7) {
        let utc = start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let filter = |ids: &str| format!("*[System[({ids}) and TimeCreated[@SystemTime >= '{utc}']]]");
        let all = filter("EventID=6005 or EventID=6006 or EventID=41 or EventID=6008 or EventID=1074");
        let read = visit("System", &all, 40, |handle| {
            if let Some(row) = Windows::xml(handle).ok().and_then(|xml| boot_row(&xml)) {
                println!("{row}");
            } else {
                errors += 1;
            }
            Some(())
        });
        errors += usize::from(read.is_none());
        if let Some(count) = health_count("System", &filter("EventID=41 or EventID=6008"), usize::MAX, false) {
            println!("KV dirty_boots_7d={count}");
        } else {
            errors += 1;
        }
    } else {
        errors = 2;
    }
    println!("KT_BOOT_ERRORS {errors}");
}

pub(crate) mod application;
pub(crate) mod scm;
pub(crate) mod system_log;

#[cfg(test)]
mod tests {
    use super::{boot_row, terminated};
    #[test]
    fn boot_projects_only_the_system_metadata() {
        let xml = r#"<Event><System><Provider Name="fixture"/><EventID>41</EventID><TimeCreated SystemTime="2026-02-15T12:01:02Z"/></System><EventData>private fixture</EventData></Event>"#;
        let row = boot_row(xml).unwrap();
        assert!(row.ends_with(" id=41 provider=fixture"));
        assert!(!row.contains("private"));
        assert!(boot_row(&xml.replace(">41<", ">999<")).is_none());
        assert!(boot_row(&xml.replace("fixture\"", "bad&#10;provider\"")).is_none());
    }
    #[test]
    fn decodes_one_windows_string_within_reported_units() {
        assert_eq!(terminated(&[65, 0, 0, 88], 3), Some([65].as_slice()));
        assert_eq!(terminated(&[65, 66, 0], 2), None);
        assert_eq!(terminated(&[65, 0], 3), None);
    }
}
