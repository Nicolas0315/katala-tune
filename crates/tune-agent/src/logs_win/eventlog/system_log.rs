//! Bounded detailed System event groups. The caller sorts counts with the same
//! PowerShell runtime that renders the rest of its report.
use super::{Handle, calendar_start, visit, wide};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    mem::{size_of, size_of_val},
    ptr,
};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows_sys::Win32::System::EventLog::*;

const STORAGE: [&str; 7] = ["Microsoft-Windows-WHEA-Logger", "Microsoft-Windows-Kernel-Power", "disk", "Ntfs", "storahci", "stornvme", "volmgr"];

pub(super) struct Fields {
    context: Handle,
    buffer: Vec<EVT_VARIANT>,
}

#[allow(unsafe_code)]
impl Fields {
    pub(super) fn new() -> Option<Self> {
        let provider = wide("Event/System/Provider/@Name");
        let id = wide("Event/System/EventID");
        let paths = [provider.as_ptr(), id.as_ptr()];
        let context = unsafe { EvtCreateRenderContext(2, paths.as_ptr(), EvtRenderContextValues) };
        (context != 0).then(|| Self { context: Handle(context), buffer: vec![EVT_VARIANT::default(); 32] })
    }

    pub(super) fn read(&mut self, event: &Handle) -> Option<(String, u16)> {
        let (mut used, mut count) = (0, 0);
        loop {
            let bytes = self.buffer.len() * size_of::<EVT_VARIANT>();
            // Windows writes exactly two variant headers and their data into
            // this aligned, owned buffer. Retry once it tells us the size.
            if unsafe { EvtRender(self.context.0, event.0, EvtRenderEventValues, bytes as u32, self.buffer.as_mut_ptr().cast(), &mut used, &mut count) } != 0 {
                break;
            }
            if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || used as usize <= bytes || used > 65536 {
                return None;
            }
            self.buffer.resize((used as usize).div_ceil(size_of::<EVT_VARIANT>()), EVT_VARIANT::default());
        }
        if count != 2
            || used as usize > size_of_val(self.buffer.as_slice())
            || self.buffer[0].Type != EvtVarTypeString as u32
            || self.buffer[1].Type != EvtVarTypeUInt16 as u32
        {
            return None;
        }
        let origin = self.buffer.as_ptr() as usize;
        let name = unsafe { self.buffer[0].Anonymous.StringVal };
        let offset = (name as usize).checked_sub(origin)?;
        if offset < 2 * size_of::<EVT_VARIANT>() || offset >= used as usize || !offset.is_multiple_of(2) {
            return None;
        }
        // The string pointer is within the used portion of the live buffer.
        let chars = unsafe { std::slice::from_raw_parts(name, (used as usize - offset) / 2) };
        let end = chars.iter().position(|c| *c == 0)?;
        let provider = String::from_utf16(&chars[..end]).ok()?;
        if provider.is_empty() || provider.chars().any(char::is_control) {
            return None;
        }
        Some((provider, unsafe { self.buffer[1].Anonymous.UInt16Val }))
    }
}

#[derive(Default)]
pub(super) struct Groups {
    index: HashMap<(String, u16), usize>,
    pub(super) rows: Vec<(String, u16, usize)>,
}

impl Groups {
    pub(super) fn push(&mut self, provider: String, id: u16) {
        let idx = *self.index.entry((provider.clone(), id)).or_insert_with(|| {
            self.rows.push((provider, id, 0));
            self.rows.len() - 1
        });
        self.rows[idx].2 += 1;
    }
}

fn collect(days: u64, levels: &str, extra: &str, limit: usize, fields: &mut Fields) -> (Value, usize) {
    let mut groups = Groups::default();
    let (mut total, mut errors) = (0usize, 0usize);
    let completed = calendar_start(days).and_then(|start| {
        let utc = start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        // The seven-provider selector exceeds the simple XPath query limit.
        // Match the structured query accepted by Windows PowerShell.
        let filter = format!("<QueryList><Query Id='0' Path='System'><Select Path='System'>*[({levels}) and System/TimeCreated[@SystemTime &gt;= '{utc}']{extra}]</Select></Query></QueryList>");
        visit("System", &filter, limit, |event| {
            total += 1;
            if let Some((provider, id)) = fields.read(event) {
                groups.push(provider, id);
            } else {
                errors += 1;
            }
            Some(())
        })
    });
    (json!({"rows":groups.rows,"count":completed.map(|()| total)}), errors + usize::from(completed.is_none()))
}

#[allow(unsafe_code)]
fn storage(fields: &mut Fields) -> (Value, usize) {
    let mut providers = Vec::new();
    let mut errors = 0;
    for provider in STORAGE {
        // Existing Get-WinEvent records unavailable providers and still
        // queries the available ones. The names are fixed here.
        let handle = unsafe { EvtOpenPublisherMetadata(0, wide(provider).as_ptr(), ptr::null(), 0, 0) };
        if handle == 0 {
            errors += 1;
        } else {
            drop(Handle(handle));
            providers.push(format!("@Name='{}'", provider.to_ascii_lowercase()));
        }
    }
    if providers.is_empty() {
        return (missing(), errors);
    }
    let predicate = format!(" and System/Provider[{}]", providers.join(" or "));
    let (storage, failed) = collect(7, "System/Level=1 or System/Level=2 or System/Level=3", &predicate, 500, fields);
    (storage, errors + failed)
}

fn missing() -> Value {
    json!({"rows":[],"count":null})
}

pub(crate) fn report() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(8);
    let (send, recv) = mpsc::channel();
    for section in ["recent", "storage"] {
        let send = send.clone();
        std::thread::spawn(move || {
            // Open each context and enumerator on its own worker. A stalled
            // publisher lookup must not take a complete 24-hour result with it.
            let result = Fields::new().map_or_else(
                || (missing(), 1),
                |mut fields| {
                    if section == "recent" { collect(1, "System/Level=1 or System/Level=2", "", 2000, &mut fields) } else { storage(&mut fields) }
                },
            );
            let _ = send.send((section, result));
        });
    }
    drop(send);
    let mut errors = 2;
    let mut output = json!({"schema":"fleet_light_windows_system_log_v1","recent":missing(),"storage":missing()});
    while let Ok((section, (data, failed))) = recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        output[section] = data;
        errors = errors - 1 + failed;
    }
    output["errors"] = json!(errors);
    println!("{output}");
}

#[cfg(test)]
mod tests {
    use super::{Fields, Groups, visit};
    #[test]
    fn two_typed_fields_match_the_system_metadata_on_this_host() {
        let mut fields = Fields::new().expect("create event render context");
        visit("System", "*", 1, |event| {
            let (provider, id) = fields.read(event)?;
            let xml = super::super::Windows::xml(event).ok()?;
            let doc = roxmltree::Document::parse(&xml).ok()?;
            let system = doc.root_element().children().find(|n| n.has_tag_name("System"))?;
            let child = |name| system.children().find(|n| n.has_tag_name(name));
            let expected = child("EventID")?.text()?.parse::<u16>().ok()?;
            (id == expected && child("Provider")?.attribute("Name")? == provider).then_some(())
        })
        .expect("read projected System metadata");
    }

    #[test]
    fn counts_in_first_seen_order_before_the_reporting_runtime_sorts() {
        let mut groups = Groups::default();
        for (name, id) in [("Z", 10), ("A", 3), ("Z", 10), ("Z", 1)] {
            groups.push(name.to_owned(), id);
        }
        assert_eq!(groups.rows, vec![("Z".into(), 10, 2), ("A".into(), 3, 1), ("Z".into(), 1, 1)]);
    }
}
