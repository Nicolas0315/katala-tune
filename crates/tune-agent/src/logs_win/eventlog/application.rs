//! Application crash/hang groups for the detailed report. Render localized
//! messages only for the two IDs whose existing display uses the first line.
use super::{
    Windows, calendar_start, configure_provider_locale, enumerate, open_query,
    system_log::{Fields, Groups},
};
use regex::Regex;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{LazyLock, mpsc},
    time::{Duration, Instant},
};

fn crash_name(message: &str) -> Option<String> {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)Faulting application name: ").unwrap());
    static HANG: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)Application hang: ").unwrap());
    let first = message.split('\n').next()?.trim_end_matches('\r');
    let first = PREFIX.replace_all(first, "");
    let first = first.split(',').next()?;
    let first = first.rsplit("アプリケーション名: ").next()?;
    let name = HANG.replace_all(first, "");
    (name.len() <= 4096 && !name.chars().any(char::is_control)).then(|| name.into_owned())
}

enum Observation {
    Other(String, u16),
    Crash,
    Name(String),
    Unavailable,
    UnknownId,
    Complete,
}

fn read_events(tx: &mpsc::Sender<Observation>) -> Option<()> {
    let start = calendar_start(1)?.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let filter = format!("*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime >= '{start}']]]");
    let mut fields = Fields::new()?;
    let query = open_query("Application", &filter)?;
    let mut messages = Vec::new();
    // Keep the parent query alive while its crash event handles are rendered.
    // The metadata pass can report both totals before touching publishers.
    let complete = enumerate(&query, 2000, |event| {
        let Some((provider, id)) = fields.read(&event) else {
            return tx.send(Observation::UnknownId).ok();
        };
        if matches!(id, 1000 | 1002) {
            tx.send(Observation::Crash).ok()?;
            messages.push((provider, event));
        } else {
            tx.send(Observation::Other(provider, id)).ok()?;
        }
        Some(())
    });
    if complete.is_some() {
        tx.send(Observation::Complete).ok()?;
    }
    if messages.is_empty() {
        return Some(());
    }
    let mut reader = Windows::default();
    let ready = configure_provider_locale().is_some();
    for (provider, event) in messages {
        let name = ready.then(|| reader.message(&provider, &event)).flatten().as_deref().and_then(crash_name);
        tx.send(name.map_or(Observation::Unavailable, Observation::Name)).ok()?;
    }
    Some(())
}

pub(crate) fn report() {
    let deadline = Instant::now() + Duration::from_secs(8);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || read_events(&tx));
    let mut others = Groups::default();
    let mut names: Vec<(String, usize)> = Vec::new();
    let mut index = HashMap::new();
    let (mut crashes, mut other_count, mut errors, mut labels_finished) = (0usize, 0usize, 0usize, 0usize);
    let (mut known_ids, mut complete) = (true, false);
    while let Ok(row) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        match row {
            Observation::Other(provider, id) => {
                others.push(provider, id);
                other_count += 1;
            }
            Observation::Crash => crashes += 1,
            Observation::Name(name) => {
                labels_finished += 1;
                let idx = *index.entry(name.clone()).or_insert_with(|| {
                    names.push((name, 0));
                    names.len() - 1
                });
                names[idx].1 += 1;
            }
            Observation::UnknownId => {
                known_ids = false;
                errors += 1;
            }
            Observation::Unavailable => {
                labels_finished += 1;
                errors += 1;
            }
            Observation::Complete => complete = true,
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let known = complete && known_ids;
    println!(
        "{}",
        json!({
            "schema":"fleet_light_windows_application_log_v1",
            "crashes":{"rows":names,"count":known.then_some(crashes)},
            "other":{"rows":others.rows,"count":known.then_some(other_count)},
            "errors":errors + usize::from(!complete) + crashes - labels_finished,
        })
    );
}

#[cfg(test)]
mod tests {
    use super::crash_name;
    #[test]
    fn legacy_name_substitutions_retain_only_the_first_display_label() {
        for (message, want) in [
            ("FAULTING APPLICATION NAME: Demo.EXE, version 2\r\nprivate body", "Demo.EXE"),
            ("障害が発生しているアプリケーション名: アプリ.exe, バージョン 2", "アプリ.exe"),
            ("Application hang: widget.exe\r\nprivate fixture", "widget.exe"),
            ("untranslated label, trailing text", "untranslated label"),
            ("", ""),
        ] {
            assert_eq!(crash_name(message).as_deref(), Some(want));
        }
        assert!(crash_name("fixture\u{1b}[2J").is_none());
    }
}
