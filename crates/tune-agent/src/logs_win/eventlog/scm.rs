//! Enumerate the fixed SCM IDs first, then render up to four distinct display
//! examples per ID without transmitting other event messages.
use super::{Windows, calendar_start, configure_provider_locale, enumerate, open_query, system_log::Fields};
use crate::fleet_light_win::services::Observation;
use std::{collections::HashMap, sync::mpsc::Sender};

fn example(message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    let end = lower.find(" service").unwrap_or(message.len());
    let start = if lower[..end].starts_with("the ") { 4 } else { 0 };
    let label = &message[start..end];
    // Match the displayed example while keeping a single bounded output field.
    (label.len() <= 4096 && !label.chars().any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))).then(|| label.to_owned())
}

pub(crate) fn read(tx: &Sender<Observation>) -> Option<()> {
    let start = calendar_start(1)?.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let filter = format!(
        "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System/Provider[@Name='service control manager'] and System/TimeCreated[@SystemTime &gt;= '{start}'] and (System/EventID=7000 or System/EventID=7001 or System/EventID=7009 or System/EventID=7011 or System/EventID=7031 or System/EventID=7034)]</Select></Query></QueryList>"
    );
    let query = open_query("System", &filter)?;
    let mut fields = Fields::new()?;
    let mut selected = Vec::new();
    let complete = enumerate(&query, 300, |event| {
        if let Some((provider, id)) = fields.read(&event) {
            tx.send(Observation::Event(id)).ok()?;
            selected.push((provider, id, event));
        } else {
            tx.send(Observation::Error).ok()?;
        }
        Some(())
    });
    let mut reader = Windows::default();
    if selected.is_empty() {
        // A missing publisher can otherwise resemble an event-free day.
        reader.publisher("Service Control Manager")?;
    } else {
        let ready = configure_provider_locale().is_some();
        let mut seen: HashMap<u16, Vec<String>> = HashMap::new();
        for (provider, id, event) in selected {
            let names = seen.entry(id).or_default();
            if names.len() >= 4 {
                continue;
            }
            if let Some(label) = ready.then(|| reader.message(&provider, &event)).flatten().as_deref().and_then(example) {
                if !names.contains(&label) {
                    tx.send(Observation::Example(id, label.clone())).ok()?;
                    names.push(label);
                }
            } else {
                tx.send(Observation::Error).ok()?;
            }
        }
    }
    complete
}

#[cfg(test)]
mod tests {
    use super::example;
    #[test]
    fn display_examples_follow_the_existing_localized_message_rules() {
        assert_eq!(example("The Fixture Service stopped.").as_deref(), Some("Fixture"));
        assert_eq!(example("サービスが停止しました。").as_deref(), Some("サービスが停止しました。"));
        assert_eq!(example("not prefixed").as_deref(), Some("not prefixed"));
        assert!(example("bad\u{0000}").is_none());
    }
}
