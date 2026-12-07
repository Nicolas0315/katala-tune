//! Extract only the fields persisted by the usage ledger.
use chrono::{DateTime, Local, NaiveDateTime};
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::path::Path;

pub(crate) const TOK: [&str; 5] = ["in", "out", "cache_read", "cache_write", "reasoning"];
pub(crate) const GROUPS: [&str; 3] = ["claude_usage", "claude_tools", "claude_errors"];
pub(crate) type Events = IndexMap<(usize, String), Value>;

pub(crate) fn record(tool: &str, key: &str) -> Value {
    json!({"tool":tool,"file":key,"session_id":null,"parent_id":null,"cwd":null,"version":null,"origin":null,"model":null,
        "first_ts":null,"last_ts":null,"prompts":0,"assistant_msgs":0,"tool_calls":0,"tool_errors":0,"turn_errors":0,"hook_errors":0,"api_errors":0,
        "tokens":{"in":0,"out":0,"cache_read":0,"cache_write":0,"reasoning":0},"tokens_mode":"add","tool_counts":{},"tool_error_counts":{},"prs":[],"hours":{}})
}

fn text(v: &Value, max: usize) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
}
fn field(r: &mut Value, name: &str, input: &Value, first: bool) {
    if (!first || r[name].is_null())
        && let Some(s) = text(input, 512)
    {
        r[name] = s.into();
    }
}
fn location(r: &mut Value, v: &Value, home: &Path) {
    if let Some(s) = text(v, 4096) {
        let p = Path::new(s);
        let mut suffix = p.components();
        let in_home = home.components().all(|part| {
            suffix.next().is_some_and(|found| {
                found == part || cfg!(windows) && found.as_os_str().to_string_lossy().to_lowercase() == part.as_os_str().to_string_lossy().to_lowercase()
            })
        });
        let result = if !in_home {
            s.to_owned()
        } else if let Some(tail) = suffix.as_path().to_str().filter(|tail| !tail.is_empty()) {
            let prefix = s.strip_suffix(tail).unwrap_or("");
            let separator = prefix.chars().next_back().filter(|c| std::path::is_separator(*c)).unwrap_or(std::path::MAIN_SEPARATOR);
            format!("~{separator}{tail}")
        } else {
            "~".into()
        };
        r["cwd"] = result.into();
    }
}
fn millis(value: &Value) -> Option<i64> {
    let s = value.as_str()?;
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.timestamp_millis())
        .ok()
        .or_else(|| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok()?.and_local_timezone(Local).earliest().map(|d| d.timestamp_millis()))
}
fn timestamp(r: &mut Value, value: &Value) -> Option<String> {
    let t = millis(value)?;
    if t != 0 {
        r["first_ts"] = r["first_ts"].as_i64().map_or(t, |n| n.min(t)).into();
        r["last_ts"] = r["last_ts"].as_i64().map_or(t, |n| n.max(t)).into();
    }
    Some(t.div_euclid(3_600_000).to_string())
}
fn bump(v: &mut Value, n: u64) {
    *v = v.as_u64().unwrap_or(0).saturating_add(n).into();
}
fn bucket<'a>(r: &'a mut Value, h: &str) -> &'a mut Value {
    r["hours"].as_object_mut().unwrap().entry(h).or_insert_with(|| json!([0, 0, 0, 0, 0, 0, 0]))
}
fn hourly(r: &mut Value, h: &Option<String>, i: usize) {
    if let Some(h) = h {
        bump(&mut bucket(r, h)[i], 1);
    }
}
fn count(v: &Value) -> i64 {
    v.as_i64().filter(|n| *n >= 0).unwrap_or(0)
}
fn usage(r: &Value, id: &str, msg: &Value, h: &Option<String>) -> (Value, usize) {
    let u = &msg["usage"];
    let values = [
        &u["input_tokens"],
        &u["output_tokens"],
        &u["cache_read_input_tokens"],
        &u["cache_creation_input_tokens"],
        &u["output_tokens_details"]["thinking_tokens"],
        &u["cache_creation"]["ephemeral_1h_input_tokens"],
    ];
    let invalid = usize::from(values.iter().any(|v| !v.is_null() && v.as_i64().is_none_or(|n| n < 0)));
    let n = values.map(count);
    let model = text(&msg["model"], 128)
        .filter(|m| *m != "<synthetic>")
        .map(|m| {
            let mut name = m.to_owned();
            if u["speed"] == "fast" {
                name.push_str("@fast");
            }
            if u["inference_geo"] == "us" {
                name.push_str("@us");
            }
            name
        })
        .filter(|n| n.len() <= 128);
    (json!({"file":r["file"],"id":id,"usage":n[..5],"cw1h":n[5],"model":model,"hour":h.as_ref().and_then(|s|s.parse::<i64>().ok())}), invalid)
}
pub(crate) fn merge_usage(old: &Value, new: &mut Value) {
    for i in 0..5 {
        new["usage"][i] = count(&new["usage"][i]).max(count(&old["usage"][i])).into();
    }
    new["cw1h"] = count(&new["cw1h"]).max(count(&old["cw1h"])).into();
    new["hour"] = old["hour"].clone();
    if new["model"].is_null() {
        new["model"] = old["model"].clone();
    }
}

pub(crate) fn claude(r: &mut Value, d: &Value, home: &Path, events: &mut Events) -> usize {
    let mut invalid = 0;
    let h = timestamp(r, &d["timestamp"]);
    let hour = h.as_ref().and_then(|s| s.parse::<i64>().ok());
    field(r, "session_id", &d["sessionId"], true);
    if r["cwd"].is_null() {
        location(r, &d["cwd"], home);
    }
    field(r, "version", &d["version"], false);
    field(r, "origin", &d["entrypoint"], true);
    let msg = &d["message"];
    let content = &msg["content"];
    match d["type"].as_str() {
        Some("assistant") => {
            if d["isApiErrorMessage"] == true {
                bump(&mut r["api_errors"], 1);
            }
            if msg["model"] != "<synthetic>" {
                field(r, "model", &msg["model"], false);
            }
            if let Some(id) = text(&msg["id"], 256) {
                let (value, bad) = usage(r, id, msg, &h);
                events.insert((0, id.to_owned()), value);
                invalid += bad;
            } else {
                invalid += 1;
            }
            for b in content.as_array().into_iter().flatten().filter(|b| b["type"] == "tool_use") {
                let name = if b["name"].is_null() || b["name"] == "" { Some("?") } else { text(&b["name"], 128) };
                if let (Some(id), Some(name)) = (text(&b["id"], 256), name) {
                    events.entry((1, id.to_owned())).or_insert_with(|| json!({"file":r["file"],"id":id,"name":name,"hour":hour}));
                } else {
                    invalid += 1;
                }
            }
        }
        Some("user") => {
            if content.is_string() && d["isMeta"] != true {
                bump(&mut r["prompts"], 1);
                hourly(r, &h, 6);
            }
            for b in content.as_array().into_iter().flatten().filter(|b| b["type"] == "tool_result" && b["is_error"] == true) {
                if let Some(id) = text(&b["tool_use_id"], 256) {
                    events.entry((2, id.to_owned())).or_insert_with(|| json!({"file":r["file"],"id":id,"hour":hour}));
                } else {
                    invalid += 1;
                }
            }
        }
        Some("pr-link") => {
            if let Some(url) = text(&d["prUrl"], 2048)
                .and_then(|u| u.split(['?', '#']).next())
                .filter(|u| u.starts_with("https://") && u.contains("/pull/") && !u.contains('@'))
            {
                let prs = r["prs"].as_array_mut().unwrap();
                if !prs.iter().any(|v| v == url) {
                    prs.push(url.into());
                }
            }
        }
        _ => {
            if let Some(errors) = d["hookErrors"].as_array() {
                bump(&mut r["hook_errors"], errors.len() as u64);
            }
        }
    }
    invalid
}

pub(crate) fn codex(r: &mut Value, line: &[u8], home: &Path) -> Result<bool, ()> {
    let has = |needle: &[u8]| line.windows(needle.len()).any(|w| w == needle);
    let tool = has(br#""type":"function_call","#) || has(br#""type":"custom_tool_call","#);
    if !tool && ![b"\"token_count\"".as_slice(), b"\"session_meta\"", b"\"turn_context\"", b"\"task_started\"", b"\"task_complete\""].iter().any(|k| has(k)) {
        return Ok(false);
    }
    let parsed = serde_json::from_slice::<Value>(line);
    if tool {
        bump(&mut r["tool_calls"], 1);
        let d = parsed.unwrap_or(Value::Null);
        let h = millis(&d["timestamp"]).map(|ms| ms.div_euclid(3_600_000).to_string());
        bump(&mut r["tool_counts"][text(&d["payload"]["name"], 128).unwrap_or("?")], 1);
        hourly(r, &h, 5);
        return Ok(true);
    }
    let d = parsed.map_err(|_| ())?;
    let p = &d["payload"];
    let h = timestamp(r, &d["timestamp"]);
    if !p.is_object() {
        return Err(());
    }
    match (d["type"].as_str(), p["type"].as_str()) {
        (Some("session_meta"), _) => {
            field(r, "session_id", if p["id"].is_null() { &p["session_id"] } else { &p["id"] }, false);
            location(r, &p["cwd"], home);
            field(r, "version", &p["cli_version"], false);
            field(r, "origin", &p["originator"], false);
            field(r, "parent_id", &p["source"]["subagent"]["thread_spawn"]["parent_thread_id"], false);
        }
        (Some("turn_context"), _) => field(r, "model", &p["model"], false),
        (_, Some("task_started")) => {
            bump(&mut r["prompts"], 1);
            hourly(r, &h, 6);
        }
        (_, Some("task_complete")) if !p["error"].is_null() && p["error"] != false && p["error"] != "" => bump(&mut r["turn_errors"], 1),
        (_, Some("token_count")) => {
            if !p["info"].is_object() && !p["info"].is_null() {
                return Err(());
            }
            let t = &p["info"]["total_token_usage"];
            if t.as_object().is_some_and(|m| !m.is_empty()) {
                let cached = count(&t["cached_input_tokens"]);
                let nums = [
                    (count(&t["input_tokens"]) - cached).max(0),
                    count(&t["output_tokens"]),
                    cached,
                    count(&t["cache_write_input_tokens"]),
                    count(&t["reasoning_output_tokens"]),
                ];
                r["tokens_mode"] = "max".into();
                for (i, v) in nums.into_iter().enumerate() {
                    r["tokens"][TOK[i]] = v.into();
                    if let Some(h) = &h {
                        let b = bucket(r, h);
                        b[i] = count(&b[i]).max(v).into();
                    }
                }
            }
        }
        _ => {}
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn home_is_redacted_at_component_boundaries_and_suffix_spelling_is_preserved() {
        let (home, example, other) = if cfg!(windows) {
            (r"C:\FixtureRoot\Demo", r"C:\FixtureRoot\demo/Mixed", r"C:\FixtureRoot\Demo2\test")
        } else {
            ("/fixture-root/demo", "/fixture-root/demo/Mixed", "/fixture-root/demo2/test")
        };
        let mut row = record("claude", "claude:test.jsonl");
        for (raw, expected) in [(home, "~"), (example, "~/Mixed"), (other, other)] {
            location(&mut row, &raw.into(), Path::new(home));
            assert_eq!(row["cwd"], expected);
        }
    }
}
