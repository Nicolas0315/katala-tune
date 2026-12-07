//! A malformed native report must never replace the machine's saved inventory.
use serde_json::Value;

pub fn valid_native_report(report: &Value, os: &str) -> bool {
    let sources: &[&str] = match os {
        "macos" => &["brew", "cask", "app", "mise", "uv", "cargo", "npm", "bin", "platform"],
        "windows" => &["winreg", "scoop", "choco", "mise", "uv", "cargo", "npm", "bin", "platform"],
        _ => return false,
    };
    let known = |v: &Value| v.as_str().is_some_and(|s| sources.contains(&s));
    report["schema"] == "katala_inventory.v1"
        && report["implementation"] == "rust"
        && report["os"] == os
        && report["items"].as_array().is_some_and(|items| {
            items.iter().all(|item| {
                known(&item["source"])
                    && item["name"].as_str().is_some_and(|s| !crate::js::trim(s).is_empty())
                    && item.get("version").is_some_and(|v| v.is_null() || v.is_string())
                    && item["explicit"].is_boolean()
            })
        })
        && report["errors"].as_array().is_some_and(|errors| errors.iter().all(Value::is_string))
        && report["failed_sources"].as_array().is_some_and(|failed| failed.iter().all(known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn malformed_native_items_and_failures_cannot_be_written_as_empty_inventory() {
        for os in ["macos", "windows"] {
            let source = if os == "macos" { "brew" } else { "winreg" };
            let good = json!({"schema":"katala_inventory.v1","os":os,"implementation":"rust","items":[{"source":source,"name":"example","version":null,"explicit":true}],"errors":["npm failed"],"failed_sources":["npm"]});
            assert!(valid_native_report(&good, os));
            for (key, value) in [
                ("items", json!([null])),
                ("items", json!([{"name":"example"}])),
                ("items", json!([{"source":source,"name":"  ","version":null,"explicit":true}])),
                ("failed_sources", json!([4])),
                ("failed_sources", json!(["unknown"])),
                ("errors", json!([false])),
                ("schema", Value::Null),
            ] {
                let mut bad = good.clone();
                bad[key] = value;
                assert!(!valid_native_report(&bad, os), "{key}: {bad}");
            }
            let mut empty = good;
            empty["items"] = json!([]);
            assert!(valid_native_report(&empty, os));
        }
    }
}
