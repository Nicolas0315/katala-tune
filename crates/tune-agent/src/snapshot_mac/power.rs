//! Snapshot power metadata and optional macmon samples. Live GPU memory uses the same adapter schema.
use super::{py_round, run, sysctl, text};
use crate::sample_mac::{fill_gpu, macmon_path};
use serde_json::{Value, json};
use std::time::Duration;

fn settings(thermal: &str, config: &str, battery: &str) -> Value {
    let lower = thermal.to_ascii_lowercase();
    let limit = thermal.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "CPU_Speed_Limit").then(|| value.trim().parse::<u64>().ok()).flatten()
    });
    let mode = config.lines().find_map(|line| {
        let mut keys = line.split_whitespace();
        if !matches!(keys.next(), Some("powermode" | "lowpowermode")) {
            return None;
        }
        match keys.next() {
            Some("0") => Some(false),
            Some("1") => Some(true),
            _ => None,
        }
    });
    json!({"package_w":null,"package_source":null,"soc_w":null,"soc_source":null,
        "cpu_speed_limit":limit,"thermal_warning":(!thermal.is_empty()).then(|| lower.contains("thermal warning level") && !lower.contains("no thermal warning level")),
        "low_power_mode":mode,"on_battery":(!battery.is_empty()).then(|| battery.contains("Battery Power")),
        "availability":{"thermal":!thermal.is_empty(),"power_mode":!config.is_empty(),"battery":!battery.is_empty()},
        "source":{"thermal":"pmset -g therm","power_mode":"pmset -g","battery":"pmset -g batt"}})
}

async fn sample() -> (bool, Option<Value>) {
    let path = macmon_path();
    if !path.is_file() {
        return (false, None);
    }
    let output = run(path, &["pipe", "--samples", "1", "--interval", "1000", "--soc-info"], None, Duration::from_secs(5)).await;
    let mut last = None;
    for line in output.out.lines().filter(|s| !s.trim().is_empty()) {
        match serde_json::from_str::<Value>(line) {
            Ok(v) => last = Some(v),
            Err(_) => return (true, None),
        }
    }
    (true, last.filter(Value::is_object))
}

fn metrics(mut base: Value, installed: bool, data: Option<&Value>, apple: bool, at: i64) -> (Value, Value, Value) {
    let data = data.filter(|v| v.is_object());
    let positive = |key: &str| -> Option<f64> {
        let value = data?.get(key)?;
        let value = value.as_f64().or_else(|| value.as_str()?.parse().ok()).or_else(|| value.as_bool().map(|v| if v { 1.0 } else { 0.0 }))?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        py_round(value, 2).as_f64()
    };
    let clock = json!({"clusters_mhz":data.map(|_|json!({"e":positive("ecpu_freq_mhz"),"p":positive("pcpu_freq_mhz")})),
                      "source":data.map(|_|"macmon frequency residency sample")});
    let mut row = serde_json::Map::new();
    base["available"] = json!(data.is_some());
    if data.is_some() {
        for (key, field) in [("package_w", "cpu_power"), ("soc_w", "all_power"), ("ram_w", "ram_power")] {
            base[key] = json!(positive(field));
        }
        base["package_source"] = json!("macmon IOReport");
        base["soc_source"] = json!("macmon all_power (CPU+GPU+ANE)");
        base["platform_w"] = json!(positive("sys_power").filter(|v| *v != 0.0));
        base["platform_source"] = json!("macmon sys_power (SMC estimate)");
        row.insert(
            "gpu".into(),
            json!([{"name":"Apple GPU","power_w":positive("gpu_power"),"util":positive("gpu_scaled_ratio").map(|n|(n*100.0).min(100.0)),
            "clocks_graphics_mhz":positive("gpu_freq_mhz"),"source":"macmon IOReport"}]),
        );
    } else {
        // The historical snapshot records the name of a present but unreadable sensor, or null, here.
        base["source"] = json!(installed.then_some("macmon IOReport"));
    }
    fill_gpu(&mut row, apple, at);
    let mut gpus = row.remove("gpu").unwrap_or_default();
    if let Some(gpu) = gpus.get_mut(0) {
        gpu["memory_unit"] = json!("MiB");
        gpu["process_memory_reason"] = json!("per-process GPU allocations unavailable");
    }
    (base, clock, gpus)
}

pub(super) async fn read() -> (Value, Value, Value) {
    let (therm, cfg, batt, (installed, sensor)) =
        tokio::join!(text("/usr/bin/pmset", &["-g", "therm"]), text("/usr/bin/pmset", &["-g"]), text("/usr/bin/pmset", &["-g", "batt"]), sample());
    metrics(settings(&therm, &cfg, &batt), installed, sensor.as_ref(), sysctl::<i32>("hw.optional.arm64") == Some(1), tune_link::now_ms())
}
