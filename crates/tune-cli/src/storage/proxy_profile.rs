use serde_json::{Value, json};
use std::{fs, io::Read, path::Path};
use tune_core::db::sha256_hex;

const SCOPE: &str = "interactive background media proxy lab";
const RULE: &str = "select the lower first-frame p95 only when both paired comparisons agree";
const ORDER: [u64; 4] = [20, 5, 5, 20];
const JOBS: usize = 40;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

pub(super) struct ProxyProfile {
    pub workers: u64,
    profile_sha256: String,
    benchmark_sha256: String,
}

impl ProxyProfile {
    pub(super) fn receipt(&self) -> Value {
        json!({"workers":self.workers,"profile_sha256":self.profile_sha256,"benchmark_sha256":self.benchmark_sha256})
    }
}

fn read_input(path: &Path) -> Result<Vec<u8>, &'static str> {
    if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE_BYTES) {
        return Err("proxy profile and benchmark inputs must be regular JSON files up to 8 MiB each");
    }
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)).map_err(|_| "cannot read proxy profile or benchmark input")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("proxy profile or benchmark exceeds 8 MiB");
    }
    Ok(bytes)
}

fn is_sha256(value: &Value) -> bool {
    value.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn elapsed(value: &Value) -> Option<f64> {
    value.as_f64().filter(|ms| ms.is_finite() && *ms > 0.0)
}

fn foreground(trial: &Value) -> Option<(f64, usize)> {
    let mut samples = trial["foreground_samples_ms"].as_array()?.iter().map(elapsed).collect::<Option<Vec<_>>>()?;
    let count = samples.len();
    if count < 2 || trial["foreground_ms"]["count"].as_u64()? != count as u64 {
        return None;
    }
    samples.sort_unstable_by(f64::total_cmp);
    // Nearest-rank p95 uses the ceil(0.95 * count)-th sorted sample.
    let p95 = samples[count - count / 20 - 1];
    (Some(p95) == elapsed(&trial["foreground_ms"]["p95"])).then_some((p95, count))
}

fn selected_workers(entry: &Value, benchmark: &Value) -> Result<u64, &'static str> {
    let Some([a, b, c, d]) = benchmark["trials"].as_array().map(Vec::as_slice) else {
        return Err("proxy benchmark requires four paired trials");
    };
    let trials = [a, b, c, d];
    if !trials.iter().zip(ORDER).all(|(t, workers)| t["workers"].as_u64() == Some(workers)) {
        return Err("proxy benchmark worker order must be 20, 5, 5, 20");
    }
    let hashes = &a["output_sha256"];
    if !hashes.as_array().is_some_and(|values| values.len() == JOBS && values.iter().all(is_sha256)) || trials.iter().any(|t| &t["output_sha256"] != hashes) {
        return Err("proxy benchmark outputs differ across trials or contain invalid hashes");
    }
    let measurements = trials.map(foreground);
    let [Some(a), Some(b), Some(c), Some(d)] = measurements else {
        return Err("proxy benchmark foreground samples and p95 summaries disagree");
    };
    let measurements_match = |workers, pair: [(f64, usize); 2]| {
        let observed = &entry["observed"][workers];
        let p95 = observed["foreground_trial_p95_ms"].as_array().filter(|values| values.len() == 2);
        let count = observed["foreground_sample_counts"].as_array().filter(|values| values.len() == 2);
        p95.zip(count).is_some_and(|(p95, count)| {
            pair.into_iter().enumerate().all(|(i, (ms, samples))| p95[i].as_f64() == Some(ms) && count[i].as_u64() == Some(samples as u64))
        })
    };
    if !measurements_match("20", [a, d]) || !measurements_match("5", [b, c]) {
        return Err("proxy profile measurements do not match the benchmark");
    }
    let selected = if b.0 < a.0 && c.0 < d.0 {
        5
    } else if a.0 < b.0 && d.0 < c.0 {
        20
    } else {
        return Err("paired proxy trials do not select the same worker count");
    };
    if entry["interactive_workers"].as_u64() != Some(selected) {
        return Err("proxy profile worker count does not match the paired results");
    }
    Ok(selected)
}

pub(super) fn load(profile_path: &Path, benchmark_path: &Path) -> Result<ProxyProfile, &'static str> {
    let platform = match std::env::consts::OS {
        "macos" => "Darwin",
        "windows" => "Windows",
        _ => return Err("proxy profiles are supported on macOS and Windows"),
    };
    let profile_bytes = read_input(profile_path)?;
    let benchmark_bytes = read_input(benchmark_path)?;
    let benchmark_sha256 = sha256_hex(&benchmark_bytes);
    let profile: Value = serde_json::from_slice(&profile_bytes).map_err(|_| "invalid proxy profile JSON")?;
    let entry = &profile["platforms"][platform];
    if profile["scope"] != SCOPE || profile["rule"] != RULE {
        return Err("proxy profile scope or selection rule is unsupported");
    }
    if entry["bench_sha256"] != benchmark_sha256 {
        return Err("proxy benchmark SHA-256 does not match the profile for this OS");
    }
    let benchmark: Value = serde_json::from_slice(&benchmark_bytes).map_err(|_| "invalid proxy benchmark JSON")?;
    if benchmark["platform"] != platform {
        return Err("proxy benchmark platform must match this OS");
    }
    let sources = &profile["sources"];
    if profile["jobs_each"].as_u64() != Some(JOBS as u64)
        || benchmark["jobs_each"] != profile["jobs_each"]
        || &benchmark["sources"] != sources
        || !sources.as_object().is_some_and(|values| values.len() == 2 && values.values().all(is_sha256))
    {
        return Err("proxy profile and benchmark must describe the same 40-job workload and source hashes");
    }
    Ok(ProxyProfile { workers: selected_workers(entry, &benchmark)?, profile_sha256: sha256_hex(&profile_bytes), benchmark_sha256 })
}
