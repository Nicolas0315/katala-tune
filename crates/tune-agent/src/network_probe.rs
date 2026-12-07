//! Shared contract for manual HTTPS checks; fixed destinations are contacted only on request.
use serde_json::{Value, json};
use std::process::{ExitCode, Stdio};
use std::time::Duration;
use tokio::process::Command;

#[derive(Default)]
pub(super) struct Output {
    pub(super) status: Option<i32>,
    pub(super) text: String,
}

pub(super) async fn run(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Output {
    let mut command = Command::new(program);
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_secs(5), command.output()).await;
    match result {
        Ok(Ok(output)) => Output { status: output.status.code(), text: String::from_utf8_lossy(&output.stdout).into_owned() },
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => Output { status: Some(-2), ..Default::default() },
        Err(_) => Output { status: Some(28), ..Default::default() },
        _ => Output::default(),
    }
}

pub(super) fn https_result(output: Output) -> Value {
    let mut fields = output.text.split_whitespace();
    let status = fields.next().and_then(|s| s.parse::<u16>().ok()).filter(|n| (100..=599).contains(n));
    if let (Some(0), Some(status)) = (output.status, status) {
        let mut timings = serde_json::Map::new();
        for (key, field) in ["dns_ms", "connect_ms", "tls_ms", "first_byte_ms", "total_ms"].into_iter().zip(fields) {
            if let Some(ms) = field.parse::<f64>().ok().map(|n| n * 1000.).filter(|n| (0.0..=60000.0).contains(n)) {
                timings.insert(key.into(), json!((ms * 1000.).round_ties_even() / 1000.));
            }
        }
        json!({"state":"reachable","http_status":status,"timings":timings})
    } else {
        json!({"state": match output.status {
            Some(-2) => "tool_missing",Some(6)=>"dns_failed",Some(7)=>"connect_failed",Some(28)=>"timed_out",
            Some(35)=>"tls_failed",Some(60)=>"tls_certificate_failed",_=>"unavailable",
        }})
    }
}

async fn https(url: &str) -> Value {
    #[cfg(windows)]
    let Some(curl) = crate::network_win::system_curl() else { return json!({"state":"tool_missing"}) };
    #[cfg(target_os = "macos")]
    let curl = "/usr/bin/curl";
    https_result(
        run(
            curl,
            &[
                "-q",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--connect-timeout",
                "2",
                "--max-time",
                "4",
                "--silent",
                "--output",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
                "--write-out",
                "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}",
                url,
            ],
        )
        .await,
    )
}

pub(super) async fn inspect(active: bool) -> Value {
    #[cfg(windows)]
    let mut report = crate::network_win::inspect().await;
    #[cfg(target_os = "macos")]
    let mut report = crate::network_mac::inspect().await;
    report["active_probes"] = json!(active);
    if active {
        let named = https("https://www.apple.com/").await;
        let fixed_ip = https("https://1.1.1.1/cdn-cgi/trace").await;
        report["https"] = json!({"named":named,"fixed_ip":fixed_ip});
    }
    report
}

pub fn main(args: &[String]) -> ExitCode {
    if args == ["--supported"] {
        return ExitCode::SUCCESS;
    }
    if !args.iter().all(|a| a == "--probe") {
        return ExitCode::from(2);
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return ExitCode::FAILURE };
    println!("{}", rt.block_on(inspect(!args.is_empty())));
    ExitCode::SUCCESS
}
