//! Shared contract for manual HTTPS checks; fixed destinations are contacted only on request.
mod https;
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

pub(super) async fn passive() -> Value {
    #[cfg(windows)]
    let mut report = crate::network_win::inspect().await;
    #[cfg(target_os = "macos")]
    let mut report = crate::network_mac::inspect().await;
    report["active_probes"] = json!(false);
    report
}

async fn inspect(active: bool) -> Value {
    let mut report = passive().await;
    if active {
        report["active_probes"] = json!(true);
        let named = https::probe("https://www.apple.com/").await;
        let fixed_ip = https::probe("https://1.1.1.1/cdn-cgi/trace").await;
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

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn passive_report_has_no_manual_request_or_https_results() {
        let report = super::inspect(false).await;
        assert_eq!(report["active_probes"], false);
        assert!(report.get("https").is_none());
    }
}
