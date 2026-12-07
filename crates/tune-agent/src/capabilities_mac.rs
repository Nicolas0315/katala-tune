//! Firmware inventory is reduced on the observed Mac, before stdout or SSH.
use serde_json::{Value, json};
use std::process::{ExitCode, Stdio};
use std::time::Duration;
use tokio::{io::AsyncReadExt, process::Command};

const OUTPUT_LIMIT: usize = 64 * 1024;

async fn hardware(command: &mut Command, timeout: Duration) -> Option<Value> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).spawn().ok()?;
    // The timeout covers reading both the output and the process exit.
    tokio::time::timeout(timeout, async {
        let mut bytes = Vec::new();
        child.stdout.take()?.take((OUTPUT_LIMIT + 1) as u64).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > OUTPUT_LIMIT || !child.wait().await.ok()?.success() {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    })
    .await
    .ok()
    .flatten()
}

fn report(raw: Option<&Value>) -> Value {
    let mut report = json!({"schema":"katala_capabilities.v1","platform":"darwin","inventory_status":"error","inventory_reason":"error","secure_boot":{"state":"not_collected"}});
    if let Some(hardware) = raw.and_then(|v| v["SPHardwareDataType"][0].as_object()) {
        report["manufacturer"] = json!("Apple");
        for (from, to) in [("machine_model", "model"), ("boot_rom_version", "bios_version")] {
            report[to] =
                json!(hardware.get(from).and_then(Value::as_str).filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)));
        }
        report["inventory_status"] = json!("ok");
        report["inventory_reason"] = Value::Null;
    }
    report
}

pub fn main() -> ExitCode {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return ExitCode::FAILURE };
    let mut profiler = Command::new("/usr/sbin/system_profiler");
    profiler.args(["SPHardwareDataType", "-json"]);
    println!("{}", report(runtime.block_on(hardware(&mut profiler, Duration::from_secs(25))).as_ref()));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn truncated_or_late_output_is_discarded() {
        // Valid JSON followed by whitespace would parse successfully if overflow were ignored.
        let mut large = Command::new("/bin/sh");
        large.args(["-c", "printf '{}'; /bin/dd if=/dev/zero bs=65536 count=1 2>/dev/null | /usr/bin/tr '\\000' ' '"]);
        assert!(hardware(&mut large, Duration::from_secs(5)).await.is_none());
        let mut late = Command::new("/bin/sh");
        late.args(["-c", "printf '{}'; exec /bin/sleep 2"]);
        let start = std::time::Instant::now();
        assert!(hardware(&mut late, Duration::from_millis(100)).await.is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn only_two_hardware_fields_can_leave_the_agent() {
        let raw = json!({"SPHardwareDataType":[{"machine_model":"Model","boot_rom_version":"1.2","serial_number":"PRIVATE","platform_UUID":"PRIVATE","other":{"x":"PRIVATE"}}]});
        let result = report(Some(&raw));
        assert_eq!(
            result,
            json!({"schema":"katala_capabilities.v1","platform":"darwin","inventory_status":"ok","inventory_reason":null,"secure_boot":{"state":"not_collected"},"manufacturer":"Apple","model":"Model","bios_version":"1.2"})
        );
        let malformed = json!({"SPHardwareDataType":[{"machine_model":{"secret":"PRIVATE"},"boot_rom_version":"untrusted\nvalue"}]});
        let limited = report(Some(&malformed));
        assert!(limited["model"].is_null() && limited["bios_version"].is_null());
        assert_eq!(report(None)["inventory_status"], "error");
        assert_eq!(report(Some(&json!({"SPHardwareDataType":[]})))["inventory_status"], "error");
    }
}
