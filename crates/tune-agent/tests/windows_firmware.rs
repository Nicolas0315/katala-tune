#![cfg(windows)]
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn native_firmware_matches_the_existing_provider_on_this_host() {
    let previous = include_str!("../../../test/fixtures/reference/win_capabilities.ps1").trim_start_matches('\u{feff}');
    let mut child = Command::new("powershell.exe")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "& ([scriptblock]::Create([Console]::In.ReadToEnd()))"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(previous.as_bytes()).unwrap();
    let old = child.wait_with_output().unwrap();
    let native = Command::new(env!("CARGO_BIN_EXE_tune-agent")).arg("capabilities-probe").output().unwrap();
    assert!(old.status.success() && native.status.success());
    let old: Value = serde_json::from_slice(&old.stdout).unwrap();
    let native: Value = serde_json::from_slice(&native.stdout).unwrap();
    // Identify which worker failed without printing host or firmware data.
    for (provider, result) in [("PowerShell reference", &old), ("native", &native)] {
        assert_eq!(result["lifecycle"], "completed", "{provider} lifecycle");
        assert_eq!(result["worker_exit_confirmed"], true, "{provider} exit");
        assert_eq!(result["pipes_completed"], true, "{provider} pipes");
    }
    let a = &old["report"];
    let b = &native["report"];
    for field in [
        "manufacturer",
        "model",
        "baseboard_manufacturer",
        "baseboard_product",
        "bios_version",
        "bios_date",
        "secure_boot",
        "inventory_status",
        "inventory_reason",
    ] {
        // Print only the field name on failure. Firmware identity and provider text stay local.
        assert!(a[field] == b[field], "firmware observation differs for {field}");
    }
    assert_eq!(b["implementation"], "rust");
    assert!(b.as_object().unwrap().keys().all(|k| matches!(
        k.as_str(),
        "schema"
            | "platform"
            | "implementation"
            | "manufacturer"
            | "model"
            | "baseboard_manufacturer"
            | "baseboard_product"
            | "bios_version"
            | "bios_date"
            | "secure_boot"
            | "inventory_status"
            | "inventory_reason"
    )));
}
