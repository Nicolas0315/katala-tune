//! 手動の軽量接続診断。宛先・SSID・通信本文・ログ・サービスは集めない。DBと設定を変更しない。
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::collect::{self, Runner, System};
use crate::db::now_ms;
use crate::nodes::Node;

const WIN: &[u8] = include_bytes!("../../../probes/win_network.ps1");
const TIMEOUT: Duration = Duration::from_secs(35);
static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 空ならこの機体だけ。明示した未知の ID と無効な機体は、実行前に拒否する。
pub fn select(nodes: &[Node], ids: &[String]) -> Result<Vec<Node>, String> {
    if ids.iter().any(|id| !nodes.iter().any(|n| &n.id == id)) {
        return Err("台帳に無い機体".into());
    }
    let selected: Vec<_> = nodes.iter().filter(|n| if ids.is_empty() { n.local } else { ids.contains(&n.id) }).cloned().collect();
    if selected.is_empty() {
        return Err("診断する機体を指定してください".into());
    }
    if let Some(refused) = selected.iter().find_map(Node::refusal) {
        return Err(refused);
    }
    if selected.iter().any(|n| n.get("connectivity") == Some(&Value::Bool(false))) {
        return Err("台帳で接続診断を止めている機体".into());
    }
    if selected.iter().any(|n| !n.is_mac() && !n.is_windows()) {
        return Err("接続診断は macOS / Windows に対応しています".into());
    }
    Ok(selected)
}

/// 1 アプリからは同時に走らせず、選んだ機体を順番に調べる。自動スキャンからは呼ばない。
pub async fn check(nodes: &[Node], active: bool) -> Result<Value, String> {
    let _guard = RUNNING.try_lock().map_err(|_| "接続診断が実行中です")?;
    let mut rows = Vec::new();
    for n in nodes {
        rows.push(check_one(&System, n, active).await);
    }
    Ok(json!({ "schema": "katala_network_fleet.v1", "nodes": rows }))
}

pub async fn check_one(runner: &dyn Runner, node: &Node, active: bool) -> Value {
    let at = now_ms();
    let started = Instant::now();
    if let Some(refused) = node.refusal() {
        return json!({ "node_id": node.id, "at": at, "ok": false, "skipped": true, "error": refused });
    }
    if node.get("connectivity") == Some(&Value::Bool(false)) || (!node.is_mac() && !node.is_windows()) {
        return json!({ "node_id": node.id, "at": at, "ok": false, "error": "disabled_or_unsupported" });
    }
    let embedded_windows = cfg!(windows) && node.local && node.is_windows();
    let local_helper = if embedded_windows {
        match std::env::current_exe() {
            Ok(exe) => Some(exe),
            Err(_) => return json!({"node_id":node.id,"at":at,"ok":false,"error":"native_worker_unavailable"}),
        }
    } else {
        node.local.then(crate::live::local_native_command)
    };
    let mut result = if let Some(helper) = &local_helper {
        let mut args = vec![if embedded_windows { "--local-windows-network" } else { "network-probe" }.into()];
        if active {
            args.push("--probe".into());
        }
        runner.run(&helper.to_string_lossy(), &args, None, TIMEOUT).await
    } else {
        let helper = if node.is_mac() { crate::live::NATIVE_REMOTE_MAC } else { crate::live::NATIVE_REMOTE };
        let suffix = if active { " --probe" } else { "" };
        let command = if node.is_windows() && collect::remote_shell(node) != collect::RemoteShell::Bash {
            // Both OpenSSH shells accept this fixed launcher without Git Bash.
            let script = format!(
                r"$p=Join-Path $env:USERPROFILE '.katala-tune\bin\tune-agent.exe'; if (!(Test-Path -LiteralPath $p -PathType Leaf)) {{ exit 127 }}; & $p network-probe{suffix}; exit $LASTEXITCODE"
            );
            let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
            format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}", crate::logs::base64(&utf16))
        } else {
            format!("exec {helper} network-probe{suffix}")
        };
        runner.run("ssh", &collect::node_ssh_args(node, &command), None, TIMEOUT).await
    };
    let unsupported =
        matches!(result.code, Some(2 | 126 | 127)) || (result.code.is_none() && local_helper.as_deref().is_some_and(crate::live::unavailable_native));
    let legacy = node.is_windows() && !embedded_windows && unsupported;
    if legacy {
        result = windows_legacy(runner, node, active, TIMEOUT.saturating_sub(started.elapsed())).await;
    }
    let data = (result.code == Some(0)).then(|| collect::last_json_line(&result.out).and_then(|v| sanitize(&v, node, active))).flatten();
    let error = if node.is_mac() && unsupported {
        Some("native_helper_update_required")
    } else if result.code != Some(0) {
        Some(collect::classify_failure(&result))
    } else if data.is_none() {
        Some("invalid_report")
    } else {
        None
    };
    // 生の stdout/stderr は宛先や OS のパスを含む可能性があるため返さない。
    let mut row = json!({ "node_id": node.id, "at": at, "ok": error.is_none(), "wall_s": started.elapsed().as_secs_f64(), "data": data, "error": error });
    if error.is_none() {
        row["implementation"] = json!(if legacy { "legacy_powershell" } else { "rust" });
    }
    row
}

// Compatibility during the Windows helper rollout. No retry follows an attempted active probe.
async fn windows_legacy(runner: &dyn Runner, node: &Node, active: bool, timeout: Duration) -> collect::RunResult {
    let script = String::from_utf8_lossy(WIN).trim_start_matches('\u{feff}').to_string();
    let text = format!("& {{ {script}\n }} {}", if active { "-Probe" } else { "" });
    // Windows sshd の既定シェル経由では長いコマンド行が切られる。
    // 固定の短い loader を呼び、埋め込み probe は ASCII の stdin で渡す。
    // Base64 は単一行なので LF を付け、EOF の転送を待たずに読み終える。
    // Runner の stdin 閉鎖と全体の TIMEOUT も維持する。
    let payload = format!("{}\n", crate::logs::base64(text.as_bytes()));
    let loader = "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))))";
    let utf16: Vec<u8> = loader.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = crate::logs::base64(&utf16);
    let command = format!("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}");
    if node.local {
        let args = ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded].iter().map(|s| s.to_string()).collect::<Vec<_>>();
        runner.run("powershell.exe", &args, Some(payload.as_bytes()), timeout).await
    } else {
        runner.run("ssh", &collect::node_ssh_args(node, &command), Some(payload.as_bytes()), timeout).await
    }
}

pub fn sanitize(v: &Value, node: &Node, active: bool) -> Option<Value> {
    let platform = if node.is_mac() { "darwin" } else { "win32" };
    if v["schema"] != "katala_network_check.v1" || v["platform"] != platform || v["active_probes"] != active {
        return None;
    }
    let mut out = json!({ "schema": "katala_network_check.v1", "platform": platform, "active_probes": active });
    for key in ["default_route_present", "ip_address_present", "dns_configured", "gateway_configured", "interface_up", "link_active"] {
        out[key] = v[key].as_bool().map_or(Value::Null, Value::Bool);
    }
    out["interfaces_up"] = v["interfaces_up"].as_u64().filter(|n| *n <= 10000).map_or(Value::Null, |n| json!(n));
    if active {
        for key in ["named", "fixed_ip"] {
            let r = &v["https"][key];
            let state = r["state"].as_str()?;
            if !["reachable", "dns_failed", "connect_failed", "timed_out", "tls_failed", "tls_certificate_failed", "tool_missing", "unavailable"]
                .contains(&state)
            {
                return None;
            }
            let mut item = json!({ "state": state });
            if state == "reachable" {
                let status = r["http_status"].as_u64().filter(|s| (100..=599).contains(s))?;
                item["http_status"] = json!(status);
                for timing in ["dns_ms", "connect_ms", "tls_ms", "first_byte_ms", "total_ms"] {
                    item["timings"][timing] =
                        r["timings"][timing].as_f64().filter(|n| n.is_finite() && (0.0..=60000.0).contains(n)).map_or(Value::Null, |n| json!(n));
                }
            }
            out["https"][key] = item;
        }
    }
    Some(out)
}

impl crate::engine::Engine {
    pub async fn network_check(&self, ids: &[String], active: bool) -> Result<Value, String> {
        let cfg = crate::nodes::load_config(self.config_path())?;
        check(&select(&cfg.nodes, ids)?, active).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::{RunFuture, RunResult};
    use std::sync::Mutex;

    struct Fake(Mutex<Vec<String>>, &'static str);
    impl Runner for Fake {
        fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, timeout: Duration) -> RunFuture<'a> {
            assert!(timeout <= TIMEOUT);
            let platform = self.1;
            if cmd == "powershell.exe" || args.iter().any(|a| a.contains("powershell.exe")) {
                assert!(input.is_some_and(|s| s.is_ascii() && s.len() > 6000 && s.ends_with(b"\n")));
            } else {
                assert!(input.is_none());
            }
            self.0.lock().unwrap().push(cmd.into());
            Box::pin(async move {
                RunResult { code: Some(0), err: "192.0.2.1 raw error".into(), out: json!({"schema":"katala_network_check.v1", "platform":platform,"active_probes":false,"ip_address_present":true,"private_ip":"192.0.2.1"}).to_string() }
            })
        }
    }
    fn node(os: &str, local: bool) -> Node {
        Node::from_value(
            &json!({"id":"test-node","alias":"test-alias","os":os,"shared":true,"network":false,"local_hostname":if local {"host"} else {"other"}}),
            "host",
        )
    }
    #[tokio::test]
    async fn all_local_and_remote_routes_work_with_shared_and_netsec_disabled() {
        for (os, platform) in [("macos", "darwin"), ("windows", "win32")] {
            let fake = Fake(Mutex::new(Vec::new()), platform);
            for local in [true, false] {
                let r = check_one(&fake, &node(os, local), false).await;
                assert_eq!(r["ok"], true);
                assert_eq!(r["data"]["ip_address_present"], true);
                assert!(!r.to_string().contains("192.0.2.1"));
            }
            let calls = fake.0.lock().unwrap();
            assert_eq!(calls.len(), 2);
            if cfg!(windows) && os == "windows" {
                assert_eq!(std::path::Path::new(&calls[0]), std::env::current_exe().unwrap());
            } else {
                assert!(calls[0].ends_with(&crate::helpers::exe("tune-agent")));
            }
            assert_eq!(calls[1], "ssh");
        }
    }
    #[tokio::test]
    async fn missing_helper_reports_upgrade_without_transferring_or_repeating_a_probe() {
        struct Transport {
            first_code: i32,
            first_stderr: &'static str,
            calls: Mutex<Vec<bool>>,
        }
        impl Runner for Transport {
            fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, timeout: Duration) -> RunFuture<'a> {
                assert_eq!(cmd, "ssh");
                assert!(timeout <= TIMEOUT);
                assert_eq!(args.last().unwrap(), "exec ~/.katala-tune/bin/tune-agent network-probe --probe");
                self.calls.lock().unwrap().push(input.is_some());
                let (code, err) = (self.first_code, self.first_stderr);
                Box::pin(async move {
                    let out = json!({"schema":"katala_network_check.v1","platform":"darwin","active_probes":true,"https":{"named":{"state":"timed_out"},"fixed_ip":{"state":"dns_failed"}}});
                    RunResult { code: Some(code), err: err.into(), out: out.to_string() }
                })
            }
        }
        for (code, stderr, expected, implementation) in [
            (0, "", vec![false], Some("rust")),
            (2, "", vec![false], None),
            (126, "", vec![false], None),
            (127, "", vec![false], None),
            (78, "unexpected error", vec![false], None),
            (255, "", vec![false], None),
        ] {
            let runner = Transport { first_code: code, first_stderr: stderr, calls: Mutex::default() };
            let result = check_one(&runner, &node("macos", false), true).await;
            assert_eq!(result["implementation"].as_str(), implementation);
            if code != 0 {
                assert!(result["data"].is_null());
            }
            if matches!(code, 2 | 126 | 127) {
                assert_eq!(result["error"], "native_helper_update_required");
            }
            assert_eq!(*runner.calls.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn windows_fallback_only_after_capability_refusal() {
        struct Legacy(Mutex<Vec<bool>>, i32, bool);
        impl Runner for Legacy {
            fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, timeout: Duration) -> RunFuture<'a> {
                assert_eq!(cmd, "ssh");
                assert!(timeout <= TIMEOUT);
                self.0.lock().unwrap().push(input.is_some());
                let command = args.last().unwrap();
                if self.2 || input.is_some() {
                    assert!(command.starts_with("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "));
                    assert!(command.bytes().all(|b| b.is_ascii_alphanumeric() || b" .-_=+/".contains(&b)));
                } else {
                    assert!(command.starts_with("exec ~/.katala-tune/bin/tune-agent.exe network-probe"));
                }
                let code = if let Some(payload) = input {
                    assert!(args.last().unwrap().contains("powershell.exe"));
                    assert!(payload.ends_with(b"\n"));
                    0
                } else {
                    self.1
                };
                Box::pin(async move {
                    RunResult { code:Some(code), err:"katala-win-network:unsupported".into(),
                    out:json!({"schema":"katala_network_check.v1","platform":"win32","active_probes":true,"https":{"named":{"state":"timed_out"},"fixed_ip":{"state":"timed_out"}}}).to_string() }
                })
            }
        }
        for (code, expected) in
            [(0, vec![false]), (1, vec![false]), (255, vec![false]), (2, vec![false, true]), (126, vec![false, true]), (127, vec![false, true])]
        {
            for shell in ["bash", "powershell", "cmd"] {
                let mut target = node("windows", false);
                target.raw["ssh_shell"] = json!(shell);
                let runner = Legacy(Mutex::default(), code, shell != "bash");
                let row = check_one(&runner, &target, true).await;
                assert_eq!(*runner.0.lock().unwrap(), expected);
                assert_eq!(
                    row["implementation"].as_str(),
                    match code {
                        0 => Some("rust"),
                        2 | 126 | 127 => Some("legacy_powershell"),
                        _ => None,
                    }
                );
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn embedded_windows_diagnosis_has_one_bounded_invocation_and_never_retries_an_active_error() {
        struct Local {
            active: bool,
            code: i32,
            calls: Mutex<usize>,
        }
        impl Runner for Local {
            fn run<'a>(&'a self, cmd: &'a str, args: &'a [String], input: Option<&'a [u8]>, budget: Duration) -> RunFuture<'a> {
                assert_eq!(std::path::Path::new(cmd), std::env::current_exe().unwrap());
                let mut expected = vec!["--local-windows-network"];
                if self.active {
                    expected.push("--probe");
                }
                assert_eq!(args, expected);
                assert!(input.is_none());
                assert_eq!(budget, TIMEOUT);
                *self.calls.lock().unwrap() += 1;
                Box::pin(async { RunResult { code: Some(self.code), out: String::new(), err: String::new() } })
            }
        }
        for active in [false, true] {
            for code in [1, 2, 126, 127] {
                let runner = Local { active, code, calls: Mutex::new(0) };
                let result = check_one(&runner, &node("windows", true), active).await;
                assert_eq!(result["ok"], false);
                assert_eq!(*runner.calls.lock().unwrap(), 1);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_or_nonexecutable_agent_needs_an_update() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kt-network-test-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir(&dir).unwrap();
        let helper = dir.join("helper with space");
        assert!(crate::live::unavailable_native(&helper));
        std::fs::write(&helper, b"example").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(crate::live::unavailable_native(&helper));
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!crate::live::unavailable_native(&helper));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn selection_defaults_to_local_and_rejects_unknown_and_disabled() {
        let nodes = vec![node("macos", true)];
        assert_eq!(select(&nodes, &[]).unwrap().len(), 1);
        assert!(select(&nodes, &["absent".into()]).is_err());
        let mut disabled = nodes[0].clone();
        disabled.raw["connectivity"] = json!(false);
        assert!(select(&[disabled], &[]).is_err());
        assert!(select(&[node("macos", false)], &[]).is_err());
    }
    #[test]
    fn active_results_are_whitelisted_and_incomplete_reports_fail_closed() {
        let n = node("windows", true);
        let mut v = json!({"schema":"katala_network_check.v1", "platform":"win32", "active_probes":true,"https":{"named":{"state":"reachable","http_status":403,"timings":{"total_ms":12.5},"body":"private"},"fixed_ip":{"state":"tls_failed","error":"secret"}}});
        let s = sanitize(&v, &n, true).unwrap();
        assert_eq!(s["https"]["named"]["timings"]["total_ms"], 12.5);
        assert!(!s.to_string().contains("private"));
        assert!(!s.to_string().contains("secret"));
        v["https"]["named"]["http_status"] = json!(0);
        assert!(sanitize(&v, &n, true).is_none());
        assert!(sanitize(&v, &n, false).is_none());
    }
}
