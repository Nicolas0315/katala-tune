use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub struct Options {
    pub config: PathBuf,
    pub data: PathBuf,
    pub selftest: bool,
    pub resident: bool,
    pub hidden: bool,
    pub open: Option<String>,
    pub live_id: Option<String>,
    pub gpu_reading: Option<String>,
    pub hello_peer: Option<String>,
    pub maintenance_id: Option<String>,
    pub network_peer: Option<String>,
    pub logs: bool,
    /// --selftest 用: 確認欄を出して「やめる」で終える（何も実行しない）
    pub confirm_demo: bool,
    /// 起動時に読む完了台帳（task-completion.v1）。画面へのドラッグでも読める
    pub review: Option<PathBuf>,
    /// Explicit fixture-only shutdown diagnostic; parent controls data/shutdown-check.
    pub shutdown_check: Option<String>,
}

/// Dispatch is closed before any installation IO or process data binding.
#[cfg(any(target_os = "windows", test))]
pub fn installed(arguments: &[OsString], resolve: impl FnOnce(&str) -> Result<Options, String>) -> Result<Option<Options>, String> {
    if !arguments.iter().any(|arg| arg == "--installed-startup") {
        return Ok(None);
    }
    if arguments.len() != 2 || arguments[0] != "--installed-startup" {
        return Err("--installed-startup requires only one profile digest".into());
    }
    let digest =
        arguments[1].to_str().filter(|value| tune_core::db::is_lower_hex(value, 64)).ok_or("--installed-startup requires a lower-case SHA-256 digest")?;
    resolve(digest).map(Some)
}

pub fn prepare(mut options: Options) -> Result<Options, String> {
    // Freeze paths before IPC/runtime threads. Every normal/diagnostic entry
    // shares these exact paths with Engine, OS integration and helper lookup.
    options.config = resolved(&options.config)?;
    options.data = resolved(&options.data)?;
    tune_core::helpers::bind_process_data_dir(&options.data)?;
    Ok(options)
}

/// Shared with Engine so activation and DB ownership resolve aliases identically.
pub(super) fn resolved(path: &Path) -> Result<PathBuf, String> {
    tune_core::data_ownership::resolve_path(path).map_err(|e| e.to_string())
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Option<Options>, String> {
    let values: Vec<_> = arguments.into_iter().collect();
    if values.len() == 1 && matches!(values[0].to_str(), Some("--help" | "-h")) {
        return Ok(None);
    }
    let (mut config, mut data, mut selftest) = (None, None, false);
    let (mut open, mut live_id, mut logs, mut confirm_demo) = (None, None, false, false);
    let mut gpu_reading = None;
    let (mut resident, mut hidden) = (false, false);
    let mut hello_peer = None;
    let mut network_peer = None;
    let mut review: Option<PathBuf> = None;
    let mut shutdown_check = None;
    let mut maintenance_id = None;
    let mut args = values.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--selftest") if !selftest => selftest = true,
            Some("--resident") if !resident => resident = true,
            Some("--hidden") if !hidden => hidden = true,
            Some("--shutdown-check") => {
                let mode = args
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|v| matches!(v.as_str(), "close" | "quit" | "native-quit"))
                    .ok_or("--shutdown-check requires close, quit or native-quit")?;
                if shutdown_check.replace(mode).is_some() {
                    return Err("duplicate option: --shutdown-check".into());
                }
            }
            Some("--logs") if !logs => logs = true,
            Some("--confirm-demo") if !confirm_demo => confirm_demo = true,
            Some("--open" | "--live" | "--gpu-reading" | "--link-hello" | "--maintenance-plan" | "--link-network") => {
                let name = arg.to_str().unwrap();
                let value = args
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or_else(|| format!("{name} requires a target"))?;
                let target = match name {
                    "--open" => &mut open,
                    "--gpu-reading" => &mut gpu_reading,
                    "--link-hello" => &mut hello_peer,
                    "--maintenance-plan" => &mut maintenance_id,
                    "--link-network" => &mut network_peer,
                    _ => &mut live_id,
                };
                if target.replace(value).is_some() {
                    return Err(format!("duplicate option: {name}"));
                }
            }
            Some("--review") => {
                let path = args.next().filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with('-')).ok_or("--review requires a path")?;
                if review.replace(PathBuf::from(path)).is_some() {
                    return Err("duplicate option: --review".into());
                }
            }
            Some("--config" | "--data") => {
                let name = arg.to_str().unwrap();
                let path = args.next().filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with('-')).ok_or_else(|| format!("{name} requires a path"))?;
                let target = if name == "--config" { &mut config } else { &mut data };
                if target.replace(PathBuf::from(path)).is_some() {
                    return Err(format!("duplicate option: {name}"));
                }
            }
            _ => return Err("unknown option; use --help".into()),
        }
    }
    if hidden && !resident {
        return Err("--hidden requires --resident".into());
    }
    if (resident || hidden) && (selftest || shutdown_check.is_some() || live_id.is_some() || gpu_reading.is_some() || logs || confirm_demo) {
        return Err("--resident/--hidden cannot be combined with diagnostics".into());
    }
    if open.as_deref().is_some_and(|s| s.len() > 256 || s.chars().any(char::is_control)) {
        return Err("--open must be at most 256 bytes without control characters".into());
    }
    if selftest && (config.is_none() || data.is_none()) {
        return Err("--selftest requires --config and --data".into());
    }
    if network_peer.as_deref().is_some_and(|s| !selftest || !tune_core::db::is_lower_hex(s, 64)) {
        return Err("--link-network requires --selftest and a full lowercase SHA-256 fingerprint".into());
    }
    if hello_peer.is_some() && !selftest {
        return Err("--link-hello requires --selftest".into());
    }
    if shutdown_check.is_some() && !selftest {
        return Err("--shutdown-check requires --selftest with explicit --config and --data".into());
    }
    if (maintenance_id.is_some() || live_id.is_some() || gpu_reading.is_some() || logs || confirm_demo) && !selftest {
        return Err("explicit diagnostics require --selftest".into());
    }
    Ok(Some(Options {
        config: config.unwrap_or_else(tune_core::nodes::user_config_path),
        // Preview data stays separate from the existing application by default.
        data: data.unwrap_or_else(|| tune_core::nodes::data_dir().join("gpui-preview")),
        selftest,
        resident,
        hidden,
        open,
        live_id,
        gpu_reading,
        hello_peer,
        maintenance_id,
        network_peer,
        logs,
        confirm_demo,
        review,
        shutdown_check,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_entry_is_closed_before_resolver_and_restores_three_modes() {
        let digest = "a".repeat(64);
        let mut calls = 0;
        for args in [
            vec!["--installed-startup"],
            vec!["--installed-startup", "../profile"],
            vec!["--installed-startup", &digest, "--selftest"],
            vec!["--config", "other", "--installed-startup", &digest],
            vec!["--installed-startup", &digest, "--notification-com-server"],
            vec!["--installed-startup", &digest, "-Embedding"],
        ] {
            assert!(
                installed(&args.into_iter().map(OsString::from).collect::<Vec<_>>(), |_| {
                    calls += 1;
                    parse([]).map(Option::unwrap)
                })
                .is_err()
            );
        }
        assert_eq!(calls, 0, "invalid entry must not reach filesystem, prepare, helper binding or Engine");
        for (resident, hidden) in [(false, false), (true, false), (true, true)] {
            let result = installed(&["--installed-startup".into(), digest.clone().into()], |token| {
                assert_eq!(token, digest);
                let mut options = parse(["--config", "exact-config", "--data", "exact-data"].map(OsString::from))?.unwrap();
                options.resident = resident;
                options.hidden = hidden;
                Ok(options)
            })
            .unwrap()
            .unwrap();
            assert_eq!((result.resident, result.hidden), (resident, hidden));
            assert_eq!(result.config, PathBuf::from("exact-config"));
            assert_eq!(result.data, PathBuf::from("exact-data"));
        }
        assert!(installed(&[], |_| panic!("ordinary launch must not resolve installation")).unwrap().is_none());
    }

    #[test]
    fn resolver_accepts_owned_absolute_and_canonical_paths_and_missing_tails() {
        let dir = std::env::temp_dir().join(format!("kt-startup-resolve-{}-{}", std::process::id(), tune_core::db::now_ms()));
        std::fs::create_dir(&dir).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let fixture = Fixture(dir);
        let canonical = fixture.0.canonicalize().unwrap();
        #[cfg(windows)]
        assert!(
            matches!(canonical.components().next(), Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_) | std::path::Prefix::VerbatimUNC(..)))
        );
        for path in [fixture.0.clone(), canonical.clone()] {
            assert_eq!(resolved(&path).unwrap(), canonical);
            assert_eq!(resolved(&path.join("missing/preview-data")).unwrap(), canonical.join("missing/preview-data"));
        }
        std::fs::write(canonical.join("file"), b"owned path error fixture").unwrap();
        assert_eq!(resolved(&canonical.join("file")).unwrap(), canonical.join("file"));
        // Windows reports a descendant of a regular file as missing rather than
        // Unix ENOTDIR; only Unix promises a real error for this fixture.
        #[cfg(unix)]
        assert!(resolved(&canonical.join("file/child")).is_err(), "real filesystem errors must still propagate");
    }

    #[test]
    fn resident_hidden_are_explicit_and_diagnostics_are_disjoint() {
        let ordinary = parse([]).unwrap().unwrap();
        assert!(!ordinary.resident && !ordinary.hidden);
        let hidden = parse(["--resident", "--hidden", "--open", "status"].map(OsString::from)).unwrap().unwrap();
        assert!(hidden.resident && hidden.hidden);
        assert_eq!(hidden.open.as_deref(), Some("status"));
        for args in [
            vec!["--hidden"],
            vec!["--resident", "--selftest"],
            vec!["--resident", "--shutdown-check", "close"],
            vec!["--resident", "--logs"],
            vec!["--resident", "--live", "fixture"],
            vec!["--gpu-reading", "fixture"],
            vec!["--resident", "--gpu-reading", "fixture"],
            vec!["--resident", "--confirm-demo"],
            vec!["--resident", "--resident"],
        ] {
            assert!(parse(args.into_iter().map(OsString::from)).is_err());
        }
        assert!(parse(["--open", &"x".repeat(257)].map(OsString::from)).is_err());
    }

    #[test]
    fn preview_and_selftest_modes_keep_all_explicit_options() {
        let options =
            parse(["--config", "ledger.json", "--data", "preview-data", "--open", "logs", "--selftest", "--live", "node", "--logs"].map(OsString::from))
                .unwrap()
                .unwrap();
        assert_eq!(options.config, PathBuf::from("ledger.json"));
        assert_eq!(options.data, PathBuf::from("preview-data"));
        assert_eq!(options.open.as_deref(), Some("logs"));
        assert_eq!(options.live_id.as_deref(), Some("node"));
        assert!(options.selftest && options.logs);
    }

    #[test]
    fn shutdown_diagnostic_requires_selftest_explicit_paths_and_known_mode() {
        for args in [
            vec!["--shutdown-check", "close"],
            vec!["--selftest", "--shutdown-check", "close"],
            vec!["--selftest", "--config", "fixture.json", "--shutdown-check", "close"],
            vec!["--selftest", "--config", "fixture.json", "--data", "fixture", "--shutdown-check", "unknown"],
        ] {
            assert!(parse(args.into_iter().map(OsString::from)).is_err());
        }
        for mode in ["close", "quit", "native-quit"] {
            let options =
                parse(["--selftest", "--config", "fixture.json", "--data", "fixture", "--shutdown-check", mode].map(OsString::from)).unwrap().unwrap();
            assert_eq!(options.shutdown_check.as_deref(), Some(mode));
        }
    }

    #[test]
    fn diagnostics_require_selftest_and_targets_cannot_be_duplicated() {
        for args in [vec!["--logs"], vec!["--live", "node"], vec!["--open"], vec!["--open", "logs", "--open", "node"]] {
            assert!(parse(args.into_iter().map(OsString::from)).is_err());
        }
        let options = parse([]).unwrap().unwrap();
        assert_eq!(options.data, tune_core::nodes::data_dir().join("gpui-preview"));
    }
}
