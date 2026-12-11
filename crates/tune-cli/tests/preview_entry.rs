use serde_json::Value;
use std::{ffi::OsStr, path::Path, process::Command};

fn paths(binary: &Path, data: Option<&OsStr>, cfg: Option<&OsStr>) -> Value {
    let mut cmd = Command::new(binary);
    cmd.arg("paths").env_remove("KATALA_TUNE_CONFIG").env_remove("KATALA_TUNE_DATA_DIR");
    if let Some(data) = data {
        cmd.env("KATALA_TUNE_DATA_DIR", data);
    }
    if let Some(cfg) = cfg {
        cmd.env("KATALA_TUNE_CONFIG", cfg);
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn preview_name_uses_the_gui_data_namespace_and_preserves_explicit_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let tune = Path::new(env!("CARGO_BIN_EXE_tune"));
    let preview = dir.path().join(tune_core::helpers::exe("tune-preview"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(tune, &preview).unwrap();
    #[cfg(windows)]
    std::fs::copy(tune, &preview).unwrap();
    let normal = paths(tune, None, None);
    let expected = Path::new(normal["data_dir"].as_str().unwrap()).join("gpui-preview");
    for empty in [None, Some(OsStr::new(""))] {
        let result = paths(&preview, empty, empty);
        assert_eq!(Path::new(result["data_dir"].as_str().unwrap()), expected);
        assert_eq!(result["config"], normal["config"]);
        assert_eq!(paths(tune, empty, empty), normal);
    }
    #[cfg(windows)]
    for spelling in ["TUNE-PREVIEW.EXE", "TuNe-PrEvIeW"] {
        let result = paths(&dir.path().join(spelling), None, None);
        assert_eq!(Path::new(result["data_dir"].as_str().unwrap()), expected, "{spelling}");
    }
    let isolated = dir.path().join("explicit data");
    let config = dir.path().join("explicit nodes.json");
    let overridden = paths(&preview, Some(isolated.as_os_str()), Some(config.as_os_str()));
    assert_eq!(Path::new(overridden["data_dir"].as_str().unwrap()), isolated);
    assert_eq!(Path::new(overridden["config"].as_str().unwrap()), config);
    assert_eq!(paths(tune, Some(isolated.as_os_str()), Some(config.as_os_str())), overridden);
}
