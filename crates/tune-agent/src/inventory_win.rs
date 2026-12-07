//! Read the same per-user installation locations as the Windows inventory probe.
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};
use winreg::{RegKey, enums::*, types::FromRegValue};

fn item(source: &str, name: &str, version: Option<String>) -> Value {
    json!({"source":source,"name":name,"version":version,"explicit":true})
}

fn root(var: &str, tail: &str) -> io::Result<PathBuf> {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(|p| PathBuf::from(p).join(tail)).ok_or_else(|| io::Error::new(ErrorKind::NotFound, var.to_owned()))
}

fn entries(dir: &Path) -> io::Result<Vec<fs::DirEntry>> {
    match fs::read_dir(dir) {
        Ok(iter) => iter.collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}

fn dirs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = vec![];
    for entry in entries(dir)? {
        if !entry.file_name().to_string_lossy().starts_with('.') && fs::metadata(entry.path())?.is_dir() {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn name(path: &Path) -> &str {
    path.file_name().and_then(OsStr::to_str).unwrap_or_default()
}

fn text(path: &Path) -> io::Result<Option<String>> {
    match fs::read(path) {
        Ok(bytes) => {
            let value = if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
                let (units, tail) = bytes.as_chunks::<2>();
                if !tail.is_empty() {
                    return Err(io::Error::new(ErrorKind::InvalidData, "invalid UTF-16 manifest"));
                }
                String::from_utf16(&units.iter().copied().map(u16::from_le_bytes).collect::<Vec<_>>()).map_err(io::Error::other)?
            } else {
                String::from_utf8(bytes).map_err(io::Error::other)?
            };
            Ok(Some(value.trim_start_matches('\u{feff}').to_owned()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn json_version(path: &Path) -> io::Result<Option<String>> {
    let Some(text) = text(path)? else { return Ok(None) };
    let j: Value = serde_json::from_str(&text)?;
    Ok(j["version"].as_str().map(str::to_owned).or_else(|| j["version"].as_number().map(ToString::to_string)))
}

fn registry_value(key: &RegKey, field: &str) -> io::Result<String> {
    let raw = match key.get_raw_value(field) {
        Ok(value) => value,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e),
    };
    match raw.vtype {
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => String::from_reg_value(&raw),
        REG_DWORD => u32::from_reg_value(&raw).map(|n| n.to_string()),
        REG_QWORD => u64::from_reg_value(&raw).map(|n| n.to_string()),
        _ => Ok(String::new()),
    }
}

fn registry() -> io::Result<Vec<Value>> {
    let mut rows = vec![];
    let mut seen = HashSet::new();
    for (hive, view) in [(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY), (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY), (HKEY_CURRENT_USER, KEY_WOW64_64KEY)] {
        let uninstall = match RegKey::predef(hive).open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Uninstall", KEY_READ | view) {
            Ok(key) => key,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for key in uninstall.enum_keys() {
            let key = uninstall.open_subkey_with_flags(key?, KEY_READ | view)?;
            let name = registry_value(&key, "DisplayName")?;
            let release = registry_value(&key, "ReleaseType")?.to_lowercase();
            if name.is_empty()
                || registry_value(&key, "SystemComponent")? == "1"
                || !registry_value(&key, "ParentKeyName")?.is_empty()
                || release.contains("update")
                || release.contains("hotfix")
                || !seen.insert(name.to_lowercase())
            {
                continue;
            }
            let mut row = item("winreg", &name, Some(registry_value(&key, "DisplayVersion")?));
            let publisher = registry_value(&key, "Publisher")?;
            if !publisher.is_empty() {
                row["publisher"] = json!(publisher);
            }
            rows.push(row);
        }
    }
    Ok(rows)
}

fn packages(source: &str, base: &Path) -> io::Result<Vec<Value>> {
    let mut rows = vec![];
    for dir in dirs(base)? {
        let tool = name(&dir);
        match source {
            "scoop" if !tool.eq_ignore_ascii_case("scoop") => rows.push(item(source, tool, json_version(&dir.join("current/manifest.json"))?)),
            "choco" => {
                let mut version = None;
                for e in entries(&dir)? {
                    let p = e.path();
                    if p.extension().is_some_and(|s| s.eq_ignore_ascii_case("nuspec")) {
                        let xml = text(&p)?.ok_or_else(|| io::Error::from(ErrorKind::NotFound))?;
                        let doc = roxmltree::Document::parse(&xml).map_err(io::Error::other)?;
                        version = doc
                            .root_element()
                            .children()
                            .find(|n| n.has_tag_name("metadata"))
                            .and_then(|m| m.children().find(|n| n.has_tag_name("version")))
                            .and_then(|n| n.text())
                            .map(str::to_owned);
                        break;
                    }
                }
                rows.push(item(source, tool, version));
            }
            "npm" => {
                let packages = if tool.starts_with('@') { dirs(&dir)? } else { vec![dir.clone()] };
                for p in packages {
                    let pkg = if tool.starts_with('@') { format!("{tool}/{}", name(&p)) } else { tool.to_owned() };
                    if !["corepack", "npm"].iter().any(|s| pkg.eq_ignore_ascii_case(s)) {
                        rows.push(item(source, &pkg, json_version(&p.join("package.json"))?));
                    }
                }
            }
            "mise" => {
                let mut versions = vec![];
                for p in dirs(&dir)? {
                    if name(&p).as_bytes().first().is_some_and(u8::is_ascii_digit) {
                        versions.push((fs::metadata(&p)?.modified()?, p));
                    }
                }
                if let Some((_, p)) = versions.into_iter().max() {
                    rows.push(item(source, tool, Some(name(&p).to_owned())));
                }
            }
            "uv" => rows.push(item(source, tool, None)),
            _ => {}
        }
    }
    Ok(rows)
}

fn executables(source: &str, base: &Path) -> io::Result<Vec<Value>> {
    const SKIP: &[&str] =
        &["cargo", "rustc", "rustup", "rustdoc", "rustfmt", "cargo-fmt", "cargo-clippy", "clippy-driver", "rust-analyzer", "rust-gdb", "rust-lldb"];
    let mut rows = vec![];
    for entry in entries(base)? {
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            if source != "cargo" || !SKIP.iter().any(|s| stem.eq_ignore_ascii_case(s)) {
                rows.push(item(source, &stem, None));
            }
        }
    }
    Ok(rows)
}

fn platform() -> io::Result<Vec<Value>> {
    let mut rows = vec![];
    let mut seen = HashSet::new();
    for (tool, var, tail) in [
        ("winget", "LOCALAPPDATA", "Microsoft/WindowsApps/winget.exe"),
        ("windows-terminal", "LOCALAPPDATA", "Microsoft/WindowsApps/wt.exe"),
        ("wsl", "SystemRoot", "System32/wsl.exe"),
        ("scoop", "USERPROFILE", "scoop/shims/scoop.ps1"),
        ("chocolatey", "ProgramData", "chocolatey/bin/choco.exe"),
        ("rustup", "USERPROFILE", ".cargo/bin/rustup.exe"),
        ("cargo", "USERPROFILE", ".cargo/bin/cargo.exe"),
        ("nvm", "APPDATA", "nvm/nvm.exe"),
        ("nvm", "LOCALAPPDATA", "nvm/nvm.exe"),
    ] {
        match fs::symlink_metadata(root(var, tail)?) {
            Ok(_) if seen.insert(tool) => rows.push(item("platform", tool, None)),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(rows)
}

pub fn report() -> Value {
    let start = Instant::now();
    let mut items = vec![];
    let mut errors = vec![];
    let mut failed = vec![];
    let mut section = |source: &str, result: io::Result<Vec<Value>>| match result {
        Ok(part) => items.extend(part),
        Err(e) => {
            errors.push(format!("{source}: {e}"));
            failed.push(source.to_owned());
        }
    };
    section("winreg", registry());
    for (source, var, path) in [
        ("scoop", "USERPROFILE", "scoop/apps"),
        ("choco", "ProgramData", "chocolatey/lib"),
        ("npm", "APPDATA", "npm/node_modules"),
        ("uv", "APPDATA", "uv/tools"),
        ("mise", "LOCALAPPDATA", "mise/installs"),
    ] {
        section(source, root(var, path).and_then(|base| packages(source, &base)));
    }
    for (source, path) in [("cargo", ".cargo/bin"), ("bin", ".local/bin")] {
        section(source, root("USERPROFILE", path).and_then(|base| executables(source, &base)));
    }
    section("platform", platform());
    json!({"schema":"katala_inventory.v1","os":"windows","implementation":"rust","items":items,"errors":errors,"failed_sources":failed,"elapsed_s":start.elapsed().as_secs_f64()})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linked_npm_directory_is_observed_through_its_junction() {
        let base = std::env::temp_dir().join(format!("kt-npm-junction-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let modules = base.join("modules");
        let target = base.join("package");
        fs::create_dir(&modules).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(target.join("package.json"), r#"{"version":"2.0"}"#).unwrap();
        let result =
            std::process::Command::new("cmd.exe").current_dir(&base).args(["/d", "/c", "mklink", "/j", "modules\\linked", "package"]).output().unwrap();
        assert!(result.status.success());
        assert_eq!(packages("npm", &modules).unwrap(), vec![item("npm", "linked", Some("2.0".into()))]);
        fs::remove_dir(modules.join("linked")).unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn broken_package_discards_only_its_source_and_missing_directory_is_empty() {
        let base = std::env::temp_dir().join(format!("kt-windows-inventory-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let package = base.join("broken");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("package.json"), "{").unwrap();
        assert!(packages("npm", &base).is_err());
        assert_eq!(packages("uv", &base).unwrap(), vec![item("uv", "broken", None)]);
        assert!(packages("npm", &base.join("missing")).unwrap().is_empty());
        fs::remove_dir_all(base).unwrap();
    }
}
