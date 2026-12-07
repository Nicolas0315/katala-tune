//! Read installed package metadata without invoking any package manager.
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    ffi::CString,
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};

struct Roots {
    home: PathBuf,
    system: PathBuf,
    mise: PathBuf,
}

fn entries(dir: &Path, sorted: bool) -> io::Result<Vec<String>> {
    let iter = match fs::read_dir(dir) {
        Ok(iter) => iter,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in iter {
        let name = entry?.file_name().into_string().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 package name"))?;
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    if sorted {
        names.sort();
    }
    Ok(names)
}

fn newest(dir: &Path) -> io::Result<Option<String>> {
    let mut result: Option<(SystemTime, String)> = None;
    for name in entries(dir, true)? {
        let path = dir.join(&name);
        if path.is_dir() {
            let time = path.metadata()?.modified()?;
            if result.as_ref().is_none_or(|(latest, _)| time > *latest) {
                result = Some((time, name));
            }
        }
    }
    Ok(result.map(|(_, name)| name))
}

fn item(source: &str, name: &str, version: Value) -> Value {
    let version = (!version.is_null()).then(|| crate::js::string(Some(&version)));
    json!({"source":source,"name":name,"version":version,"explicit":true})
}
fn json_file(path: &Path) -> Option<Value> {
    if !path.is_file() {
        return None;
    }
    let f = fs::File::open(path).ok()?;
    serde_json::from_reader(io::BufReader::new(f)).ok()
}

fn standalone_executable(path: &Path) -> io::Result<bool> {
    if path.is_dir() {
        return Ok(false);
    }
    let cpath = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: cpath is a live NUL-terminated filesystem path for the duration of access.
    #[allow(unsafe_code)]
    let executable = unsafe { libc::access(cpath.as_ptr(), libc::X_OK) } == 0;
    if !executable {
        return Ok(false);
    }
    let resolved = if fs::symlink_metadata(path)?.file_type().is_symlink() { path.with_file_name(fs::read_link(path)?) } else { path.to_owned() };
    let real = resolved.canonicalize()?;
    let real = real.to_string_lossy();
    Ok(!["/Cellar/", "/Caskroom/", "/node_modules/", "/mise/installs/", "/uv/tools/"].iter().any(|s| real.contains(s)))
}

impl Roots {
    fn brew(&self) -> io::Result<Vec<Value>> {
        let mut items = vec![];
        for prefix in ["opt/homebrew", "usr/local"].map(|p| self.system.join(p)) {
            let cellar = prefix.join("Cellar");
            for name in entries(&cellar, true)? {
                let dir = cellar.join(&name);
                let ver = newest(&dir)?;
                let receipt = json_file(&dir.join(ver.as_deref().unwrap_or("")).join("INSTALL_RECEIPT.json"));
                let mut row = item("brew", &name, json!(ver));
                if let Some(explicit) = receipt.as_ref().and_then(|v| v.get("installed_on_request")) {
                    row["explicit"] = json!(crate::js::truthy(Some(explicit)));
                }
                items.push(row);
            }
            let cask = prefix.join("Caskroom");
            for name in entries(&cask, true)? {
                items.push(item("cask", &name, json!(newest(&cask.join(&name))?)));
            }
        }
        Ok(items)
    }
    fn apps(&self) -> io::Result<Vec<Value>> {
        let mut items = vec![];
        let mut seen = HashSet::new();
        for base in [self.system.join("Applications"), self.home.join("Applications"), self.system.join("Applications/Utilities")] {
            for entry in entries(&base, false)? {
                let Some(name) = entry.strip_suffix(".app") else { continue };
                let path = base.join(&entry);
                if path.canonicalize().is_ok_and(|p| p.starts_with(self.system.join("System"))) || !seen.insert(name.to_owned()) {
                    continue;
                }
                let info = plist::Value::from_file(path.join("Contents/Info.plist")).ok();
                let field = |k: &str| info.as_ref()?.as_dictionary()?.get(k).and_then(|v| serde_json::to_value(v).ok());
                let version = field("CFBundleShortVersionString").filter(|v| crate::js::truthy(Some(v))).or_else(|| field("CFBundleVersion"));
                let mut row = item("app", name, json!(version));
                if let Some(id) = field("CFBundleIdentifier").filter(Value::is_string) {
                    row["id"] = id;
                }
                if path.join("Contents/_MASReceipt").exists() {
                    row["store"] = json!("mas");
                }
                items.push(row);
            }
        }
        Ok(items)
    }
    fn mise(&self) -> io::Result<Vec<Value>> {
        fn version_key(v: &str) -> Vec<(usize, &str)> {
            v.split('.')
                .map(|p| {
                    let n = if p.bytes().all(|b| b.is_ascii_digit()) { p.trim_start_matches('0') } else { "" };
                    (n.len(), n)
                })
                .collect()
        }
        let mut items = vec![];
        let base = self.mise.join("installs");
        for tool in entries(&base, true)? {
            let names = entries(&base.join(&tool), true)?;
            let newest = names.iter().rev().filter(|s| s.as_bytes().first().is_some_and(u8::is_ascii_digit)).max_by_key(|s| version_key(s));
            if let Some(ver) = newest {
                items.push(item("mise", &tool, json!(ver)));
            }
        }
        Ok(items)
    }
    fn uv_cargo(&self) -> io::Result<Vec<Value>> {
        let mut items: Vec<_> = entries(&self.home.join(".local/share/uv/tools"), true)?.iter().map(|s| item("uv", s, Value::Null)).collect();
        for name in entries(&self.home.join(".cargo/bin"), true)? {
            if !matches!(
                name.as_str(),
                "cargo"
                    | "rustc"
                    | "rustup"
                    | "rustdoc"
                    | "rust-gdb"
                    | "rust-lldb"
                    | "rustfmt"
                    | "cargo-fmt"
                    | "cargo-clippy"
                    | "clippy-driver"
                    | "rls"
                    | "rust-analyzer"
            ) {
                items.push(item("cargo", &name, Value::Null));
            }
        }
        Ok(items)
    }
    fn npm_global(&self) -> io::Result<Vec<Value>> {
        let mut items = vec![];
        let mut seen = HashSet::new();
        let mut roots = vec![self.system.join("opt/homebrew/lib/node_modules"), self.system.join("usr/local/lib/node_modules")];
        let node = self.home.join(".local/share/mise/installs/node");
        roots.extend(entries(&node, false)?.into_iter().map(|v| node.join(v).join("lib/node_modules")));
        for base in roots {
            for name in entries(&base, true)? {
                let names =
                    if name.starts_with('@') { entries(&base.join(&name), true)?.into_iter().map(|pkg| format!("{name}/{pkg}")).collect() } else { vec![name] };
                for pkg in names {
                    if matches!(pkg.as_str(), "npm" | "corepack") || !seen.insert(pkg.clone()) {
                        continue;
                    }
                    let ver = json_file(&base.join(&pkg).join("package.json")).and_then(|v| v.get("version").cloned());
                    items.push(item("npm", &pkg, json!(ver)));
                }
            }
        }
        Ok(items)
    }
    fn loose_bins(&self, items: &mut Vec<Value>) -> Option<String> {
        let mut seen = HashSet::new();
        let mut missing = 0;
        let mut first_error = None;
        let mut record = |error: io::Error| {
            missing += 1;
            first_error.get_or_insert(error);
        };
        for base in
            [self.home.join(".local/bin"), self.home.join(".bun/bin"), self.home.join("go/bin"), self.home.join(".deno/bin"), self.system.join("usr/local/bin")]
        {
            let names = match entries(&base, true) {
                Ok(names) => names,
                Err(error) => {
                    record(error);
                    continue;
                }
            };
            for name in names {
                if name.contains('.') || seen.contains(&name) {
                    continue;
                }
                match standalone_executable(&base.join(&name)) {
                    Ok(true) => {
                        items.push(item("bin", &name, Value::Null));
                        seen.insert(name);
                    }
                    Ok(false) => {}
                    Err(error) => record(error),
                }
            }
        }
        first_error.map(|error| format!("loose_bins: {missing} entries or directories unavailable ({error})"))
    }
    fn platform(&self, items: &mut Vec<Value>) -> Option<io::Error> {
        let mut failure = None;
        for (name, paths) in [
            ("homebrew", vec![self.system.join("opt/homebrew/bin/brew"), self.system.join("usr/local/bin/brew")]),
            ("rustup", vec![self.home.join(".cargo/bin/rustup")]),
            ("cargo", vec![self.home.join(".cargo/bin/cargo")]),
            ("nvm", vec![self.home.join(".nvm/nvm.sh")]),
            ("rbenv", vec![self.home.join(".rbenv")]),
            ("pyenv", vec![self.home.join(".pyenv")]),
            ("nix", vec![self.system.join("nix/store")]),
        ] {
            let mut error = None;
            let installed = paths.iter().any(|path| match path.try_exists() {
                Ok(found) => found,
                Err(e) => {
                    error = Some(e);
                    false
                }
            });
            if installed {
                items.push(item("platform", name, Value::Null));
            } else if error.is_some() {
                failure = error;
            }
        }
        failure
    }
    fn collect(&self) -> Value {
        type Reader = fn(&Roots) -> io::Result<Vec<Value>>;
        let sources: &[(&str, &[&str], Reader)] = &[
            ("brew", &["brew", "cask"], Self::brew),
            ("apps", &["app"], Self::apps),
            ("mise", &["mise"], Self::mise),
            ("uv_cargo", &["uv", "cargo"], Self::uv_cargo),
            ("npm_global", &["npm"], Self::npm_global),
        ];
        let start = Instant::now();
        let (mut items, mut failed, mut errors) = (vec![], vec![], vec![]);
        for &(label, kinds, read) in sources {
            match read(self) {
                Ok(rows) => items.extend(rows),
                Err(e) => {
                    failed.extend_from_slice(kinds);
                    errors.push(format!("{label}: {e}"));
                }
            }
        }
        if let Some(error) = self.platform(&mut items) {
            failed.push("platform");
            errors.push(format!("platform: {error}"));
        }
        if let Some(error) = self.loose_bins(&mut items) {
            failed.push("bin");
            errors.push(error);
        }
        json!({"schema":"katala_inventory.v1","os":"macos","implementation":"rust","items":items,"failed_sources":failed,"errors":errors,"elapsed_s":(start.elapsed().as_secs_f64()*100.).round()/100.})
    }
}

pub(super) fn collect() -> Result<Value, String> {
    let home = std::env::home_dir().ok_or("home directory unavailable")?;
    let mise = std::env::var_os("MISE_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share/mise"));
    Ok(Roots { home, system: "/".into(), mise }.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn partial_bin_scan_reports_readable_rows_while_protecting_unseen_ones() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let roots = Roots { home: tmp.path().join("home"), system: tmp.path().into(), mise: tmp.path().join("mise") };
        let available = roots.home.join(".local/bin");
        fs::create_dir_all(&available).unwrap();
        let executable = available.join("example");
        fs::write(&executable, b"").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let missing = roots.home.join(".bun");
        fs::create_dir(&missing).unwrap();
        symlink("bin", missing.join("bin")).unwrap();
        let report = roots.collect();
        assert!(report["items"].as_array().unwrap().iter().any(|r| r["source"] == "bin" && r["name"] == "example"));
        assert_eq!(report["failed_sources"], json!(["bin"]));
        assert_eq!(report["errors"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn unreadable_platform_paths_keep_previous_rows_and_record_other_observations() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = Roots { home: tmp.path().into(), system: tmp.path().into(), mise: tmp.path().join("mise") };
        fs::create_dir_all(roots.system.join("opt/homebrew/bin")).unwrap();
        symlink("brew", roots.system.join("opt/homebrew/bin/brew")).unwrap();
        fs::create_dir_all(roots.system.join("usr/local/bin")).unwrap();
        fs::write(roots.system.join("usr/local/bin/brew"), b"").unwrap();
        assert_eq!(roots.collect()["failed_sources"], json!([]));
        symlink(".rbenv", roots.home.join(".rbenv")).unwrap();
        let report = roots.collect();
        assert_eq!(report["failed_sources"], json!(["platform"]));
        assert!(report["items"].as_array().unwrap().iter().any(|r| r["source"] == "platform" && r["name"] == "homebrew"));
    }

    #[test]
    fn grouped_failure_keeps_other_sources_and_never_commits_half_a_brew_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let paths = Roots { home: root.join("home"), system: root.into(), mise: root.join("mise") };
        let prefix = root.join("opt/homebrew");
        fs::create_dir_all(prefix.join("Cellar/demo/2")).unwrap();
        fs::write(prefix.join("Cellar/demo/2/INSTALL_RECEIPT.json"), r#"{"installed_on_request":false}"#).unwrap();
        fs::create_dir_all(paths.mise.join("installs/demo/2.9")).unwrap();
        fs::create_dir_all(paths.mise.join("installs/demo/2.10")).unwrap();
        let before = paths.collect();
        assert_eq!(before["failed_sources"], json!([]));
        let items = before["items"].as_array().unwrap();
        assert!(items.iter().any(|v| v["source"] == "brew" && v["version"] == "2" && v["explicit"] == false));
        assert!(items.iter().any(|v| v["source"] == "mise" && v["version"] == "2.10"));
        symlink("Caskroom", prefix.join("Caskroom")).unwrap();
        let after = paths.collect();
        assert_eq!(after["failed_sources"], json!(["brew", "cask"]));
        assert_eq!(after["errors"].as_array().unwrap().len(), 1);
        assert!(after["items"].as_array().unwrap().iter().all(|v| v["source"] == "mise"));
    }
}
