use std::{
    path::Path,
    process::Stdio,
    sync::LazyLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use regex::Regex;
use serde_json::{Value, json};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    time::{Instant, timeout_at},
};

const MAX_OUTPUT: usize = 16 * 1024 * 1024;

pub(crate) async fn run(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    path_env: &str,
    deadline: Instant,
    limit: Duration,
) -> Result<(i32, String), &'static str> {
    if Instant::now() >= deadline {
        return Err("over_limit");
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env("PATH", path_env)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("LC_ALL", "C");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let mut child = cmd.spawn().map_err(|_| "git_failed")?;
    let output = async {
        let mut bytes = Vec::new();
        child.stdout.take().ok_or("git_failed")?.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut bytes).await.map_err(|_| "git_failed")?;
        if bytes.len() > MAX_OUTPUT {
            return Err("over_limit");
        }
        let status = child.wait().await.map_err(|_| "git_failed")?;
        Ok((status.code().unwrap_or(-1), String::from_utf8_lossy(&bytes).into_owned()))
    };
    let result = timeout_at(deadline.min(Instant::now() + limit), output).await.unwrap_or(Err("timeout"));
    if result.is_err() {
        let _ = child.kill().await;
    }
    result
}

static URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z][A-Za-z0-9+.\-]*)://(?:[^/]*@)?([^/:@?#\s]+)(?::[0-9]+)?/(.*)$").unwrap());
static SCP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[^/@:]+@)?([^/:@?#\s]+):(.+)$").unwrap());
fn origin(raw: &str) -> (String, Option<String>, Option<String>) {
    let raw = raw.trim();
    let path_part = |s: &str| s.find(['?', '#']).unwrap_or(s.len());
    let (clean, host, rest) = if let Some(c) = URL.captures(raw).filter(|c| !c[1].eq_ignore_ascii_case("file")) {
        let path = &c[3][..path_part(&c[3])];
        (format!("{}://{}/{path}", &c[1], &c[2]), c[2].to_string(), path.to_string())
    } else if let Some(c) = SCP.captures(raw).filter(|c| !c[2].starts_with("//") && !(c[1].len() == 1 && c[2].starts_with(['/', '\\']))) {
        if c[2].split('/').next().is_some_and(|v| v.contains('@')) {
            return ("(unparsed)".into(), None, None);
        }
        let path = &c[2][..path_part(&c[2])];
        (format!("{}:{path}", &c[1]), c[1].to_string(), path.to_string())
    } else {
        return ("(local)".into(), None, None);
    };
    let path = rest.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    (clean, Some(host.to_lowercase()), (!path.is_empty()).then(|| path.to_owned()))
}

pub(crate) struct Scanner<'a> {
    pub git: &'a Path,
    pub path_env: &'a str,
    pub deadline: Instant,
    pub limit: Duration,
}
impl Scanner<'_> {
    async fn git(&self, dir: &Path, args: &[&str]) -> Result<(i32, String), &'static str> {
        let mut safe = vec!["-c", "core.fsmonitor=false"];
        safe.extend(args);
        run(self.git, &safe, Some(dir), self.path_env, self.deadline, self.limit).await
    }
    async fn checked(&self, dir: &Path, args: &[&str]) -> Result<String, &'static str> {
        let (rc, out) = self.git(dir, args).await?;
        if rc == 0 { Ok(out) } else { Err("git_failed") }
    }
    pub async fn inspect(&self, dir: &Path, row: &mut Value) -> Result<(), &'static str> {
        let out = self.checked(dir, &["status", "--porcelain=v2", "--branch", "--show-stash", "-z", "--untracked-files=normal"]).await?;
        let now = SystemTime::now();
        let mut fields = json!({"branch":null,"detached":false,"upstream":false,"ahead":null,"behind":null,"local_only":null,"stash":null,
            "dirty_age_s":null,"head_age_s":null,"origin":null,"origin_host":null,"origin_path":null,"has_origin":null});
        let mut tracked = 0;
        let mut untracked = 0;
        let mut conflicted = 0;
        let mut unborn = false;
        let mut paths = Vec::new();
        let mut tokens = out.split('\0');
        while let Some(t) = tokens.next() {
            if let Some(h) = t.strip_prefix("# branch.head ") {
                fields["detached"] = (h == "(detached)").into();
                if h != "(detached)" {
                    fields["branch"] = h.into();
                }
            } else if t == "# branch.oid (initial)" {
                unborn = true;
            } else if t.starts_with("# branch.upstream ") {
                fields["upstream"] = true.into();
            } else if let Some(ab) = t.strip_prefix("# branch.ab +").and_then(|s| s.split_once(" -")) {
                fields["ahead"] = json!(ab.0.parse::<u64>().ok());
                fields["behind"] = json!(ab.1.parse::<u64>().ok());
            } else if let Some(s) = t.strip_prefix("# stash ") {
                fields["stash"] = json!(s.parse::<u64>().ok());
            } else {
                let path = match t.as_bytes().first() {
                    Some(b'?') => {
                        untracked += 1;
                        t.get(2..)
                    }
                    Some(b'1') => {
                        tracked += 1;
                        t.splitn(9, ' ').nth(8)
                    }
                    Some(b'2') => {
                        tracked += 1;
                        tokens.next();
                        t.splitn(10, ' ').nth(9)
                    }
                    Some(b'u') => {
                        tracked += 1;
                        conflicted += 1;
                        t.splitn(11, ' ').nth(10)
                    }
                    _ => None,
                };
                if paths.len() < 200 {
                    paths.extend(path);
                }
            }
        }
        let oldest = paths.into_iter().filter_map(|f| dir.join(f).symlink_metadata().ok()?.modified().ok()).min();
        fields["dirty_age_s"] = json!(oldest.map(|t| now.duration_since(t).map_or_else(|e| -(e.duration().as_secs() as i64), |d| d.as_secs() as i64)));
        fields["tracked"] = tracked.into();
        fields["untracked"] = untracked.into();
        fields["conflicted"] = conflicted.into();
        if fields["stash"].is_null() {
            fields["stash"] = self.checked(dir, &["stash", "list", "--format=%gd"]).await?.lines().count().into();
        }
        if fields["ahead"].is_null() && !unborn {
            fields["local_only"] =
                self.checked(dir, &["rev-list", "--count", "HEAD", "--not", "--remotes"]).await?.trim().parse::<u64>().map_err(|_| "git_failed")?.into();
        }
        if !unborn {
            fields["head_age_s"] = json!(self.checked(dir, &["log", "-1", "--format=%ct"]).await?.trim().parse::<i64>().ok().map(|s| seconds(now) - s));
        }
        match self.git(dir, &["config", "--get", "remote.origin.url"]).await? {
            (0, text) if !text.trim().is_empty() => {
                let (url, host, path) = origin(text.trim().lines().next().unwrap_or(""));
                fields["origin"] = url.into();
                fields["origin_host"] = json!(host);
                fields["origin_path"] = json!(path);
                fields["has_origin"] = true.into();
            }
            (1, _) => fields["has_origin"] = false.into(),
            _ => {}
        }
        row.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        row["state"] = "ok".into();
        Ok(())
    }
}
pub(crate) fn seconds(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or_else(|e| -(e.duration().as_secs() as i64), |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::origin;

    #[test]
    fn origin_removes_userinfo_before_stripping_path_suffixes() {
        for delimiter in ["?", "#"] {
            assert_eq!(origin(&format!("https://example.com{delimiter}sample/o/r")), ("(local)".into(), None, None));
            assert_eq!(origin(&format!("sample:label{delimiter}part@example.com:o/r.git")), ("(unparsed)".into(), None, None));
            assert_eq!(
                origin(&format!("https://sample:label{delimiter}part@example.com/o/r.git?ref=x#fragment")),
                ("https://example.com/o/r.git".into(), Some("example.com".into()), Some("o/r".into()))
            );
        }
    }
}
