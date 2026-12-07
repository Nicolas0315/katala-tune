//! Explicit, local-only Git observations. Repository contents, filenames and command stderr never enter the report.
mod git;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

const VERSION: &str = "2026-10-11.1";
const MAX_REQUEST: usize = 64 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub ghq_root: Option<String>,
    pub roots: Vec<String>,
    pub max_repos: usize,
    pub budget_s: u64,
    pub cmd_s: u64,
}
impl Options {
    pub fn decode(value: &[u8]) -> Result<Self, &'static str> {
        if value.len() > MAX_REQUEST {
            return Err("invalid_hygiene_options");
        }
        let o: Self = serde_json::from_slice(value).map_err(|_| "invalid_hygiene_options")?;
        if !(1..=5000).contains(&o.max_repos)
            || !(5..=300).contains(&o.budget_s)
            || !(1..=60).contains(&o.cmd_s)
            || o.roots.len() > 8
            || o.roots.iter().chain(o.ghq_root.iter()).any(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err("invalid_hygiene_options");
        }
        Ok(o)
    }
    pub fn stdin() -> Result<Self, &'static str> {
        let mut bytes = Vec::new();
        io::stdin().lock().take(MAX_REQUEST as u64 + 1).read_to_end(&mut bytes).map_err(|_| "invalid_hygiene_options")?;
        Self::decode(&bytes)
    }
}
fn home() -> Option<PathBuf> {
    env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}
fn expand(s: &str, home: Option<&Path>) -> PathBuf {
    if let Some(h) = home {
        if s == "~" {
            return h.into();
        }
        if let Some(t) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
            return h.join(t);
        }
    }
    PathBuf::from(s)
}
fn slash(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}
fn shorten(p: &Path, home: Option<&Path>) -> String {
    home.and_then(|h| p.strip_prefix(h).ok()).map_or_else(|| slash(p), |rest| slash(&Path::new("~").join(rest)))
}
fn executable(name: &str, path_env: &str) -> Option<PathBuf> {
    let file = if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() };
    env::split_paths(path_env).map(|p| p.join(&file)).find(|p| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            p.is_file()
        }
    })
}
async fn root(o: &Options, git: &Path, path_env: &str, home: Option<&Path>, deadline: Instant) -> Option<(PathBuf, &'static str)> {
    if let Some(p) = &o.ghq_root {
        return Some((expand(p, home), "opt"));
    }
    if let Some(ghq) = executable("ghq", path_env)
        && let Ok((0, out)) = git::run(&ghq, &["root"], None, path_env, deadline, Duration::from_secs(10)).await
        && let Some(first) = out.trim().lines().next()
    {
        return Some((PathBuf::from(first.trim()), "ghq"));
    }
    if let Some(p) = env::var_os("GHQ_ROOT").and_then(|v| env::split_paths(&v).next()).filter(|p| !p.as_os_str().is_empty()) {
        return Some((p, "env"));
    }
    if let Ok((0, out)) = git::run(git, &["config", "--global", "--get", "ghq.root"], None, path_env, deadline, Duration::from_secs(10)).await
        && let Some(first) = out.trim().lines().next()
    {
        return Some((expand(first.trim(), home), "git-config"));
    }
    home.map(|h| (h.join("ghq"), "default"))
}
struct Walk {
    visits: usize,
    truncated: bool,
    found: Vec<(PathBuf, bool)>,
}
impl Walk {
    fn find(&mut self, root: &Path, depth: usize, deadline: Instant) {
        let mut pending = vec![(root.to_owned(), 0)];
        while let Some((next, level)) = pending.pop() {
            if self.visits >= 20_000 || Instant::now() >= deadline {
                self.truncated = true;
                break;
            }
            self.visits += 1;
            let Ok(entries) = fs::read_dir(next) else { continue };
            let mut dirs = Vec::new();
            for entry in entries.flatten() {
                if Instant::now() >= deadline {
                    self.truncated = true;
                    return;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (name.starts_with('.') && name != ".worktrees") || !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = entry.path();
                // NTFS directory junctions can report as a directory while redirecting outside the permitted root.
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if path.symlink_metadata().is_ok_and(|m| m.file_attributes() & 0x400 != 0) {
                        continue;
                    }
                }
                if let Ok(marker) = path.join(".git").metadata() {
                    self.found.push((path, marker.is_file()));
                } else if level + 1 < depth
                    && !matches!(
                        name.as_ref(),
                        "node_modules" | "target" | "venv" | ".venv" | "__pycache__" | "Library" | "AppData" | "Applications" | "Pictures" | "Music" | "Movies"
                    )
                {
                    dirs.push(path);
                }
            }
            dirs.sort();
            pending.extend(dirs.into_iter().map(|d| (d, level + 1)));
        }
    }
}

pub async fn collect(o: Options, path_env: &str) -> Value {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(o.budget_s);
    let mut result = json!({"probe":"repo_hygiene","version":VERSION,"os":if cfg!(windows){"win32"}else if cfg!(target_os="macos"){"darwin"}else{"linux"},
        "now":git::seconds(SystemTime::now()),"roots":[],"limits":{"max_repos":o.max_repos,"budget_s":o.budget_s,"cmd_s":o.cmd_s},"enumerated":0,"repos":[],"skipped":0,"truncated":false,"elapsed_s":0.0});
    let Some(git) = executable("git", path_env) else {
        result["error"] = "git_missing".into();
        return result;
    };
    let home = home();
    let root = root(&o, &git, path_env, home.as_deref(), deadline).await;
    let mut roots = Vec::new();
    if let Some((r, src)) = &root
        && r.is_dir()
    {
        roots.push((r.clone(), *src, 5))
    }
    for p in &o.roots {
        let r = expand(p, home.as_deref());
        if r.is_dir() && !root.as_ref().is_some_and(|(p, _)| p == &r) {
            roots.push((r, "opt", 2));
        }
    }
    result["roots"] = Value::Array(roots.iter().map(|(p, src, _)| json!({"path":shorten(p,home.as_deref()),"source":src})).collect());
    let mut walk = Walk { visits: 0, truncated: false, found: Vec::new() };
    for (r, _, depth) in roots {
        walk.find(&r, depth, deadline);
    }
    let mut seen = HashSet::new();
    walk.found.retain(|(p, _)| seen.insert(if cfg!(windows) { slash(p).to_lowercase() } else { slash(p) }));
    walk.found.sort_by_cached_key(|(p, linked)| (*linked || p.components().any(|c| c.as_os_str() == ".worktrees"), slash(p)));
    result["enumerated"] = walk.found.len().into();
    result["truncated"] = walk.truncated.into();
    result["skipped"] = walk.found.len().saturating_sub(o.max_repos).into();
    let mut workers = tokio::task::JoinSet::new();
    let mut entries = walk.found.into_iter().take(o.max_repos).enumerate();
    let mut rows = Vec::new();
    loop {
        while workers.len() < 4 {
            let Some((i, (p, linked))) = entries.next() else { break };
            let rel = root.as_ref().and_then(|(r, _)| p.strip_prefix(r).ok()).map(slash);
            let mut row = json!({"path":shorten(&p,home.as_deref()),"rel":rel,"linked":linked,"state":"unobserved"});
            let git = git.clone();
            let path_env = path_env.to_owned();
            let limit = Duration::from_secs(o.cmd_s);
            workers.spawn(async move {
                let scanner = git::Scanner { git: &git, path_env: &path_env, deadline, limit };
                if let Err(reason) = scanner.inspect(&p, &mut row).await {
                    row["reason"] = reason.into();
                }
                (i, row)
            });
        }
        match workers.join_next().await {
            None => break,
            Some(Ok(row)) => rows.push(row),
            Some(Err(_)) => {
                result["truncated"] = true.into();
            }
        }
    }
    rows.sort_unstable_by_key(|(i, _)| *i);
    result["repos"] = Value::Array(rows.into_iter().map(|(_, row)| row).collect());
    result["elapsed_s"] = json!((start.elapsed().as_secs_f64() * 10.0).round() / 10.0);
    result
}
