//! Bounded metadata collection for fixed, per-user Claude and Codex session directories.
mod records;
use records::{Events, GROUPS};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use walkdir::WalkDir;

pub const VERSION: &str = "2026-12-07.1";
const SOURCE: &str = concat!(include_str!("lib.rs"), "\n", include_str!("records.rs"));
const LINE_LIMIT: usize = 1024 * 1024;
const EVENT_LIMIT: usize = 4096;
const METADATA_LIMIT: usize = 512 * 1024;
const BUDGET: Duration = Duration::from_secs(25);
const ANCHOR: u64 = 4096;
const ROOTS: [(&str, &str); 2] = [("claude", ".claude/projects"), ("codex", ".codex/sessions")];

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn anchor(f: &mut File, end: u64, length: u64) -> io::Result<Value> {
    let n = end.min(length);
    f.seek(SeekFrom::Start(end - n))?;
    let mut bytes = vec![0; n as usize];
    f.read_exact(&mut bytes)?;
    Ok(json!([n, hash(&bytes)]))
}

struct Roots<'a> {
    home: &'a Path,
    encoded: String,
}
impl<'a> Roots<'a> {
    fn new(home: &'a Path) -> Self {
        Self { home, encoded: home.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect() }
    }
    fn key(&self, tool: &str, rel: &Path) -> String {
        let name = rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
        let enc = &self.encoded;
        if tool == "claude"
            && !enc.trim_matches('-').is_empty()
            && name.get(..enc.len()).is_some_and(|p| p == enc || cfg!(windows) && p.eq_ignore_ascii_case(enc))
        {
            let rest = &name[enc.len()..];
            if rest.is_empty() || rest.starts_with(['-', '/']) {
                return format!("{tool}:~{rest}");
            }
        }
        format!("{tool}:{name}")
    }
    fn root(&self, relative: &str) -> io::Result<PathBuf> {
        let mut dir = self.home.to_path_buf();
        for part in Path::new(relative).components() {
            dir.push(part);
            if !dir.symlink_metadata()?.file_type().is_dir() {
                return Err(io::Error::other("session directory unavailable"));
            }
        }
        Ok(dir)
    }
    fn file(&self, key: &str) -> Option<PathBuf> {
        let (tool, rel) = key.split_once(':')?;
        let rel = if tool == "claude" { rel.strip_prefix('~').map(|r| format!("{}{r}", self.encoded)).unwrap_or_else(|| rel.into()) } else { rel.into() };
        self.checked_file(tool, Path::new(&rel))
    }
    fn checked_file(&self, tool: &str, rel: &Path) -> Option<PathBuf> {
        let (_, root) = ROOTS.iter().find(|(t, _)| *t == tool)?;
        if rel.components().any(|c| !matches!(c, Component::Normal(_)))
            || rel.extension()? != "jsonl"
            || tool == "codex" && !rel.file_name()?.to_str()?.starts_with("rollout-")
        {
            return None;
        }
        let root = self.root(root).ok()?;
        let file = root.join(rel);
        // Verification must only read regular files that can also be enumerated by collection.
        let mut curr = root;
        for part in rel.components() {
            curr.push(part);
            if curr.symlink_metadata().ok()?.is_symlink() {
                return None;
            }
        }
        file.is_file().then_some(file)
    }
}

struct Page {
    events: usize,
    bytes: usize,
    full: bool,
    deadline: Instant,
    out: Value,
}
impl Page {
    fn new() -> Self {
        Self {
            events: 0,
            bytes: br#"{"claude_usage":[],"claude_tools":[],"claude_errors":[]}"#.len(),
            full: false,
            deadline: Instant::now() + BUDGET,
            out: json!({"version":VERSION,"sessions":[],"cursors":{},"gone":[],"claude_usage":[],"claude_tools":[],"claude_errors":[],"files_total":0,"files_changed":0,"bytes_pending":0,"bytes_read":0,"truncated":false,"errors":[]}),
        }
    }
    fn push(&mut self, field: &str, value: Value) {
        self.out[field].as_array_mut().unwrap().push(value);
    }
    fn error(&mut self, message: String) {
        self.push("errors", message.into());
    }
}
fn bytes(v: &Value) -> usize {
    v.to_string().len() + 1
}

fn read_file(tool: &str, path: &Path, key: &str, state: &Value, initial: u64, roots: &Roots<'_>, page: &mut Page) -> io::Result<()> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let old = &state["anchors"][key];
    let rewind = if size < initial {
        Some("shrunk")
    } else if initial > 0 && old.as_array().is_some_and(|a| a.len() == 2) {
        match old[0].as_u64() {
            Some(n) if n <= ANCHOR && n <= initial && anchor(&mut f, initial, n)? == *old => None,
            _ => Some("anchor"),
        }
    } else {
        None
    };
    let replay = tool == "claude" && state["claude_replay"].as_array().is_some_and(|a| a.iter().any(|k| k == key));
    let off = if rewind.is_some() || replay { 0 } else { initial };
    f.seek(SeekFrom::Start(off))?;
    let mut f = BufReader::with_capacity(65536, f);
    let mut rec = records::record(tool, key);
    rec["mode"] = if off == 0 { "replace" } else { "add" }.into();
    rec["rewound"] = json!(rewind);
    if tool == "claude"
        && let Some((parent, _)) = key.split_once("/subagents/")
    {
        rec["parent_id"] = parent.trim_start_matches("claude:").rsplit('/').next().into();
    }
    let mut events = Events::new();
    let mut meta_bytes = 0;
    let (mut pos, mut lines, mut used, mut skipped, mut large, mut invalid) = (off, 0, 0, 0, 0, 0);
    let mut digest = Sha256::new();
    let mut buf = Vec::new();
    'scan: loop {
        buf.clear();
        let mut next = digest.clone();
        let mut size = 0u64;
        loop {
            if Instant::now() >= page.deadline {
                page.out["truncated"] = true.into();
                break 'scan;
            }
            let chunk = f.fill_buf()?;
            if chunk.is_empty() {
                if size > 0 {
                    page.out["truncated"] = true.into();
                }
                break 'scan;
            }
            let eol = chunk.iter().position(|b| *b == b'\n');
            let len = eol.map_or(chunk.len(), |n| n + 1);
            size += len as u64;
            if size <= LINE_LIMIT as u64 {
                buf.extend_from_slice(&chunk[..len]);
            }
            next.update(&chunk[..len]);
            f.consume(len);
            if eol.is_some() {
                break;
            }
        }
        if size > LINE_LIMIT as u64 {
            large += 1;
            skipped += 1;
        } else if tool == "claude" {
            if let Ok(d) = serde_json::from_slice::<Value>(&buf)
                && d.is_object()
            {
                let mut pending = Events::new();
                let bad = records::claude(&mut records::record(tool, key), &d, roots.home, &mut pending);
                let standalone: usize = pending.values().map(bytes).sum();
                let mut added = 0;
                let mut new_bytes = meta_bytes;
                for (k, v) in &mut pending {
                    if let Some(old) = events.get(k) {
                        new_bytes -= bytes(old);
                        if k.0 == 0 {
                            records::merge_usage(old, v);
                        } else {
                            *v = old.clone();
                        }
                    } else {
                        added += 1;
                    }
                    new_bytes += bytes(v);
                }
                if page.events + events.len() + added > EVENT_LIMIT || page.bytes + new_bytes > METADATA_LIMIT {
                    if pending.len() > EVENT_LIMIT || standalone + br#"{"claude_usage":[],"claude_tools":[],"claude_errors":[]}"#.len() > METADATA_LIMIT {
                        page.error(format!("{key}: metadata event budget exceeded; metadata unavailable"));
                    } else {
                        page.full = true;
                        page.out["truncated"] = true.into();
                        break;
                    }
                } else {
                    events.extend(pending);
                    meta_bytes = new_bytes;
                }
                invalid += bad;
                records::claude(&mut rec, &d, roots.home, &mut Events::new());
                used += 1;
            } else {
                skipped += 1;
            }
        } else {
            match records::codex(&mut rec, &buf, roots.home) {
                Ok(relevant) => used += u64::from(relevant),
                Err(()) => skipped += 1,
            }
        }
        pos += size;
        lines += 1;
        digest = next;
    }
    if pos == off && replay && initial > 0 && rewind.is_none() {
        // A replay deferred by the shared budget must leave the old span and cursor intact.
        return Ok(());
    }
    let bookmark = anchor(f.get_mut(), pos, ANCHOR)?;
    rec["span"] = json!({"start":off,"end":pos,"sha256":hex::encode(digest.finalize()),"lines":lines,"used":used,"skipped":skipped,"anchor":bookmark});
    if invalid > 0 {
        page.error(format!("{key}: {invalid} invalid metadata field(s); metadata unavailable"));
    }
    if large > 0 {
        page.error(format!("{key}: {large} line(s) exceeds {LINE_LIMIT} bytes; metadata unavailable"));
    }
    page.events += events.len();
    page.bytes += meta_bytes;
    for ((kind, _), row) in events {
        page.push(GROUPS[kind], row);
    }
    let read = page.out["bytes_read"].as_u64().unwrap_or(0);
    page.out["bytes_read"] = (read + pos - off).into();
    page.out["cursors"][key] = pos.into();
    if pos > off || rewind.is_some() {
        page.push("sessions", rec);
    }
    Ok(())
}

fn collect(roots: &Roots<'_>, state: &Value) -> Value {
    let start = Instant::now();
    let mut page = Page::new();
    let files = state.get("files").filter(|f| f.is_object()).unwrap_or(state);
    let (mut todo, mut seen, mut uncertain) = (Vec::new(), HashSet::new(), HashSet::new());
    let (mut total, mut pending) = (0, 0u64);
    for (tool, base) in ROOTS {
        let root = match roots.root(base) {
            Ok(root) => root,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                uncertain.insert(tool);
                page.error(format!("{tool}: directory unavailable"));
                continue;
            }
        };
        for item in WalkDir::new(&root).follow_root_links(false).follow_links(false) {
            if Instant::now() >= page.deadline {
                uncertain.insert(tool);
                page.out["truncated"] = true.into();
                break;
            }
            let entry = match item {
                Ok(e) => e,
                Err(_) => {
                    if uncertain.insert(tool) {
                        page.error(format!("{tool}: directory unavailable"));
                    }
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "jsonl") || tool == "codex" && !entry.file_name().to_string_lossy().starts_with("rollout-") {
                continue;
            }
            let key = roots.key(tool, path.strip_prefix(&root).unwrap());
            seen.insert(key.clone());
            total += 1;
            let Ok(meta) = entry.metadata() else {
                page.error(format!("{key}: file metadata unavailable"));
                continue;
            };
            let off = files.get(&key).and_then(Value::as_u64).unwrap_or(0);
            let replay = tool == "claude" && state["claude_replay"].as_array().is_some_and(|a| a.iter().any(|k| k == &key));
            if meta.len() != off || replay {
                pending = pending.saturating_add(if meta.len() > off { meta.len() - off } else { meta.len() });
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                let seconds =
                    modified.duration_since(SystemTime::UNIX_EPOCH).map_or_else(|error| -error.duration().as_secs_f64(), |elapsed| elapsed.as_secs_f64());
                todo.push((seconds, tool, path.strip_prefix(&root).unwrap().to_owned(), key, off));
            }
        }
    }
    let mut gone = files
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| v.is_u64() && !seen.contains(*k) && !uncertain.contains(k.split(':').next().unwrap_or("")))
        .map(|(k, _)| k.clone())
        .collect::<Vec<_>>();
    gone.sort();
    page.out["gone"] = json!(gone);
    page.out["files_total"] = json!(total);
    page.out["files_changed"] = json!(todo.len());
    page.out["bytes_pending"] = pending.into();
    // The previous collector sorted the full path string, including its separators, on mtime ties.
    todo.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| b.1.cmp(a.1)).then_with(|| b.2.as_os_str().cmp(a.2.as_os_str())));
    for (_, tool, observed, key, off) in todo {
        if Instant::now() >= page.deadline || page.full {
            page.out["truncated"] = true.into();
            break;
        }
        if roots.checked_file(tool, &observed).is_none_or(|path| read_file(tool, &path, &key, state, off, roots, &mut page).is_err()) {
            page.error(format!("{key}: file unavailable"));
        }
    }
    page.out["elapsed_s"] = json!((start.elapsed().as_secs_f64() * 100.).round() / 100.);
    page.out
}

fn verify(roots: &Roots<'_>, items: &[Value]) -> io::Result<Value> {
    let mut out = Vec::new();
    let deadline = Instant::now() + BUDGET;
    for it in items.iter().take(50) {
        let (Some(key), Some(start), Some(end)) = (it.get(0).and_then(Value::as_str), it.get(1).and_then(Value::as_i64), it.get(2).and_then(Value::as_i64))
        else {
            continue;
        };
        let mut row = json!({"file":key,"start":start,"end":end,"state":"gone"});
        if let Some(path) = roots.file(key) {
            let mut f = File::open(path)?;
            row["state"] = "short".into();
            if start >= 0 && end >= start && end as u64 <= f.metadata()?.len() {
                f.seek(SeekFrom::Start(start as u64))?;
                let mut remaining = (end - start) as u64;
                let mut digest = Sha256::new();
                let mut lines = 0u64;
                let mut buf = [0; 65536];
                while remaining > 0 {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "verification budget exceeded"));
                    }
                    let limit = remaining.min(buf.len() as u64) as usize;
                    let n = f.read(&mut buf[..limit])?;
                    if n == 0 {
                        break;
                    }
                    lines += buf[..n].iter().filter(|b| **b == b'\n').count() as u64;
                    digest.update(&buf[..n]);
                    remaining -= n as u64;
                }
                if remaining == 0 {
                    row["state"] = "ok".into();
                }
                row["sha256"] = hex::encode(digest.finalize()).into();
                row["lines"] = lines.into();
            }
        }
        out.push(row);
    }
    Ok(json!({"version":VERSION,"verify":out}))
}

pub fn digest() -> &'static str {
    static DIGEST: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| hash(SOURCE.replace("\r\n", "\n").as_bytes()));
    &DIGEST
}

pub fn report(home: &Path, request: &Value) -> Result<Value, &'static str> {
    let roots = Roots::new(home);
    let mut result = match request["op"].as_str() {
        Some("collect") if request["state"].is_object() => Ok(collect(&roots, &request["state"])),
        Some("verify") if request["items"].is_array() => verify(&roots, request["items"].as_array().unwrap()).map_err(|_| "span verification unavailable"),
        _ => Err("invalid AI session request"),
    }?;
    result["collector_sha256"] = digest().into();
    result["implementation"] = "rust".into();
    Ok(result)
}
pub fn local(request: &Value) -> Result<Value, &'static str> {
    let user_home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(dirs::home_dir)
        .ok_or("home unavailable")?;
    report(&user_home, request)
}
pub fn from_stdin() -> Result<Value, &'static str> {
    let mut data = Vec::new();
    const MAX: u64 = 16 * 1024 * 1024;
    io::stdin().lock().take(MAX + 1).read_to_end(&mut data).map_err(|_| "request unavailable")?;
    if data.len() as u64 > MAX {
        return Err("AI cursor request exceeds limit");
    }
    local(&serde_json::from_slice(&data).map_err(|_| "invalid AI session request")?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
    #[test]
    fn inaccessible_root_preserves_cursors_and_other_sources_continue() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real = outside.path().join("projects");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("outside.jsonl"), "private fixture\n").unwrap();
        symlink(outside.path(), home.path().join(".claude")).unwrap();
        let codex = home.path().join(".codex/sessions");
        fs::create_dir_all(&codex).unwrap();
        fs::write(codex.join("rollout-fixture.jsonl"), b"{}\n").unwrap();
        let key = "claude:outside.jsonl";
        let result = report(home.path(), &json!({"op":"collect","state":{"files":{key:7}}})).unwrap();
        assert_eq!(result["errors"], json!(["claude: directory unavailable"]));
        assert_eq!(result["gone"], json!([]));
        assert_eq!(result["cursors"], json!({"codex:rollout-fixture.jsonl":3}));
        assert!(!result.to_string().contains("private fixture"));
        let result = report(home.path(), &json!({"op":"verify","items":[[key,0,7]]})).unwrap();
        assert!(result["verify"][0]["sha256"].is_null());
    }
}

#[cfg(test)]
mod accounting_regressions {
    use super::*;
    use std::fs;

    #[test]
    fn budget_deferred_replay_preserves_cursor_and_accounting() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".claude/projects");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("example.jsonl");
        let line = br#"{"type":"assistant","sessionId":"s","message":{"id":"r","usage":{"input_tokens":5}}}"#;
        fs::write(&path, [line.as_slice(), b"\n"].concat()).unwrap();
        let end = line.len() as u64 + 1;
        let key = "claude:example.jsonl";
        let roots = Roots::new(home.path());
        let state = json!({"files":{key:end},"claude_replay":[key]});
        let mut full = Page::new();
        full.events = EVENT_LIMIT;
        read_file("claude", &path, key, &state, end, &roots, &mut full).unwrap();
        assert_eq!(full.out["truncated"], true);
        assert_eq!(full.out["sessions"], json!([]));
        assert_eq!(full.out["cursors"], json!({}));
        let retry = collect(&roots, &state);
        assert_eq!(retry["sessions"][0]["mode"], "replace");
        assert_eq!(retry["cursors"][key], end);
        assert_eq!(retry["claude_usage"][0]["usage"][0], 5);
    }

    #[cfg(windows)]
    #[test]
    fn mixed_case_home_and_encoded_project_retain_only_the_suffix() {
        let home = tempfile::tempdir().unwrap();
        let roots = Roots::new(home.path());
        let mixed_home = home.path().to_string_lossy().to_uppercase();
        let project = home.path().join(".claude/projects").join(format!("{}-work", roots.encoded.to_lowercase()));
        fs::create_dir_all(&project).unwrap();
        let cwd = Path::new(&mixed_home).join("MixedName");
        let row = json!({"type":"user","cwd":cwd,"sessionId":"s","message":{"role":"user","content":"synthetic fixture"}});
        fs::write(project.join("s.jsonl"), format!("{row}\n")).unwrap();
        let result = collect(&roots, &json!({}));
        assert_eq!(result["sessions"][0]["file"], "claude:~-work/s.jsonl");
        assert_eq!(result["sessions"][0]["cwd"], r"~\MixedName");
        assert_eq!(result["errors"], json!([]));
    }
}
