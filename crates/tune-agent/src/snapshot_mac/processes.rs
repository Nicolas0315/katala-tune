//! Fixed ps projections. Command lines from selected interpreter PIDs are reduced to a public label immediately.
use super::{py_int, py_round, run};
use crate::sample_mac::app_name;
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::LazyLock,
    time::Duration,
};

static INTERPRETER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(node|nodejs|bun|deno|python3?(\.\d+)?|uv|uvx|npx|bunx|npm|pnpm|ruby|java|git)$").unwrap());
static LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.@+\-]{0,47}$").unwrap());
static MODULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$").unwrap());
static SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.([cm]?[jt]s|py|jar)$").unwrap());
static AGENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(claude|codex|opencode|cursor-agent|agy|gemini)\b").unwrap());
const GENERIC: &[&str] = &["index", "main", "cli", "server", "bin", "run", "app", "start", "dist", "build", "lib", "src", "out", "node_modules", "__main__"];

fn label(path: &str) -> Option<String> {
    let parts: Vec<_> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    let name = SUFFIX.replace(parts.last()?, "");
    let valid = |s: &str| !GENERIC.contains(&s.to_ascii_lowercase().as_str()) && LABEL.is_match(s);
    if valid(&name) {
        return Some(name.into_owned());
    }
    let i = parts.iter().rposition(|p| *p == "node_modules")?;
    let j = i + 1;
    if j >= parts.len() - 1 {
        return None;
    }
    let j = j + usize::from(parts[j].starts_with('@') && j + 1 < parts.len() - 1);
    valid(parts[j]).then(|| parts[j].to_owned())
}

fn key(name: &str, args: &[&str]) -> String {
    if !INTERPRETER.is_match(name) {
        return name.chars().take(48).collect();
    }
    let exe = name.to_ascii_lowercase();
    let family = if exe.starts_with("python") {
        "python"
    } else if exe == "nodejs" {
        "node"
    } else {
        &exe
    };
    let flags: &[&str] = match family {
        "python" => &["-q", "-u", "-B", "-E", "-s", "-S", "-I", "-O", "-OO", "-i"],
        "node" => &["--no-warnings", "--no-deprecation", "--trace-warnings", "--enable-source-maps", "--inspect", "-i"],
        "npx" | "npm" => &["-y", "--yes", "-q", "--quiet", "--silent"],
        "bunx" => &["-y", "--yes"],
        "pnpm" => &["--silent", "-s"],
        "uv" | "uvx" => &["-q", "--quiet"],
        _ => &[],
    };
    let (mut options, mut launcher) = (true, true);
    let mut i = 0;
    while let Some(&t) = args.get(i) {
        i += 1;
        if options && t == "--" {
            options = false;
            continue;
        }
        if options && family == "python" && t == "-m" {
            if let Some(module) = args.get(i).filter(|x| MODULE.is_match(x))
                && let Some(part) = label(module.split('.').next().unwrap_or_default())
            {
                return format!("{exe}:{part}");
            }
            break;
        }
        if options && exe == "git" && matches!(t, "-c" | "-C") {
            i += 1;
            continue;
        }
        if options && t.starts_with('-') {
            if flags.contains(&t) || (exe == "npm" && t == "-s") {
                continue;
            }
            break;
        }
        let skip = match exe.as_str() {
            "npm" => matches!(t, "exec" | "run" | "x"),
            "pnpm" => matches!(t, "exec" | "run" | "dlx"),
            "bun" => matches!(t, "run" | "x"),
            "uv" => matches!(t, "tool" | "run"),
            _ => false,
        };
        if options && launcher && skip {
            if exe == "uv" && t == "tool" {
                if args.get(i) != Some(&"run") {
                    break;
                }
                i += 1;
            }
            launcher = false;
            continue;
        }
        if exe == "git" && t != "fsmonitor--daemon" || i != args.len() && !(exe == "git" && t == "fsmonitor--daemon") {
            break;
        }
        let t = if let Some((prefix, _)) = t.rsplit_once('@').filter(|(p, s)| !p.is_empty() && !s.contains(['/', '\\'])) { prefix } else { t };
        if let Some(part) = label(t) {
            return format!("{exe}:{part}");
        }
        break;
    }
    exe
}

fn duration(raw: &str, cumulative: bool) -> Option<f64> {
    let (days, rest) = raw.split_once('-').map_or((None, raw), |(d, t)| (Some(d), t));
    let fields: Vec<_> = rest.split(':').collect();
    let (h, m, s) = match fields.as_slice() {
        [m, s] if days.is_none() => ("0", *m, *s),
        [h, m, s] => (*h, *m, *s),
        _ => return None,
    };
    let h = h.parse::<u32>().ok()?;
    let m = m.parse::<u32>().ok()?;
    let s = s.parse::<f64>().ok()?;
    if !s.is_finite() || s < 0.0 || (cumulative && (s >= 60.0 || fields.len() == 3 && m >= 60 || days.is_some() && h >= 24)) {
        return None;
    }
    let d = match days {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    Some(d as f64 * 86400.0 + f64::from(h) * 3600.0 + f64::from(m) * 60.0 + s)
}

struct Row {
    pid: u32,
    ppid: u32,
    uid: u32,
    rss: u64,
    age: Option<f64>,
    name: String,
    key: String,
    point: Value,
}
impl Row {
    fn owner(&self) -> &'static str {
        if self.uid < 500 { "system" } else { "user" }
    }
}

fn parse(line: &str) -> Option<Row> {
    let mut rest = line.trim_start();
    let mut take = || {
        let (token, remain) = rest.split_once(char::is_whitespace)?;
        rest = remain.trim_start();
        Some(token)
    };
    let pid = take()?.parse().ok()?;
    let ppid = take()?.parse().ok()?;
    let uid = take()?.parse().ok()?;
    let cpu = take()?.parse::<f64>().ok()?;
    let rss = take()?.parse::<u64>().ok()?;
    let etime = take()?;
    let time = take()?;
    let name = rest.rsplit('/').next()?.to_string();
    let point = json!({"pid":pid,"cpu":cpu,"mem_mb":py_int(rss as f64/1024.0),"etime":etime,"name":name,"app":app_name(rest),
        "cpu_seconds":duration(time,true).map(|n|py_round(n,2)),"private_mb":null,"handle_count":null,"thread_count":null});
    Some(Row { pid, ppid, uid, rss, age: duration(etime, false), key: key(&name, &[]), name, point })
}

#[derive(Default)]
struct Group {
    n: usize,
    kb: u64,
    orphans: usize,
    orphan_kb: u64,
    owners: BTreeSet<&'static str>,
    parents: BTreeMap<String, usize>,
}
fn grouped(rows: &[Row]) -> (Vec<Value>, Vec<Value>) {
    let pids: HashMap<_, _> = rows.iter().enumerate().map(|(i, r)| (r.pid, i)).collect();
    let parents: Vec<_> =
        rows.iter().map(|r| pids.get(&r.ppid).copied().filter(|&p| !matches!((rows[p].age,r.age),(Some(parent),Some(child)) if parent<child))).collect();
    let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
    let mut trees = BTreeMap::<usize, (usize, u64)>::new();
    let mut kids = vec![0usize; rows.len()];
    for (i, r) in rows.iter().enumerate() {
        let g = groups.entry(&r.key).or_default();
        g.n += 1;
        g.kb += r.rss;
        g.owners.insert(r.owner());
        if (r.ppid <= 1 || parents[i].is_none()) && r.owner() != "system" {
            g.orphans += 1;
            g.orphan_kb += r.rss;
        }
        if let Some(p) = parents[i] {
            kids[p] += 1;
            *g.parents.entry(rows[p].name.chars().take(48).collect()).or_default() += 1;
        }
        let mut root = i;
        let mut seen = HashSet::new();
        while seen.insert(root) {
            let Some(p) = parents[root] else { break };
            if rows[p].pid <= 1 || ["launchd", "login", "sshd", "sshd-session"].contains(&rows[p].name.as_str()) {
                break;
            }
            root = p;
        }
        let t = trees.entry(root).or_default();
        t.0 += 1;
        t.1 += r.rss;
    }
    let mut groups: Vec<_> = groups
        .into_iter()
        .filter(|(k, g)| g.n >= 3 || g.orphans >= 2 && k.to_ascii_lowercase().contains("mcp"))
        .map(|(k, g)| {
            let best = g.parents.iter().min_by(|(ka, a), (kb, b)| b.cmp(a).then(ka.cmp(kb))).map(|(p, _)| p);
            json!({"key":k,"count":g.n,"mem_mb":py_int(g.kb as f64/1024.0),"orphans":g.orphans,"orphan_mb":py_int(g.orphan_kb as f64/1024.0),"parent":best,
            "owner":if g.owners.len()==1 {*g.owners.first().unwrap()}else{"mixed"}})
        })
        .collect();
    groups.sort_by(|a, b| {
        b["mem_mb"].as_i64().cmp(&a["mem_mb"].as_i64()).then(b["count"].as_u64().cmp(&a["count"].as_u64())).then(a["key"].as_str().cmp(&b["key"].as_str()))
    });
    groups.truncate(20);
    let mut trees: Vec<_> = trees
        .into_iter()
        .filter(|(_, t)| t.0 >= 2)
        .map(|(i, (n, kb))| {
            json!({"root":rows[i].name.chars().take(48).collect::<String>(),
        "pid":rows[i].pid,"owner":rows[i].owner(),"count":n,"children":kids[i],"mem_mb":py_int(kb as f64/1024.0)})
        })
        .collect();
    trees.sort_by(|a, b| b["mem_mb"].as_i64().cmp(&a["mem_mb"].as_i64()).then(a["pid"].as_u64().cmp(&b["pid"].as_u64())));
    trees.truncate(10);
    (groups, trees)
}

fn top(rows: &[Value], field: &str, limit: usize) -> Vec<Value> {
    let mut v: Vec<_> = rows.iter().collect();
    v.sort_by(|a, b| b[field].as_f64().unwrap_or_default().total_cmp(&a[field].as_f64().unwrap_or_default()));
    v.into_iter().take(limit).cloned().collect()
}

pub(super) async fn read() -> Value {
    let command = run("/bin/ps", &["-axo", "pid=,ppid=,uid=,pcpu=,rss=,etime=,time=,comm="], None, Duration::from_secs(10)).await;
    let mut rows: Vec<_> = command.out.lines().filter_map(parse).collect();
    let mut apps = Vec::new();
    let mut indices = HashMap::new();
    for r in &rows {
        let app = r.point["app"].as_str().unwrap_or_default();
        let index = *indices.entry(app).or_insert_with(|| {
            apps.push((app, 0.0, 0_i64, 0));
            apps.len() - 1
        });
        let g = &mut apps[index];
        g.1 += r.point["cpu"].as_f64().unwrap_or_default();
        g.2 += r.point["mem_mb"].as_i64().unwrap_or_default();
        g.3 += 1;
    }
    let apps: Vec<_> = apps.into_iter().map(|(name, cpu, mem, count)| json!({"app":name,"cpu":py_round(cpu,1),"mem_mb":mem,"count":count})).collect();
    let points: Vec<_> = rows.iter().map(|r| r.point.clone()).collect();
    let first = top(&points, "cpu", 15);
    let mut starts: HashMap<u32, String> = HashMap::new();
    if !first.is_empty() {
        let pids = first.iter().map(|p| p["pid"].to_string()).collect::<Vec<_>>().join(",");
        let r = run("/usr/bin/env", &["LC_ALL=C", "/bin/ps", "-o", "pid=,lstart=", "-p", &pids], None, Duration::from_secs(8)).await;
        for line in r.out.lines() {
            if let Some((pid, time)) = line.trim().split_once(char::is_whitespace)
                && let Ok(pid) = pid.parse::<u32>()
            {
                starts.insert(pid, time.trim().to_owned());
            }
        }
    }
    let selected: HashSet<_> = first.iter().filter_map(|p| p["pid"].as_u64().map(|v| v as u32)).collect();
    for r in &mut rows {
        if selected.contains(&r.pid) {
            r.point["start"] = json!(starts.get(&r.pid));
        }
    }
    let mut interpreters: Vec<_> = rows.iter_mut().filter(|r| INTERPRETER.is_match(&r.name)).collect();
    for batch in interpreters.chunks_mut(200) {
        let pids = batch.iter().map(|r| r.pid.to_string()).collect::<Vec<_>>().join(",");
        let arguments = run("/bin/ps", &["-o", "pid=,command=", "-p", &pids], None, Duration::from_secs(10)).await;
        let index: HashMap<_, _> = batch.iter().enumerate().map(|(i, r)| (r.pid, i)).collect();
        for line in arguments.out.lines() {
            let mut words = line.split_whitespace();
            let Some(i) = words.next().and_then(|v| v.parse::<u32>().ok()).and_then(|pid| index.get(&pid)) else { continue };
            let r = &mut batch[*i];
            let Some(exe) = words.next() else { continue };
            if exe.rsplit('/').next().is_some_and(|n| n.eq_ignore_ascii_case(&r.name)) {
                r.key = key(&r.name, &words.collect::<Vec<_>>());
            }
        }
    }
    let points: Vec<_> = rows.iter().map(|r| r.point.clone()).collect();
    let (groups, trees) = grouped(&rows);
    json!({"count":rows.len(),"source":"ps pcpu/rss/time","sampled_at":tune_link::now_ms(),"memory_unit":"MiB","cpu_time_unit":"seconds (cumulative)",
        "details_reason":"private bytes, handles, threads and process I/O unavailable in low-cost ps sample","threads":null,"handles":null,
        "top_cpu":top(&points,"cpu",15),"top_mem":top(&points,"mem_mb",15),"apps":top(&apps,"mem_mb",25),"apps_cpu":top(&apps,"cpu",10),
        "agent_processes":rows.iter().filter(|r|AGENT.is_match(&r.name)).count(),"groups":groups,"trees":trees})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_ps_labels_and_parent_forest_match_the_python_oracle() {
        let cases = [
            ("node", vec!["/srv/private-client", "work/server.js"]),
            ("python3", vec!["--", "-m", "private_client"]),
            ("python3", vec!["-I", "-m", "fixture.module"]),
            ("git", vec!["-c", "core.fsmonitor=true", "fsmonitor--daemon", "run"]),
            ("npm", vec!["exec", "sample-mcp"]),
            ("node", vec!["/node_modules/@fixture/safe/bin/index.js"]),
            ("node", vec!["--require=/srv/private", "client"]),
            ("ruby", vec!["-I", "/srv/private", "client"]),
            ("npx", vec!["--yes", "sample-mcp@1.0"]),
            ("uv", vec!["tool", "run", "sample-mcp"]),
        ];
        let lines = [
            "1 0 0 0 1024 01:00:00 00:01 /sbin/launchd",
            "10 1 501 1 2048 10:01 00:02 node",
            "11 10 501 1 1536 09:00 00:00 node",
            "12 10 501 2 8192 08:01 00:01 node",
            "13 44 501 0 2048 10:00 00:00 mcp-fixture",
            "14 44 501 0 2048 10:00 00:00 mcp-fixture",
        ];
        let durations = ["02:03.45", "01:02:03.50", "2-03:04:05.25", "12345:06.7", "invalid", "-1:23", "NaN"];
        let rows: Vec<_> = lines.iter().filter_map(|s| parse(s)).collect();
        let oracle_rows: Vec<_> =
            rows.iter().map(|r| json!({"pid":r.pid,"ppid":r.ppid,"uid":r.uid,"rss_kb":r.rss,"name":r.name,"age":r.age,"key":r.key})).collect();
        let result = std::process::Command::new("/usr/bin/python3")
            .args([
                "-c",
                r#"
import json,sys,runpy
m=runpy.run_path(sys.argv[1])
cases,rows,times=json.loads(sys.argv[2])
print(json.dumps([[m['proc_key'](e,args,flat=True) for e,args in cases],m['multiplication'](rows),[m['cpu_time_seconds'](s) for s in times]]))
"#,
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/mac_probe.py"),
                &json!([cases, oracle_rows, durations]).to_string(),
            ])
            .output()
            .unwrap();
        assert!(result.status.success());
        let expected: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            json!([
                cases.iter().map(|(exe, a)| key(exe, a)).collect::<Vec<_>>(),
                grouped(&rows),
                durations.iter().map(|t| duration(t, true).map(|v| py_round(v, 2))).collect::<Vec<_>>()
            ]),
            expected
        );
    }
}
