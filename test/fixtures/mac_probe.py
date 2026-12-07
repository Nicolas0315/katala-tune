#!/usr/bin/env python3
"""katala-tune の macOS 調査。読み取り専用で、結果を JSON 1行で標準出力へ出す。

python3 標準ライブラリだけで動く。設定・プロセス・ファイルを変更しない。
秘密・環境変数・コマンドライン引数・ファイルの中身は集めない（プロセスは実行ファイル名だけ。node・python など
のインタープリタだけは、同じ種類かを分けるために引数を一時的に読み、安全な短いスクリプト名だけを鍵に使う。引数は出力に載せない）。
使い方: python3 - [--skip-benchmark] [nonet]
  --skip-benchmark  ベンチマークを省く（台帳の "benchmark": false）
  nonet             ネットワークとセキュリティ（netsec）を集めない（台帳の "network": false）
"""
import json, math, os, plistlib, re, shutil, socket, statistics, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime

HOME = os.path.expanduser("~")
CACHE_DIRS = [
    "~/Library/Caches",
    "~/Library/Developer/Xcode/DerivedData",
    "~/Library/Developer/CoreSimulator/Devices",
    "~/.npm/_cacache",
    "~/.cache",
    "~/Library/Caches/Homebrew",
    "~/.colima",
    "~/Library/Containers/com.docker.docker/Data",
]


def run(cmd, timeout=8, env=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env).stdout
    except Exception:
        return ""


def sysctl(name):
    # SSH の最小 PATH には /usr/sbin がない場合がある。
    return run(["/usr/sbin/sysctl", "-n", name]).strip()


def num(s, default=None):
    try:
        return float(s)
    except (TypeError, ValueError):
        return default


JXA_AVAIL = (
    'ObjC.import("Foundation"); var k=$.NSURLVolumeAvailableCapacityForImportantUsageKey;'
    'var o=Ref(), e=Ref(); $.NSURL.fileURLWithPath(%s).getResourceValueForKeyError(o,k,e); String(o[0].longLongValue)'
)


def important_available(mount):
    """macOS が必要時に自動で空ける領域（Time Machine のローカルスナップショット・パージ可能なキャッシュ）を含めた空き。
    statvfs の空きはこれを含まず、実測で 19GB と 108GB のように大きく食い違うことがある。"""
    out = run(["osascript", "-l", "JavaScript", "-e", JXA_AVAIL % json.dumps(mount)], timeout=10).strip()
    return int(out) if out.isdigit() and int(out) > 0 else None


def bench():
    """同じ機体での前後比較用。1スレッドの固定量の計算を5回測る。"""
    runs = []
    for _ in range(5):
        t = time.perf_counter()
        sum(i * i for i in range(3_000_000))
        runs.append(round((time.perf_counter() - t) * 1000, 1))
    return {"runs_ms": runs, "median_ms": statistics.median(runs)}


def cpu_busy():
    out = run(["top", "-l", "2", "-n", "0", "-s", "1"], timeout=10)
    m = re.findall(r"CPU usage: ([\d.]+)% user, ([\d.]+)% sys, ([\d.]+)% idle", out)
    if not m:
        return None
    u, s, _ = map(float, m[-1])
    return round(u + s, 1)


def memory():
    page = num(sysctl("hw.pagesize"))
    vm = run(["vm_stat"])
    pages = {}
    for line in vm.splitlines():
        m = re.match(r'(?:"?)(.+?)(?:"?):\s+(\d+)\.', line)
        if m:
            pages[m.group(1)] = int(m.group(2))
    def gb(key):
        return round(pages[key] * page / 2**30, 2) if key in pages and page else None
    total = num(sysctl("hw.memsize"))
    swap = sysctl("vm.swapusage")  # total = 2048.00M  used = 1003.75M  free = ...
    sw = dict(re.findall(r"(total|used|free) = ([\d.]+)M", swap))
    level = {"1": "normal", "2": "warn", "4": "critical"}.get(sysctl("kern.memorystatus_vm_pressure_level"), "unknown")
    return {
        "total_gb": round(total / 2**30, 1) if total is not None else None,
        "free_gb": gb("Pages free"),
        "wired_gb": gb("Pages wired down"),
        "compressed_gb": gb("Pages occupied by compressor"),
        "available_pct": num(sysctl("kern.memorystatus_level")),
        "pressure": level,
        "swap_used_gb": round(float(sw["used"]) / 1024, 2) if "used" in sw else None,
        "swap_total_gb": round(float(sw["total"]) / 1024, 2) if "total" in sw else None,
    }


def app_name(path):
    """/Applications/Google Chrome.app/.../Google Chrome Helper.app/... を Google Chrome にまとめる。"""
    i = path.find(".app/")
    if i > 0:
        return os.path.basename(path[:i])
    return os.path.basename(path) or path


def cpu_time_seconds(text):
    # ps time: accumulated user + system CPU, not wall time or percent.
    match = re.fullmatch(r"(?:(\d+)-)?(\d+):(\d+(?:\.\d+)?)(?::(\d+(?:\.\d+)?))?", text)
    if not match:
        return None
    days, first, second, third = match.groups()
    if days is not None and third is None:
        return None
    if third is None:
        value = int(first) * 60 + float(second)
        valid = float(second) < 60
    else:
        value = int(days or 0) * 86400 + int(first) * 3600 + float(second) * 60 + float(third)
        valid = float(second).is_integer() and float(second) < 60 and float(third) < 60 and (days is None or int(first) < 24)
    return round(value, 2) if valid and math.isfinite(value) else None

# 同一コマンドの多重起動・孤児・プロセス木（#38・#30）。
# 引数はキー（実行ファイル[:スクリプト名]）を作るために一時的に読むだけで、出力に載せるのは安全な短い名前だけ（パス・引数は出さない）
INTERPRETERS = re.compile(r"^(node|nodejs|bun|deno|python3?(\.\d+)?|uv|uvx|npx|bunx|npm|pnpm|ruby|java|git)$", re.I)
LAUNCHERS = {"launchd", "login", "sshd", "sshd-session"}
GENERIC_LABELS = {"index", "main", "cli", "server", "bin", "run", "app", "start", "dist", "build", "lib", "src", "out", "node_modules", "__main__"}
SKIP_WORDS = {"npm": {"exec", "run", "x"}, "pnpm": {"exec", "run", "dlx"}, "uv": {"tool", "run"}, "bun": {"run", "x"}}
# 同じオプションでも実行環境で意味が違う（例: Python -I は値なし、Ruby -I はパス付き）。未知なら読むのをやめる。
VALUELESS = {
    "python": {"-q", "-u", "-B", "-E", "-s", "-S", "-I", "-O", "-OO", "-i"},
    "node": {"--no-warnings", "--no-deprecation", "--trace-warnings", "--enable-source-maps", "--inspect", "-i"},
    "npx": {"-y", "--yes", "-q", "--quiet", "--silent"},
    "bunx": {"-y", "--yes"}, "npm": {"-y", "--yes", "-q", "--quiet", "--silent", "-s"},
    "pnpm": {"--silent", "-s"}, "uv": {"-q", "--quiet"}, "uvx": {"-q", "--quiet"},
}
LABEL_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,47}$")
GROUP_MIN_COUNT = 3


def script_label(path):
    """スクリプトのファイル名、汎用名（index.js など）なら node_modules の直下のパッケージ名だけ。
    任意の親ディレクトリ（プロジェクト・顧客名など）は使わない。安全な文字だけなら返す。"""
    parts = [x for x in re.split(r"[\\/]+", path) if x]
    if not parts:
        return None
    name = re.sub(r"\.(?:[cm]?[jt]s|py|jar)$", "", parts[-1])
    if name.lower() not in GENERIC_LABELS and LABEL_OK.match(name):
        return name
    for i in range(len(parts) - 2, -1, -1):
        if parts[i] == "node_modules" and i + 1 < len(parts) - 1:
            pkg = parts[i + 2] if parts[i + 1].startswith("@") and i + 2 < len(parts) - 1 else parts[i + 1]
            if pkg.lower() not in GENERIC_LABELS and LABEL_OK.match(pkg):
                return pkg
            return None
    return None


def proc_key(exe, tokens, flat=False):
    """実行ファイル名と引数（呼び出し側が捨てる）から、同じ種類かを決める鍵を作る。"""
    if not INTERPRETERS.match(exe):
        return exe[:48]
    exe = exe.lower()  # 判定用の鍵だけを正規化し、プロセスの表示名は変えない。
    family = "python" if exe.startswith("python") else "node" if exe == "nodejs" else exe
    label = None
    i = 0
    options = True
    launcher = True
    while i < len(tokens):
        t = tokens[i]
        if options and t == "--":
            options = False
            i += 1
            continue
        if options and t == "-m" and family == "python" and i + 1 < len(tokens):
            module = tokens[i + 1]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", module):
                label = script_label(module.split(".")[0])
            break
        if options and t == "-c" and exe.startswith("python"):
            break
        if options and ((exe == "git" and t in ("-c", "-C")) or (family == "node" and t in ("-r", "--require"))):
            if flat and exe != "git":
                break  # ps では値自体に含まれる空白を区別できない。
            i += 2
            continue
        if options and t.startswith("-"):
            if flat and "=" in t:
                break
            if "=" in t or t in VALUELESS.get(family, set()):
                i += 1
                continue
            break
        if options and launcher and t in SKIP_WORDS.get(exe, set()):
            if exe == "uv" and t == "tool":
                if tokens[i + 1:i + 2] != ["run"]:
                    break
                i += 1
            i += 1
            launcher = False
            continue
        # ps command= は argv の区切りを失う。後続があれば、空白入りパスの断片かもしれない。
        if flat and i != len(tokens) - 1 and not (exe == "git" and t == "fsmonitor--daemon"):
            break
        if exe == "git" and t != "fsmonitor--daemon":
            break
        label = script_label(re.sub(r"(?<=.)@[^@/\\]*$", "", t))
        break
    return "%s:%s" % (exe, label) if label else exe


def etime_s(s):
    """ps の etime（[[dd-]hh:]mm:ss）を秒に。読めなければ None"""
    m = re.match(r"^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$", s or "")
    if not m:
        return None
    d, h, mi, se = (int(x) if x else 0 for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


def owner_kind(uid):
    return "system" if uid < 500 else "user"


def multiplication(rows, group_cap=20, tree_cap=10):
    """rows: pid, ppid, uid, rss_kb, name, key。同じ鍵の本数・合計 RSS・孤児（親が居ない / PPID 1）と、木の根ごとの合計を返す。"""
    by_pid = {r["pid"]: r for r in rows}
    for r in rows:
        r["owner"] = owner_kind(r["uid"])
        p = by_pid.get(r["ppid"])
        # 子より後に起動した「親」は PID の使い回し（本当の親は終了済み）
        if p is not None and r.get("age") is not None and p.get("age") is not None and p["age"] < r["age"]:
            p = None
        r["_p"] = p
        r["orphan"] = r["ppid"] <= 1 or p is None
        r["_parent"] = p["name"][:48] if p is not None else None
    groups = {}
    for r in rows:
        g = groups.setdefault(r["key"], {"key": r["key"], "count": 0, "kb": 0, "orphans": 0, "orphan_kb": 0, "owners": set(), "parents": {}})
        g["count"] += 1
        g["kb"] += r["rss_kb"]
        g["owners"].add(r["owner"])
        if r["orphan"] and r["owner"] != "system":
            g["orphans"] += 1
            g["orphan_kb"] += r["rss_kb"]
        if r["_parent"]:
            g["parents"][r["_parent"]] = g["parents"].get(r["_parent"], 0) + 1
    out = []
    for g in groups.values():
        if g["count"] < GROUP_MIN_COUNT and not (g["orphans"] >= 2 and "mcp" in g["key"].lower()):
            continue
        top = sorted(g["parents"].items(), key=lambda kv: (-kv[1], kv[0]))
        out.append({"key": g["key"], "count": g["count"], "mem_mb": round(g["kb"] / 1024), "orphans": g["orphans"],
                    "orphan_mb": round(g["orphan_kb"] / 1024), "parent": top[0][0] if top else None,
                    "owner": next(iter(g["owners"])) if len(g["owners"]) == 1 else "mixed"})
    out.sort(key=lambda g: (-g["mem_mb"], -g["count"], g["key"]))

    def root_of(r):
        seen = set()
        while r["pid"] not in seen:
            seen.add(r["pid"])
            p = r["_p"]
            if p is None or p["pid"] <= 1 or p["name"] in LAUNCHERS:
                break
            r = p
        return r
    trees = {}
    kids = {}
    for r in rows:
        if r["_p"] is not None:
            kids[r["_p"]["pid"]] = kids.get(r["_p"]["pid"], 0) + 1
    for r in rows:
        root = root_of(r)
        t = trees.setdefault(root["pid"], {"root": root["name"][:48], "pid": root["pid"], "owner": root["owner"], "count": 0, "kb": 0,
                                           "children": kids.get(root["pid"], 0)})
        t["count"] += 1
        t["kb"] += r["rss_kb"]
    tr = [{"root": t["root"], "pid": t["pid"], "owner": t["owner"], "count": t["count"], "children": t["children"], "mem_mb": round(t["kb"] / 1024)}
          for t in trees.values() if t["count"] >= 2]
    tr.sort(key=lambda t: (-t["mem_mb"], t["pid"]))
    return out[:group_cap], tr[:tree_cap]

def processes():
    out = run(["ps", "-axo", "pid=,ppid=,uid=,pcpu=,rss=,etime=,time=,comm="], timeout=10)
    procs = []
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        pid, ppid, uid, cpu, rss, etime, cpu_time, comm = parts
        name = os.path.basename(comm)
        procs.append({"pid": int(pid), "cpu": float(cpu), "mem_mb": round(int(rss) / 1024), "etime": etime,
                      "name": name, "app": app_name(comm), "cpu_seconds": cpu_time_seconds(cpu_time),
                      "private_mb": None, "handle_count": None, "thread_count": None})
        rows.append({"pid": int(pid), "ppid": int(ppid), "uid": int(uid), "rss_kb": int(rss), "name": name, "age": etime_s(etime)})
    groups = {}
    for p in procs:
        g = groups.setdefault(p["app"], {"app": p["app"], "cpu": 0.0, "mem_mb": 0, "count": 0})
        g["cpu"] += p["cpu"]; g["mem_mb"] += p["mem_mb"]; g["count"] += 1
    for g in groups.values():
        g["cpu"] = round(g["cpu"], 1)
    by = lambda xs, k, n: sorted(xs, key=lambda x: -x[k])[:n]
    top_cpu = by(procs, "cpu", 15)
    # 起動時刻（lstart）。終了操作の直前に、同じ PID が同じプロセスのままかを確かめるのに使う
    if top_cpu:
        out = run(["ps", "-o", "pid=,lstart=", "-p", ",".join(str(p["pid"]) for p in top_cpu)], env={**os.environ, "LC_ALL": "C"})
        starts = {int(l.split(None, 1)[0]): l.split(None, 1)[1].strip() for l in out.splitlines() if len(l.split(None, 1)) == 2}
        for p in top_cpu:
            p["start"] = starts.get(p["pid"])
    agents = sum(1 for p in procs if re.match(r"^(claude|codex|opencode|cursor-agent|agy|gemini)\b", p["name"], re.I))
    # 同一コマンドの鍵。引数を読むのはインタープリタ（node・python など）だけで、結果は鍵にだけ使う
    argv = {}
    interp = [r["pid"] for r in rows if INTERPRETERS.match(r["name"])]
    for i in range(0, len(interp), 200):  # インタープリタの PID だけを指定して読む（ほかのプロセスの引数は読まない）
        for line in run(["ps", "-o", "pid=,command=", "-p", ",".join(str(p) for p in interp[i:i + 200])], timeout=10).splitlines():
            f = line.split(None, 1)
            if len(f) == 2 and f[0].isdigit():
                argv[int(f[0])] = f[1]
    for r in rows:
        command = argv.get(r["pid"], "").split()
        tokens = command[1:] if command and os.path.basename(command[0]).lower() == r["name"].lower() else []
        r["key"] = proc_key(r["name"], tokens, flat=True)
    argv.clear()
    pgroups, ptrees = multiplication(rows)
    return {
        "count": len(procs), "source": "ps pcpu/rss/time", "sampled_at": int(time.time() * 1000),
        "memory_unit": "MiB", "cpu_time_unit": "seconds (cumulative)",
        "details_reason": "private bytes, handles, threads and process I/O unavailable in low-cost ps sample",
        "threads": None, "handles": None,
        "top_cpu": top_cpu,
        "top_mem": by(procs, "mem_mb", 15),
        "apps": by(list(groups.values()), "mem_mb", 25),
        "apps_cpu": by(list(groups.values()), "cpu", 10),
        "agent_processes": agents,
        "groups": pgroups,
        "trees": ptrees,
    }


def gpu_memory(gpu, apple_silicon, sampled_at):
    """Dedicated VRAM does not exist on Apple Silicon; host RAM is not GPU allocation."""
    return dict(gpu, adapter_index=0, memory_kind="unified" if apple_silicon else "unknown",
                mem_total_mb=None, mem_used_mb=None, mem_free_mb=None, mem_used_pct=None,
                memory_unit="MiB", memory_status="not-applicable" if apple_silicon else "unsupported",
                memory_reason="unified memory shared with CPU; dedicated VRAM not applicable" if apple_silicon else "no supported dedicated VRAM provider",
                sampled_at=sampled_at, source=gpu.get("source") or "sysctl hw.optional.arm64",
                process_memory_reason="per-process GPU allocations unavailable")

def dir_size_gb(path):
    p = os.path.expanduser(path)
    if not os.path.isdir(p):
        return None
    try:
        proc = subprocess.run(["du", "-sk", p], capture_output=True, text=True, timeout=6)
    except subprocess.TimeoutExpired:
        return {"path": path, "gb": None, "timeout": True}
    except OSError:
        return {"path": path, "gb": None}
    value = re.match(r"(\d+)", proc.stdout)
    kib = int(value.group(1)) if value else None
    if proc.returncode:
        # du can emit a partial subtotal even when a protected descendant is unreadable.
        return {"path": path, "gb": None, "partial_gb": (kib * 100 // 2**20) / 100 if kib is not None else None}
    return {"path": path, "gb": round(kib / 2**20, 2) if kib is not None else None}


def containers():
    res = {}
    if shutil.which("colima") or os.path.exists("/opt/homebrew/bin/colima"):
        out = run([shutil.which("colima") or "/opt/homebrew/bin/colima", "list", "--json"])
        vms = []
        for line in out.splitlines():
            try:
                v = json.loads(line)
                vms.append({"name": v.get("name"), "status": v.get("status"), "cpus": v.get("cpus"),
                            "memory_gb": round((v.get("memory") or 0) / 2**30, 1), "disk_gb": round((v.get("disk") or 0) / 2**30, 1)})
            except ValueError:
                pass
        res["colima"] = vms
    f = os.path.join(HOME, "Library/Group Containers/group.com.docker/settings-store.json")
    if os.path.exists(f):
        try:
            s = json.load(open(f))
            res["docker_desktop"] = {"memory_gb": round(s.get("MemoryMiB", 0) / 1024, 1), "cpus": s.get("Cpus")}
        except Exception:
            pass
    return res


def power():
    therm = run(["pmset", "-g", "therm"])
    limit = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", therm)
    warn = re.search(r"thermal warning level", therm, re.I) and not re.search(r"No thermal warning level", therm, re.I) if therm else None
    g = run(["pmset", "-g"])
    lpm = re.search(r"(?:lowpowermode|powermode)\s+([01])\b", g)
    batt = run(["pmset", "-g", "batt"])
    return {
        "package_w": None,
        "package_source": None,
        "soc_w": None,
        "soc_source": None,
        "cpu_speed_limit": int(limit.group(1)) if limit else None,
        "thermal_warning": bool(warn) if warn is not None else None,
        "low_power_mode": (lpm.group(1) == "1") if lpm else None,
        "on_battery": "Battery Power" in batt if batt else None,
        "availability": {"thermal": bool(therm), "power_mode": bool(g), "battery": bool(batt)},
        "source": {"thermal": "pmset -g therm", "power_mode": "pmset -g", "battery": "pmset -g batt"},
    }


def macmon_path():
    managed = os.path.expanduser('~/.katala-tune/bin/macmon')
    return managed if os.path.isfile(managed) and os.access(managed, os.X_OK) else (shutil.which('macmon') or managed)


def macmon_static():
    path = macmon_path()
    if not path or not os.path.isfile(path):
        return {"available": False, "source": None}
    out = run([path, "pipe", "--samples", "1", "--interval", "1000", "--soc-info"], timeout=5)
    try:
        rows = [json.loads(line) for line in out.splitlines() if line.strip()]
        data = rows[-1]
    except (ValueError, IndexError, TypeError):
        return {"available": False, "source": "macmon IOReport"}
    def positive(key):
        v = num(data.get(key))
        return round(v, 2) if v is not None and math.isfinite(v) and v >= 0 else None
    cpu, gpu, ane = positive("cpu_power"), positive("gpu_power"), positive("ane_power")
    all_power = positive("all_power")
    return {
        "available": True, "package_source": "macmon IOReport", "package_w": cpu,
        "soc_w": all_power, "soc_source": "macmon all_power (CPU+GPU+ANE)",
        "platform_w": positive("sys_power") or None, "platform_source": "macmon sys_power (SMC estimate)",
        "ram_w": positive("ram_power"), "cpu_clusters_mhz": {"e": positive("ecpu_freq_mhz"), "p": positive("pcpu_freq_mhz")},
        "gpu": {"name": "Apple GPU", "power_w": gpu, "util": (min(100,positive("gpu_scaled_ratio") * 100) if positive("gpu_scaled_ratio") is not None else None), "clocks_graphics_mhz": positive("gpu_freq_mhz"), "source": "macmon IOReport"},
    }


LAUNCHD_DIRS = [("~/Library/LaunchAgents", "user"), ("/Library/LaunchAgents", "agent"), ("/Library/LaunchDaemons", "daemon")]


def launchd_jobs():
    """com.apple 以外の launchd ジョブ。plist から予定（間隔・日時・常駐）と実行ファイル名だけを読む（引数は読まない）。
    状態は自分のドメイン（gui/uid）の launchctl list で分かる分だけ。system ドメインの daemon は unknown。"""
    loaded = {}
    for line in run(["launchctl", "list"]).splitlines()[1:]:
        p = line.split("\t")
        if len(p) == 3:
            loaded[p[2]] = (p[0], p[1])
    jobs = []
    for d, scope in LAUNCHD_DIRS:
        dd = os.path.expanduser(d)
        try:
            names = sorted(os.listdir(dd))
        except OSError:
            continue
        for f in names:
            if not f.endswith(".plist"):
                continue
            path = os.path.join(dd, f)
            try:
                with open(path, "rb") as fh:
                    pl = plistlib.load(fh)
            except Exception:
                continue
            label = str(pl.get("Label") or f[:-6])
            if label.startswith("com.apple."):
                continue
            sched = []
            if "StartInterval" in pl:
                sched.append(f"{int(pl['StartInterval'])}秒ごと")
            if "StartCalendarInterval" in pl:
                ci = pl["StartCalendarInterval"]
                ci = ci if isinstance(ci, list) else [ci]
                sched.append("日時指定 " + "; ".join(",".join(f"{k}={v}" for k, v in sorted(x.items())) for x in ci[:3] if isinstance(x, dict)))
            if pl.get("RunAtLoad"):
                sched.append("起動時")
            if pl.get("KeepAlive"):
                sched.append("常駐")
            if pl.get("WatchPaths") or pl.get("QueueDirectories"):
                sched.append("ファイル監視")
            prog = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
            pid, status = loaded.get(label, (None, None))
            if scope != "user" and label not in loaded:
                state = "unknown"
            elif pid not in (None, "-"):
                state = "running"
            elif label in loaded:
                state = "loaded"
            else:
                state = "disabled" if pl.get("Disabled") else "not-loaded"
            last_exit = None
            if status not in (None, "-"):
                try:
                    last_exit = int(status)
                except ValueError:
                    pass
            jobs.append({"kind": "launchd", "id": label, "name": label, "scope": scope, "state": state,
                         "pid": int(pid) if pid not in (None, "-") else None, "last_result": last_exit,
                         "schedule": "、".join(sched) or "手動", "program": os.path.basename(str(prog)) if prog else None,
                         "plist": path if scope == "user" else None})
    return jobs


def exit_reason(target):
    """launchctl print の last exit reason（起動制約で止められた OS_REASON_CODESIGNING など）。読めなければ None"""
    for line in run(["launchctl", "print", target], timeout=4).splitlines():
        m = re.match(r"\s*last exit reason\s*=\s*(.+)$", line, re.I)
        if m:
            return m.group(1).strip()[:300]
    return None


def launchd_failing():
    out = run(["launchctl", "list"])
    bad = []
    for line in out.splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) == 3 and not parts[2].startswith("com.apple.") and parts[1] not in ("0", "-") and parts[0] == "-":
            bad.append({"label": parts[2], "exit": parts[1], "reason": None})
    # 失敗しているものだけ終了の理由を読む（多すぎるときは先頭 20 件）。1 件 4 秒の上限があるので、
    # 4 並列で読み、全体も 10 秒で打ち切る（遅い機体で調査全体の上限 90 秒に当たって結果をまるごと失わないため）
    uid = os.getuid()
    targets = bad[:20]
    if targets:
        ex = ThreadPoolExecutor(max_workers=4)
        futs = {ex.submit(exit_reason, f"gui/{uid}/{b['label']}"): b for b in targets}
        done, _ = wait(futs, timeout=10)
        for f in done:
            try:
                futs[f]["reason"] = f.result()
            except Exception:
                pass
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:  # Python 3.8 以前
            ex.shutdown(wait=False)
    return bad


# ---- ネットワークとセキュリティ（docs/observability.md の 6）----
# パケットの中身は取らない。接続のメタデータ（プロセス・アドレス・ポート）と OS の防御の状態、自動起動の一覧（名前と実行ファイル名）だけ。
# 台帳で "network": false の機体には `nonet` を渡し、この部分を丸ごと飛ばす。
NETSEC_BUDGET_S = 15.0  # この部分の合計の上限。各取得はさらに短い上限を持ち、残り時間で打ち切る
LAUNCHD_ALL = [("~/Library/LaunchAgents", "user"), ("/Library/LaunchAgents", "agent"), ("/Library/LaunchDaemons", "daemon")]
NET_PROTO = re.compile(r"^(tcp|udp)(4|6|46) ")


class NetsecError(Exception):
    pass


def remaining_timeout(deadline, cap):
    """残り予算を超えない timeout。予算切れを新しい猶予に置き換えない。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NetsecError("skipped: time budget")
    return min(cap, remaining)


def run_checked(cmd, timeout):
    """打ち切り・失敗を例外にする（取れなかったことを「空」と区別するため）"""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise NetsecError(f"timeout {timeout:.0f}s")
    except OSError as e:
        raise NetsecError(f"{type(e).__name__}: {e}")
    if r.returncode != 0 and not r.stdout:
        raise NetsecError(f"exit {r.returncode}: {r.stderr.strip()[:120]}")
    return r.stdout


def _hostport(s, v4):
    """tcp4 は 192.0.2.1:443・*:5000、tcp6 は fe80::1%en0.49241・*.5000（ポートの区切りが違う）"""
    i = s.rfind(":" if v4 else ".")
    if i < 0:
        return s, None
    p = s[i + 1:]
    return s[:i], (int(p) if p.isdigit() else None)


def _loopback(a):
    return a.startswith("127.") or a in ("::1", "localhost") or a.startswith("::ffff:127.")


VERSION_DIR = re.compile(r"^v?\d+(\.\d+)+([-+_][0-9A-Za-z.]+)?$")


def stable_name(path):
    """実行ファイルの名前。版の番号そのものが名前のもの（…/claude/versions/2.1.0 など）は、版の上の名前にする
    （更新のたびに「外と初めて通信したプロセス」にならないように）"""
    parts = [p for p in path.split("/") if p]
    name = parts[-1] if parts else ""
    if VERSION_DIR.match(name):
        for p in reversed(parts[:-1]):
            if p != "versions" and not VERSION_DIR.match(p):
                return p
    return name or None


def exe_name(pid, _lib=[]):
    """実行ファイルの名前（proc_pidpath の basename）。nettop の名前は 15 文字で切れ、ps の comm はプロセスが書き換えた題名
    （ssh の制御ソケットのハッシュ、node の next-server など）になるので、比べる鍵には実行ファイルの名前を使う"""
    try:
        if not _lib:
            import ctypes
            _lib.extend([ctypes.CDLL("/usr/lib/libproc.dylib"), ctypes.create_string_buffer(4096)])
        lib, buf = _lib
        if pid and lib.proc_pidpath(int(pid), buf, 4096) > 0:
            return stable_name(buf.value.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 取れなければ nettop の名前を使う
        pass
    return None


def parse_nettop(text, name_of):
    """nettop -L 1 -n -x -J state の出力から、待ち受け（TCP の Listen と、相手の無い UDP）と、確立した TCP の (プロセス, 宛先, ポート) の数を作る。
    行の形: プロセスの行「名前.pid,,」のあとに、その接続の行「tcp4 192.0.2.1:50000<->198.51.100.7:443,Established,」が続く"""
    proc, pid = "?", None
    listen, conns, established = [], {}, []
    for line in text.splitlines():
        if not line or line.startswith(","):
            continue
        cols = line.rsplit(",", 2)
        head = cols[0]
        if not NET_PROTO.match(head):
            name, _, p = head.rpartition(".")
            pid = int(p) if p.isdigit() else None
            proc = name_of(pid) or name or head or "?"
            continue
        kind, _, rest = head.partition(" ")
        state = cols[1] if len(cols) > 1 else ""
        local, _, remote = rest.partition("<->")
        v4 = kind.endswith("4") and not kind.endswith("46")
        la, lp = _hostport(local, v4)
        ra, rp = _hostport(remote, v4)
        proto = kind[:3]
        if (proto == "tcp" and state == "Listen") or (proto == "udp" and remote in ("*:*", "*.*")):
            if lp:
                listen.append({"proto": proto, "addr": la, "port": lp, "pid": pid, "proc": proc})
        elif proto == "tcp" and state == "Established" and rp and not _loopback(ra):
            established.append((proc, ra, rp, lp))
    # 外向きだけ: 自分の待ち受けの番号で受けた接続は外から来たもの（相手の番号は毎回変わる）
    lports = {x["port"] for x in listen if x["proto"] == "tcp"}
    for proc_, ra, rp, lp in established:
        if lp not in lports:
            k = (proc_, ra, rp)
            conns[k] = conns.get(k, 0) + 1
    top = sorted(conns.items(), key=lambda x: (-x[1], x[0]))[:400]
    return listen[:600], [{"proc": k[0], "addr": k[1], "port": k[2], "n": n} for k, n in top]


def netsec():
    t0 = time.monotonic()
    c0 = time.thread_time()
    deadline = t0 + NETSEC_BUDGET_S
    res = {"v": 1, "listen": [], "outbound": [], "defense": {}, "persist": [], "errors": {}, "parts_ms": {}}

    def left(cap):
        return remaining_timeout(deadline, cap)

    def part(name, fn):
        if time.monotonic() >= deadline:
            res["errors"][name] = "skipped: time budget"
            return
        s = time.monotonic()
        try:
            fn()
        except Exception as e:  # noqa: BLE001 取れなかった理由を残し、ほかの部分は続ける
            res["errors"][name] = str(e)[:200] if isinstance(e, NetsecError) else f"{type(e).__name__}: {e}"[:200]
        res["parts_ms"][name] = int((time.monotonic() - s) * 1000)

    def connections():
        # nettop は root のプロセス（sshd・tailscaled など）も含めて全部見える（lsof は自分のプロセスだけ）
        listen, outbound = parse_nettop(run_checked(["nettop", "-L", "1", "-n", "-x", "-J", "state"], left(8)), exe_name)
        res["listen"], res["outbound"] = listen, outbound

    def firewall():
        out = run_checked(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], left(5))
        m = re.search(r"State = (\d)", out)
        res["defense"]["firewall"] = int(m.group(1)) if m else (0 if "disabled" in out else 1 if "enabled" in out else None)
        st = run_checked(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"], left(5))
        res["defense"]["stealth"] = True if " is on" in st else False if " is off" in st else None

    def gatekeeper():
        out = run_checked(["spctl", "--status"], left(5))
        res["defense"]["gatekeeper"] = True if "assessments enabled" in out else False if "assessments disabled" in out else None

    def xprotect():
        # macOS 15 以降は xprotect コマンドが版と入った日時を返す。無ければバンドルの版と更新日時
        ver, at = None, None
        if shutil.which("xprotect"):
            try:
                out = run_checked(["xprotect", "version"], left(5))
                m = re.search(r"Version:\s*(\S+)(?:\s+Installed:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}))?", out)
                if m:
                    ver = m.group(1)
                    if m.group(2):
                        at = int(datetime.strptime(m.group(2), "%Y-%m-%d %H:%M:%S %z").timestamp() * 1000)
            except NetsecError:
                pass
        if ver is None:
            for p in ("/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
                      "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"):
                try:
                    with open(p, "rb") as fh:
                        ver = str(plistlib.load(fh).get("CFBundleShortVersionString") or "") or None
                    at = int(os.path.getmtime(p) * 1000)
                    break
                except Exception:  # noqa: BLE001 次の場所を見る
                    continue
        if ver is None:
            raise NetsecError("XProtect の版が読めない")
        res["defense"]["xprotect_version"] = ver
        res["defense"]["xprotect_at"] = at

    def launchd():
        # com.apple.* も数える（本物の Apple のジョブは /System にあり、ここに置かれた com.apple.* は疑わしい）
        items = []
        for d, scope in LAUNCHD_ALL:
            dd = os.path.expanduser(d)
            try:
                names = sorted(os.listdir(dd))
            except FileNotFoundError:
                continue
            for f in names:
                if not f.endswith(".plist"):
                    continue
                label, prog = f[:-6], None
                try:
                    with open(os.path.join(dd, f), "rb") as fh:
                        pl = plistlib.load(fh)
                    label = str(pl.get("Label") or label)
                    prog = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
                except Exception:  # noqa: BLE001 読めない plist も「ある」ことは残す
                    pass
                items.append({"kind": "launchd", "key": f"{scope}:{label}", "program": os.path.basename(str(prog)) if prog else None})
        res["persist"] = items[:3000]

    part("listen", connections)
    part("firewall", firewall)
    part("gatekeeper", gatekeeper)
    part("xprotect", xprotect)
    part("launchd", launchd)
    res["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    res["cpu_ms"] = int((time.thread_time() - c0) * 1000)
    return res


def main():
    t0 = time.time()
    network = "nonet" not in sys.argv[1:]
    native_system = "--native-system" in sys.argv[1:]
    with ThreadPoolExecutor(max_workers=12) as ex:
        f_cpu = None if native_system else ex.submit(cpu_busy)
        f_mem = None if native_system else ex.submit(memory)
        f_ps = ex.submit(processes)
        f_ct = None if native_system else ex.submit(containers)
        f_pw = ex.submit(power)
        f_macmon = ex.submit(macmon_static)
        f_ld = ex.submit(launchd_failing)
        f_jobs = ex.submit(launchd_jobs)
        f_tm = None if native_system else ex.submit(lambda: "Running = 1" in run(["tmutil", "status"]))
        f_sp = None if native_system else ex.submit(lambda: run(["mdutil", "-s", "/"]).strip().splitlines()[-1:] or [""])
        skip_cache_sizes = "--skip-cache-sizes" in sys.argv[1:]
        f_dirs = [] if native_system or skip_cache_sizes else [ex.submit(dir_size_gb, d) for d in CACHE_DIRS]
        f_ns = ex.submit(netsec) if network else None
        # 他の調査と並べると計測が乱れるので、ベンチは最後に単独で回す
        if not native_system:
            data_vol = "/System/Volumes/Data" if os.path.exists("/System/Volumes/Data") else "/"
            f_avail = ex.submit(important_available, data_vol)
            du = shutil.disk_usage(data_vol)
        result = {"probe": "mac", "probe_version": 2}
        if not native_system:
            boot = re.search(r"sec = (\d+)", sysctl("kern.boottime"))
            result["host"] = {
                "hostname": socket.gethostname(),
                "os": "macOS " + run(["sw_vers", "-productVersion"]).strip(),
                "model": sysctl("hw.model"),
                "cpu": sysctl("machdep.cpu.brand_string"),
                "cores": int(sysctl("hw.ncpu") or 0),
                "p_cores": int(sysctl("hw.perflevel0.logicalcpu") or 0),
                "e_cores": int(sysctl("hw.perflevel1.logicalcpu") or 0),
                "uptime_h": round((time.time() - int(boot.group(1))) / 3600, 1) if boot else None,
            }
            result["load"] = [round(x, 2) for x in os.getloadavg()]
        if not native_system:
            eff = f_avail.result() or du.free
            # free_* は実効の空き（自動で空く分を含む）。raw_free_gb は statvfs の値
            result["disk"] = [{"mount": "/", "total_gb": round(du.total / 2**30), "free_gb": round(eff / 2**30),
                               "free_pct": round(eff / du.total * 100, 1), "raw_free_gb": round(du.free / 2**30)}]
        if f_cpu is not None:
            result["cpu_busy"] = f_cpu.result()
        if f_mem is not None:
            result["memory"] = f_mem.result()
        result["processes"] = f_ps.result()
        if f_ct is not None:
            result["containers"] = f_ct.result()
        result["power"] = f_pw.result()
        macmon = f_macmon.result()
        result["power"].update({k: v for k, v in macmon.items() if k not in ("gpu", "cpu_clusters_mhz")})
        result["cpu_clock"] = {"clusters_mhz": macmon.get("cpu_clusters_mhz"), "source": "macmon frequency residency sample" if macmon.get("available") else None}
        result["gpus"] = [gpu_memory(macmon.get("gpu") or {"name": "Apple GPU" if sysctl("hw.optional.arm64") == "1" else "GPU"},
                                     sysctl("hw.optional.arm64") == "1", int(time.time() * 1000))]
        result["launchd_failing"] = f_ld.result()
        result["jobs"] = f_jobs.result()
        if not native_system:
            result["time_machine_running"] = f_tm.result()
            result["spotlight"] = f_sp.result()[0].strip()
            result["cache_sizes_can_skip"] = True
            if skip_cache_sizes:
                result["cache_sizes_skipped"] = True
            else:
                result["caches"] = [r for r in (f.result() for f in f_dirs) if r]
        if f_ns:
            result["netsec"] = f_ns.result()
    skip_benchmark = "--skip-benchmark" in sys.argv[1:]
    result["bench"] = None if skip_benchmark else bench()
    if skip_benchmark:
        result["benchmark_skipped"] = True
    result["elapsed_s"] = round(time.time() - t0, 1)
    json.dump(result, sys.stdout, ensure_ascii=False)
    print()


if __name__ == "__main__":
    if sys.argv[1:] == ["--benchmark-only"]:
        print(json.dumps(bench()))
    else:
        main()
