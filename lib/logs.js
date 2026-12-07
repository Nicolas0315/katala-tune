// 各機体のログを前回の続きから取り込む。読み取り専用。
// 取り込みは (node, source, uid) で一意なので、同じ範囲を読み直しても重複しない（失敗したら次回やり直せばよい）。
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { lastJsonLine, SSH_OPTS, localShell, cmdShellRefusal } = require('./collect');
const { runWindowsLogs } = require('./windows-log-transport');
const netsec = require('./netsec');
const ledger = require('./ledger');
const { SOURCES, LOGIN_SOURCES, sourcesOf } = require('./log-sources');

const PROBES = path.join(__dirname, '..', 'probes');
const MAX_MESSAGE = 1000;
// 1行が表す実際の件数の上限（probe が同種の繰り返しを count にまとめて返す。壊れた値で DB の合計が桁あふれしないように）
const MAX_OCCURRENCES = 1_000_000_000;

// 秘密らしいものを伏せる。ログは機体の外へ出る前提で扱う
const REDACT = [
  [/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g, '<github-token>'],
  [/\bsk-[A-Za-z0-9_-]{16,}/g, '<api-key>'],
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '<aws-key>'],
  [/\bops_[A-Za-z0-9_-]{20,}/g, '<op-token>'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '<jwt>'],
  [/(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi, '$1 <redacted>'],
  [/\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)(\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1$2<redacted>'],
];

function redact(s) {
  let out = String(s ?? '');
  for (const [re, rep] of REDACT) out = out.replace(re, rep);
  return out.length > MAX_MESSAGE ? out.slice(0, MAX_MESSAGE) + '…' : out;
}

// 同種のログをまとめる鍵。GUID・16進・数字・パス・引用符の中身を伏せてからハッシュする
function fingerprint(source, provider, eventId, message) {
  const norm = String(message)
    .toLowerCase()
    .replace(/\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/g, '<guid>')
    .replace(/0x[0-9a-f]+/g, '<hex>')
    .replace(/[a-z]:\\[^\s"']+|\/(?:users|home|private|var|tmp|applications|library|system)\/[^\s"']*/g, '<path>')
    .replace(/"[^"]*"|'[^']*'/g, '<q>')
    .replace(/\d+(\.\d+)?/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 400);
  return crypto.createHash('sha1').update(`${source}|${provider ?? ''}|${eventId ?? ''}|${norm}`).digest('hex').slice(0, 16);
}

// probe が返す count（同じ形のログを代表1行にまとめたときの実際の件数）。無い・不正なら 1
function occurrencesOf(count) {
  const n = Number(count);
  return Number.isFinite(n) && n >= 1 ? Math.min(Math.floor(n), MAX_OCCURRENCES) : 1;
}

function normalize(source, rows) {
  return (rows || []).filter((r) => r && r.uid != null && r.ts).map((r) => {
    const message = redact(r.message || '');
    return {
      uid: String(r.uid).slice(0, 200), ts: Number(r.ts), level: ['critical', 'error', 'warn', 'info'].includes(r.level) ? r.level : 'info',
      provider: r.provider ? String(r.provider).slice(0, 120) : null, event_id: r.event_id != null ? String(r.event_id).slice(0, 60) : null,
      message, fingerprint: fingerprint(source, r.provider, r.event_id, message), occurrences: occurrencesOf(r.count),
    };
  });
}

// mac_auth・win_security はログインの記録（provider に送り元のアドレスを入れる。lib/netsec.js・docs/observability.md の 6）

function cursorArg(value) {
  const parsed = Number.parseInt(value ?? '0', 10);
  return Number.isSafeInteger(parsed) ? String(parsed) : '0';
}

function securityCursorArgs(value) {
  const m = /^(\d+)(?::(\d+))?$/.exec(String(value ?? '0').trim());
  if (!m) return ['0', '0'];
  try {
    const recordId = BigInt(m[1]);
    const at = BigInt(m[2] || 0);
    const max = 9223372036854775807n;
    return recordId <= max && at <= max ? [recordId.toString(), at.toString()] : ['0', '0'];
  } catch { return ['0', '0']; }
}

// 2つの取り込みの出力を1つにする（win_logs.ps1 の結果に win_security を足す）。ログオンの方が失敗したら、その元だけをエラーにする
function mergeLogons(main, logons) {
  const data = lastJsonLine(main.out);
  if (main.code !== 0 || !data?.sources) return main;
  const sec = logons.code === 0 ? lastJsonLine(logons.out)?.sources?.win_security : null;
  data.sources.win_security = sec || { error: (logons.err || logons.out || `exit ${logons.code}`).trim().slice(-400) };
  return { ...main, out: JSON.stringify(data) };
}

const sourceError = (src) => (src?.note === 'no-permission' ? 'no-permission' : null);

function validMacReport(data, logins) {
  const keys = logins ? ['mac_diag','mac_kernel','mac_auth'] : ['mac_diag','mac_kernel'];
  const natural = n => Number.isSafeInteger(n) && n >= 0;
  const errors = ['invalid log cursor','log show unavailable','log show failed or exceeded collection limits','diagnostic directory read failed','diagnostic reader unavailable'];
  return data?.schema === 'katala_mac_logs.v1' && data.implementation === 'rust' && data.probe === 'mac_logs'
    && data.sources && Object.keys(data.sources).length === keys.length && keys.every(key => {
      const s = data.sources[key];
      if (!s || typeof s !== 'object') return false;
      if ('error' in s) return Object.keys(s).length === 1 && errors.includes(s.error);
      return typeof s.cursor === 'string' && /^(0|[1-9][0-9]*)$/.test(s.cursor) && natural(Number(s.cursor))
        && natural(s.dropped) && (key !== 'mac_kernel' || natural(s.events))
        && Array.isArray(s.rows) && s.rows.length <= 300 && s.rows.every(r =>
          r && typeof r.uid === 'string' && r.uid.length > 0 && natural(r.ts) && typeof r.provider === 'string'
          && (r.event_id === null || typeof r.event_id === 'string') && typeof r.message === 'string'
          && ['info','warn','error','critical'].includes(r.level) && (key !== 'mac_kernel' || (natural(r.count) && r.count > 0)));
    });
}

function checkedWindowsReport(result, security) {
  if (result.code !== 0) return result;
  const invalid = { code: null, out: '', err: 'Invalid Windows log report' };
  let data;
  try { data = JSON.parse(result.out); } catch { return invalid; }
  const names = security ? ['win_security'] : ['win_system', 'win_application', 'neonmonitor'];
  if (data?.probe !== (security ? 'win_logons' : 'win_logs') || data.implementation !== 'rust'
    || !data.sources || Object.keys(data.sources).length !== names.length) return invalid;
  const decimal = s => /^(0|-?[1-9]\d{0,18})$/.test(s) && BigInt(s) >= (security ? 0n : -9223372036854775808n) && BigInt(s) <= 9223372036854775807n;
  const valid = names.every(name => {
    const src = data.sources[name];
    if (!src) return false;
    if (Object.hasOwn(src, 'error')) return ['no-permission', 'event-log-read-failed', 'event-log-render-failed', 'neon-read-failed', 'account-directory-unavailable'].includes(src.error);
    const fields = typeof src.cursor === 'string' ? src.cursor.split(':') : [];
    return fields.length >= 1 && fields.length <= (security ? 2 : 1) && fields.every(decimal)
      && Number.isSafeInteger(src.dropped) && src.dropped >= 0 && Array.isArray(src.rows) && src.rows.every(row =>
        row && typeof row.uid === 'string' && row.uid.length && Number.isSafeInteger(row.ts) && row.ts !== 0
        && typeof row.message === 'string' && ['critical', 'error', 'warn', 'info'].includes(row.level)
        && typeof row.provider === 'string' && (row.event_id == null || typeof row.event_id === 'string'));
  });
  return valid ? result : invalid;
}

async function fetchLogs(node, cursors, deps) {
  const runWindows = deps.runWindows || runWindowsLogs;
  const c = (s) => cursorArg(cursors[s]);
  const logins = netsec.loginsEnabled(node);
  if (node.os === 'macos') {
    const shellRefusal = cmdShellRefusal(node);
    if (shellRefusal) return { code: 9, out: '', err: shellRefusal };
    const args = ['logs-local', c('mac_diag'), c('mac_kernel'), c('mac_auth'), logins ? 'auth' : 'nonet'];
    const helper = path.join(require('node:os').homedir(), '.katala-tune', 'bin', 'tune');
    const runCmd = deps.run || ((cmd, argv, options) => new Promise(resolve => {
      require('node:child_process').execFile(cmd, argv, {timeout: options.timeoutMs, maxBuffer: 4 * 1024 * 1024, windowsHide: true},
        (error, out, err) => resolve({code: error ? error.code : 0, out, err}));
    }));
    const res = node.local
      ? await runCmd(helper, args, { timeoutMs: 60000 })
      : await runCmd('ssh', [...SSH_OPTS, node.alias, 'exec ~/.katala-tune/bin/tune ' + args.join(' ')], { timeoutMs: 60000 });
    const data = lastJsonLine(res.out);
    if (res.code === 0 && validMacReport(data, logins)) return {code: 0, out: JSON.stringify(data), err: ''};
    const missing = [2,126,127].includes(res.code) || (!res.out.trim() && res.err.trimStart().startsWith('使い方: tune <'))
      || (node.local && (res.code == null || res.code === 'ENOENT') && !fs.existsSync(helper));
    return { code: 1, out: '', err: missing ? 'native_cli_update_required' : 'mac_log_collection_failed' };
  }
  const invoke = async (mode, numbers) => {
    const args = [mode, ...numbers];
    const options = { input: '', timeoutMs: 90000 };
    if (node.local) {
      const helper = path.join(process.env.KATALA_TUNE_DATA_DIR || path.join(require('node:os').homedir(), '.katala-tune'), 'bin', 'tune-agent.exe');
      return checkedWindowsReport(await runWindows(helper, args, options), mode === 'logs-logons');
    }
    const words = args.join(' ');
    const fixed = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $p=Join-Path $env:USERPROFILE '.katala-tune/bin/tune-agent.exe'; & $p " + words + "; exit $LASTEXITCODE";
    const command = ['cmd', 'powershell'].includes(String(node.ssh_shell || '').toLowerCase())
      ? 'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from(fixed, 'utf16le').toString('base64')
      : 'exec ~/.katala-tune/bin/tune-agent.exe ' + words;
    return checkedWindowsReport(await runWindows('ssh', [...SSH_OPTS, node.alias, command], options), mode === 'logs-logons');
  };
  const events = invoke('logs-events', [c('win_system'), c('win_application'), c('neonmonitor')]);
  if (!logins) return events;
  const [main, security] = await Promise.all([events, invoke('logs-logons', securityCursorArgs(cursors.win_security))]);
  return mergeLogons(main, security);
}

// 取り込み元が「対象外」「ログ無し」のときの note（取れたが 0 件なのは、静かなのではなく見るものが無いから。ただし「未導入」とは断定しない）
// 実行したアカウントの %APPDATA% に無いだけで、未導入とは限らない。旧版の 'not-installed' は同じ意味として受ける
const SOURCE_NOTES = { 'not-found-for-account': 'このアカウントでは見つからない', 'no-guard-log': 'ログ無し' };
const LEGACY_NOTES = { 'not-installed': 'not-found-for-account' };
const sourceNote = (src) => {
  const n = typeof src?.note === 'string' ? (Object.hasOwn(LEGACY_NOTES, src.note) ? LEGACY_NOTES[src.note] : src.note) : null;
  return n !== null && Object.hasOwn(SOURCE_NOTES, n) ? n : null;
};

// 1台分を取り込む。戻り値は source ごとの { inserted, fetched, dropped, error }（fetched は行数、events は probe が見た実際の件数）
async function syncNode(db, node, deps = {}) {
  // 運用対象でない機体には接続せず、取り込みの失敗（cursor の error）も作らない
  const refused = ledger.refusal(node);
  if (refused) return { node_id: node.id, skipped: true, sources: {}, meta: {}, reason: refused };
  const sources = sourcesOf(node);
  const cursors = Object.fromEntries(sources.map((s) => [s, db.cursor(node.id, s)?.cursor ?? null]));
  const res = await fetchLogs(node, cursors, deps);
  const data = lastJsonLine(res.out);
  const summary = { node_id: node.id, sources: {}, meta: {} };
  if (res.code !== 0 || !data?.sources) {
    const err = (res.err || res.out || `exit ${res.code}`).trim().slice(-400);
    for (const s of sources) db.cursorError(node.id, s, err);
    summary.error = err;
    return summary;
  }
  for (const s of sources) {
    const src = data.sources[s];
    if (!src || src.error) { db.cursorError(node.id, s, src?.error || 'no data'); summary.sources[s] = { error: src?.error || 'no data' }; continue; }
    const rows = normalize(s, Array.isArray(src.rows) ? src.rows : src.rows ? [src.rows] : []);
    const inserted = db.insertLogs(node.id, s, rows);
    const noteError = sourceError(src);
    if (noteError) db.cursorError(node.id, s, noteError);
    else db.cursorOk(node.id, s, src.cursor ?? null, rows.length, src.dropped || 0, sourceNote(src));
    summary.sources[s] = { fetched: rows.length, inserted, dropped: src.dropped || 0, note: src.note, ...(src.events ? { events: src.events } : {}), ...(noteError ? { error: noteError } : {}) };
    if (src.meta) summary.meta[s] = src.meta;
  }
  return summary;
}

async function syncAll(db, nodes, onResult) {
  return Promise.all(ledger.partition(nodes).targets.map(async (n) => {
    const r = await syncNode(db, n).catch((e) => ({ node_id: n.id, error: String(e) }));
    onResult?.(r);
    return r;
  }));
}

// ログから所見を作る（直近7日）。rules.analyze の結果に足して使う
function logFindings(db, nodeId, now = Date.now()) {
  const rows = db.logCounts(nodeId, now - 7 * 86400e3);
  const sum = (pred) => rows.filter(pred).reduce((s, r) => s + r.n, 0);
  const out = [];
  const whea = sum((r) => r.provider === 'Microsoft-Windows-WHEA-Logger');
  if (whea) out.push({ id: 'log-whea', severity: whea >= 5 ? 'critical' : 'warn', category: 'stability', title: `ハードウェアエラー（WHEA）が7日で ${whea} 件`, detail: 'System ログの Microsoft-Windows-WHEA-Logger', advice: 'CPU・メモリ・PCIe の訂正／訂正不能エラー。メモリの XMP を切る、枚数を減らす、MemTest86 で切り分ける。', log_query: { node_id: nodeId, q: 'WHEA' } });
  const tdr = sum((r) => r.provider === 'Display' && r.event_id === '4101') + sum((r) => r.provider === 'nvlddmkm');
  if (tdr) out.push({ id: 'log-gpu-reset', severity: 'warn', category: 'stability', title: `GPU ドライバのリセット・エラーが7日で ${tdr} 件`, detail: 'Display 4101 / nvlddmkm', advice: 'GPU ドライバのタイムアウト。ドライバの入れ直し（DDU）、オーバークロックの解除、電源容量を確認する。', log_query: { node_id: nodeId, q: 'nvlddmkm OR Display' } });
  const lowmem = sum((r) => r.provider === 'Microsoft-Windows-Resource-Exhaustion-Detector');
  if (lowmem) out.push({ id: 'log-lowmem', severity: 'warn', category: 'memory', title: `メモリ枯渇の警告が7日で ${lowmem} 件`, detail: 'Resource-Exhaustion-Detector 2004', advice: 'コミットが上限に達しかけた。どのプロセスが使っていたかはメッセージに出ている。ページファイルの拡大か大口の整理。', log_query: { node_id: nodeId, q: 'Resource' } });
  // volmgr の 161・162 は BSOD の後のクラッシュダンプ作成の記録（ディスクの故障ではない。停止そのものは安定性で数える）
  const dumpRecord = (r) => r.provider === 'volmgr' && ['161', '162'].includes(r.event_id);
  const disk = sum((r) => /^(disk|Ntfs|stornvme|storahci|volmgr)$/.test(r.provider || '') && r.level !== 'info' && !dumpRecord(r));
  if (disk) out.push({ id: 'log-disk', severity: 'warn', category: 'disk', title: `ディスク・ファイルシステムのエラーが7日で ${disk} 件`, detail: 'disk / Ntfs / stornvme', advice: 'SMART を確認し、バックアップを先に取る。ケーブルや M.2 の接触も疑う。', log_query: { node_id: nodeId, q: 'disk OR Ntfs OR stornvme' } });
  // 1000: Application Error、1002: Application Hang、1026: .NET Runtime の未処理例外
  const crashes = sum((r) => (r.source === 'win_application' && ['1000', '1002', '1026'].includes(r.event_id)) || (r.source === 'mac_diag' && ['crash', 'hang', 'spin'].includes(r.event_id)));
  if (crashes >= 3) out.push({ id: 'log-crashes', severity: crashes >= 15 ? 'warn' : 'info', category: 'stability', title: `アプリのクラッシュ・ハングが7日で ${crashes} 件`, detail: 'Application Error 1000 / Hang 1002、DiagnosticReports', advice: 'ログ画面の「同種ログ」で、どのアプリが繰り返しているかを見る。', log_query: { node_id: nodeId, level: 'error' } });
  const panics = sum((r) => r.event_id === 'kernel panic');
  if (panics) out.push({ id: 'log-panic', severity: 'critical', category: 'stability', title: `カーネルパニックが7日で ${panics} 件`, detail: 'DiagnosticReports', advice: '直前に入れた拡張・周辺機器・OS 更新を疑う。パニックログの panicString を確認する。', log_query: { node_id: nodeId, q: 'panic' } });
  const jetsam = sum((r) => r.event_id === 'jetsam (memory)');
  if (jetsam) out.push({ id: 'log-jetsam', severity: 'warn', category: 'memory', title: `メモリ不足でアプリが落とされた記録が7日で ${jetsam} 件`, detail: 'jetsam', advice: 'メモリの大口を減らす。', log_query: { node_id: nodeId, q: 'jetsam' } });
  const neonKill = sum((r) => r.source === 'neonmonitor' && r.level !== 'info');
  if (neonKill) out.push({ id: 'log-neon', severity: 'warn', category: 'memory', title: `NeonMonitor の自動保護が7日で ${neonKill} 回動いた`, detail: 'guard.log の警告・強制終了・失敗', advice: '逼迫が繰り返している。強制終了で落ちたアプリが無いか確認し、根本の大口を減らす。', log_query: { node_id: nodeId, source: 'neonmonitor' } });
  // サービスの起動失敗・異常終了（7000/7009/7023/7031/7034）。正常な停止（6006）の直前60秒の分は probe が info にする
  // （再起動のたびに sshd が 7031 を出す。PowerShell/Win32-OpenSSH#2171）ので数えない
  const svc = sum((r) => r.provider === 'Service Control Manager' && ['7000', '7009', '7023', '7031', '7034'].includes(r.event_id) && r.level !== 'info');
  if (svc >= 3) out.push({ id: 'log-service', severity: 'warn', category: 'stability', title: `サービスの起動失敗・異常終了が7日で ${svc} 件`, detail: 'Service Control Manager 7000/7009/7023/7031/7034', advice: 'どのサービスかはログに出ている。セキュリティ製品（Defender など）なら、保護が止まっている可能性があるので先に直す。', log_query: { node_id: nodeId, q: '"Service Control Manager"' } });
  // 同じエラーの洪水（24時間で200件以上）。クラッシュと再起動の繰り返しや、ログの出し過ぎを見つける
  for (const t of db.topSignatures(nodeId, now - 86400e3, 2).filter((x) => x.n >= 200)) {
    out.push({ id: `log-flood-${t.fingerprint}`, severity: 'warn', category: 'background', title: `同じエラーが24時間で ${t.n} 件繰り返している（${t.provider || t.source}）`, detail: t.sample.replace(/\s+/g, ' ').slice(0, 160), advice: '起動と失敗を繰り返しているか、ログを出し過ぎている。どちらも CPU とディスクを使い続ける。出している側の設定を直すか止める。', log_query: { node_id: nodeId, q: t.provider ? `"${t.provider.replace(/"/g, '')}"` : '' } });
  }
  out.push(...loginFindings(db, nodeId, now));
  const dropped = db.droppedTotal(nodeId);
  if (dropped >= 1000) out.push({ id: 'log-dropped', severity: 'info', category: 'background', title: `ログが多すぎて ${dropped} 件を取り込めなかった`, detail: '1回の取り込みは1か所あたり、同じ形のものをまとめた300行まで（まとめた繰り返しは件数に数えている）', advice: '上の「同じエラーの繰り返し」を直すと収まる。', log_query: { node_id: nodeId } });
  return out;
}

// ログインの記録（mac_auth・win_security）から。失敗は24時間、外部のアドレスからの成功は7日で見る
function loginFindings(db, nodeId, now) {
  const out = [];
  const bySource = (rows) => {
    const m = new Map();
    for (const r of rows) m.set(r.provider ?? '', (m.get(r.provider ?? '') || 0) + r.n);
    return [...m.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  };
  const fails = db.logCounts(nodeId, now - 86400e3).filter((r) => LOGIN_SOURCES.includes(r.source) && (r.event_id === '4625' || r.event_id === 'ssh-fail'));
  const n = fails.reduce((s, r) => s + r.n, 0);
  if (n > 0) {
    const src = bySource(fails);
    const pub = src.filter(([a]) => netsec.isPublic(a)).reduce((s, [, k]) => s + k, 0);
    const sev = n >= netsec.LOGIN_CRIT ? 'critical' : n >= netsec.LOGIN_WARN ? 'warn' : pub > 0 ? 'info' : null;
    if (sev) {
      out.push({
        id: 'log-login-fail', severity: sev, category: 'security', title: `ログインの失敗が24時間で ${n} 件（送り元 ${src.length} か所${pub ? `、うち外部のアドレスから ${pub} 件` : ''}）`,
        detail: src.slice(0, 5).map(([a, k]) => `${a || '-'} ×${k}`).join('、') + (src.length > 5 ? ' ほか' : ''),
        advice: '総当たりの疑い。外から届く口（ssh・リモートデスクトップ）を閉じるか、Tailscale など内側の経路だけで受ける。パスワードでのログインを止め、鍵だけにする。この画面からは変更しない。',
        log_query: { node_id: nodeId, source: fails.some((r) => r.source === 'win_security') ? 'win_security' : 'mac_auth' },
      });
    }
  }
  const oks = db.logCounts(nodeId, now - 7 * 86400e3).filter((r) => r.source === 'win_security' && r.event_id === '4624' && netsec.isPublic(r.provider));
  const k = oks.reduce((s, r) => s + r.n, 0);
  if (k > 0) {
    const src = bySource(oks);
    out.push({
      id: 'log-login-public', severity: 'warn', category: 'security', title: `外部のアドレスからのログイン成功が7日で ${k} 件`,
      detail: src.slice(0, 5).map(([a, c]) => `${a} ×${c}`).join('、') + (src.length > 5 ? ' ほか' : ''),
      advice: '自分の操作か確かめる。覚えが無ければパスワードを変え、外から届く口を閉じる。', log_query: { node_id: nodeId, source: 'win_security' },
    });
  }
  return out;
}

module.exports = { SOURCE_NOTES, sourceNote, occurrencesOf, syncNode, syncAll, logFindings, redact, fingerprint, normalize, SOURCES, LOGIN_SOURCES, sourcesOf, sourceError, mergeLogons };
