// 道具の棚卸し: 各機体に入っているソフトウェア（パッケージ・アプリ・開発ツール）を集め、機体をまたいだ一覧にする。
// 読み取り専用。調査は Macの固定CLI・probes/win_inventory.ps1（インストール先を直接読むだけ）。
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { run, lastJsonLine, localShell, SSH_OPTS, cmdShellRefusal, classifyFailure } = require('./collect');
const ledger = require('./ledger');
const { validNativeReport } = require('./native-inventory');

const PROBES = path.join(__dirname, '..', 'probes');
// 種類ごとの表示名。種類は「どこから入ったか」で、同じ道具が複数の種類に出ることがある（brew と app など）
const SOURCES = {
  brew: 'Homebrew', cask: 'Homebrew Cask', app: 'アプリ', mise: 'mise', uv: 'uv tool', cargo: 'cargo', npm: 'npm -g',
  winreg: 'インストール済み', scoop: 'Scoop', choco: 'Chocolatey', bin: '単体の CLI', platform: '基盤',
};

async function inventoryNode(node, { run: runCmd = run } = {}) {
  const refused = ledger.refusal(node);
  if (refused) return { node_id: node.id, ok: false, skipped: true, error: refused, wall_s: 0, at: Date.now() };
  const shellRefusal = cmdShellRefusal(node);
  if (shellRefusal) return { node_id: node.id, ok: false, error: shellRefusal, wall_s: 0, at: Date.now() };
  const started = Date.now();
  let res, data;
  if (node.os === 'macos') {
    const helper = path.join(require('node:os').homedir(), '.katala-tune', 'bin', 'tune');
    res = node.local
      ? await runCmd(helper, ['inventory-local'], { timeoutMs: 60000 })
      : await runCmd('ssh', [...SSH_OPTS, node.alias, 'exec ~/.katala-tune/bin/tune inventory-local'], { timeoutMs: 60000 });
    const missing = [2,126,127].includes(res.code) || (!res.out.trim() && res.err.trimStart().startsWith('使い方: tune <'))
      || (node.local && res.code == null && !fs.existsSync(helper));
    data = lastJsonLine(res.out);
    if (res.code !== 0 || !validNativeReport(data, 'macos')) {
      return { node_id: node.id, ok: false, error: missing ? 'native_cli_update_required' : 'inventory_collection_failed', wall_s: (Date.now()-started)/1000, at: Date.now() };
    }
  } else {
    const helper = path.join(process.env.KATALA_TUNE_DATA_DIR || path.join(require('node:os').homedir(), '.katala-tune'), 'bin', 'tune-agent.exe');
    const ps = "$p=Join-Path $env:USERPROFILE '.katala-tune/bin/tune-agent.exe'; if (!(Test-Path -LiteralPath $p -PathType Leaf)) {exit 127}; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); & $p inventory; exit $LASTEXITCODE";
    const native = node.ssh_shell?.toLowerCase() === 'powershell'
      ? 'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from(ps, 'utf16le').toString('base64')
      : 'exec ~/.katala-tune/bin/tune-agent.exe inventory';
    res = node.local
      ? await run(helper, ['inventory'], { timeoutMs: 90000 })
      : await run('ssh', [...SSH_OPTS, node.alias, native], { timeoutMs: 90000 });
    if ([2, 126, 127].includes(res.code) || (node.local && !fs.existsSync(helper))) {
      const timeoutMs = Math.max(1, 90000 - (Date.now() - started));
      const script = fs.readFileSync(path.join(PROBES, 'win_inventory.ps1'));
      if (node.local) res = await localShell.powershellFile(script, '', timeoutMs);
      else {
        const loader = '& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))))';
        const command = 'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from(loader, 'utf16le').toString('base64');
        const input = Buffer.from(script.toString('utf8').replace(/^\uFEFF/, '')).toString('base64') + '\n';
        res = await run('ssh', [...SSH_OPTS, node.alias, command], { input, timeoutMs });
      }
    } else {
      const report = lastJsonLine(res.out);
      if (res.code !== 0 || !validNativeReport(report, 'windows')) {
        return { node_id: node.id, ok: false, error: res.code === 0 ? 'invalid_inventory_report' : classifyFailure(res), wall_s: (Date.now() - started) / 1000, at: Date.now() };
      }
    }
  }
  data ??= lastJsonLine(res.out);
  const wall_s = (Date.now() - started) / 1000;
  if (!data || !Array.isArray(data.items)) {
    return { node_id: node.id, ok: false, error: (res.err || res.out || `exit ${res.code}`).trim().slice(-800), wall_s, at: Date.now() };
  }
  // failed_sources: 取り方が失敗した種類。保存のとき、その種類は前回の一覧を残す（空と見なして削除にしない）
  return { node_id: node.id, ok: true, implementation: data.implementation === 'rust' ? 'rust' : 'legacy_powershell', items: normalizeItems(data.items), errors: data.errors || [], failedSources: data.failed_sources || [], wall_s, at: Date.now() };
}

// 種類と名前で一意にし、空の名前を捨てる。版は文字列に揃える
function normalizeItems(items) {
  const seen = new Map();
  for (const it of items || []) {
    const name = String(it?.name ?? '').trim();
    const source = String(it?.source ?? '').trim();
    if (!name || !source) continue;
    const key = `${source}\u0000${name}`;
    if (seen.has(key)) continue;
    const { source: _s, name: _n, version, explicit, ...extra } = it;
    seen.set(key, { source, name, version: version == null || version === '' ? null : String(version), explicit: explicit !== false, extra: Object.keys(extra).length ? extra : null });
  }
  return [...seen.values()];
}

// 機体をまたいで同じ道具をまとめるための鍵。Do-gu の slug に寄せられればそれを使い、無ければ名前を正規化する
const normName = (s) => String(s).toLowerCase()
  .replace(/\.app$/, '')
  .replace(/\s*\((?:x64|x86|arm64|64-bit|32-bit|user|machine|system)\)\s*/g, ' ')
  .replace(/\s+v?\d+(?:\.\d+)+\S*$/, '')
  .replace(/[^\p{L}\p{N}]+/gu, '');

function groupKey(item, matchSlug) {
  const slug = matchSlug?.(item);
  return slug ? `dogu:${slug}` : `name:${normName(item.name)}`;
}

// 機体×道具の表。drift は「共通の版（先頭の数字の並び）を1つも持たない機体の組がある」とき（同じ機体の中の書き方の違い・OS ごとの接尾辞は数えない）
function matrix(rows, { matchSlug, explicitOnly = true } = {}) {
  const groups = new Map();
  for (const r of rows) {
    if (r.removed_at) continue;
    if (explicitOnly && !r.explicit) continue;
    const key = groupKey(r, matchSlug);
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { key, name: r.name, slug: key.startsWith('dogu:') ? key.slice(5) : null, sources: new Set(), nodes: {} }));
    g.sources.add(r.source);
    const cell = (g.nodes[r.node_id] ||= { versions: [], sources: [] });
    if (r.version && !cell.versions.includes(r.version)) cell.versions.push(r.version);
    if (!cell.sources.includes(r.source)) cell.sources.push(r.source);
  }
  // 版は先頭の数字の並び（2.51.0.windows.1 → 2.51.0、Cask の 1.2,34 → 1.2）で比べる。数字で始まらなければそのまま
  const core = (v) => (String(v).match(/^\d+(?:\.\d+)*/) || [String(v)])[0];
  return [...groups.values()].map((g) => {
    const sets = Object.values(g.nodes).map((c) => new Set(c.versions.map(core))).filter((x) => x.size);
    const drift = sets.some((a, i) => sets.slice(i + 1).some((b) => ![...a].some((v) => b.has(v))));
    return { ...g, sources: [...g.sources], node_count: Object.keys(g.nodes).length, drift };
  }).sort((a, b) => b.node_count - a.node_count || a.name.localeCompare(b.name));
}

module.exports = { inventoryNode, normalizeItems, normName, matrix, SOURCES };
