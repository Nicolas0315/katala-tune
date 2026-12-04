// 操作の効果の判定（#35）。操作前の基準と操作後の測定を比べ、改善・変化なし・悪化・実効待ち・未測定を返す。副作用なし。
// tune-core の action_effect と同じ判定（共有 fixture: crates/tune-core/tests/fixtures/action-effect.json）。
'use strict';
// better: 値が上がるのが良いか（up）下がるのが良いか（down）。tol: 誤差とみなす幅（同じ単位）
const METRICS = [
  { key: 'mem_available_pct', path: ['memory', 'available_pct'], better: 'up', tol: 3, unit: 'pt', label: '空きメモリ' },
  { key: 'swap_used_gb', path: ['memory', 'swap_used_gb'], better: 'down', tol: 0.5, unit: 'GB', label: 'swap' },
  { key: 'commit_pct', path: ['memory', 'commit_pct'], better: 'down', tol: 3, unit: 'pt', label: 'コミット' },
  { key: 'cpu_busy', path: ['cpu_busy'], better: 'down', tol: 10, unit: 'pt', label: 'CPU' },
];
const MIN_AFTER = 2; // 再読込直後の揺れを1回の測定で判定しない
// 小数の引き算の誤差（1.7→2.2 が 0.5000000000000002 になるなど）で、誤差幅ちょうどの変化を改善・悪化にしない
const EPS = 1e-9;
const VERDICTS = ['improved', 'unchanged', 'worsened', 'pending', 'missing'];

const read = (snap, path) => {
  let v = snap;
  for (const k of path) v = v && typeof v === 'object' ? v[k] : undefined;
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
};
function median(xs) {
  const s = xs.toSorted((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// before: 操作前の snapshot（data）、after: 操作後の snapshot の配列（測定の順）、effective: 設定が実効しているか（再起動・再読込待ちなら false）
function judgeEffect({ before, after, effective = true } = {}) {
  const samples = Array.isArray(after) ? after.filter((s) => s && typeof s === 'object' && !Array.isArray(s)) : [];
  const metrics = [];
  for (const m of METRICS) {
    const b = before && typeof before === 'object' ? read(before, m.path) : null;
    const xs = samples.map((s) => read(s, m.path)).filter((x) => x !== null);
    if (b === null || xs.length < MIN_AFTER) { metrics.push({ key: m.key, before: b, after: xs.length ? median(xs) : null, samples: xs.length, delta: null, change: 'missing' }); continue; }
    const a = median(xs);
    const delta = a - b;
    const good = m.better === 'up' ? delta : -delta;
    metrics.push({ key: m.key, before: b, after: a, samples: xs.length, delta, change: good > m.tol + EPS ? 'improved' : good < -(m.tol + EPS) ? 'worsened' : 'unchanged' });
  }
  const has = (c) => metrics.some((x) => x.change === c);
  let verdict, reason = null;
  if (effective === false) { verdict = 'pending'; reason = 'not_effective'; }
  else if (samples.length < MIN_AFTER) { verdict = 'pending'; reason = 'settling'; }
  else if (!metrics.some((x) => x.change !== 'missing')) { verdict = 'missing'; reason = 'no_comparable_metric'; }
  else verdict = has('worsened') ? 'worsened' : has('improved') ? 'improved' : 'unchanged';
  return { verdict, reason, metrics };
}

// 画面の表示。tone は green / gray / red / orange。renderer/app.js と tune-gpui は同じ文言を出す
const LABEL = {
  improved: ['効果あり', 'green'],
  unchanged: ['変化なし', 'gray'],
  worsened: ['悪化', 'red'],
  missing: ['効果未測定', 'gray'],
};
function effectLabel(effect) {
  const v = effect?.verdict;
  if (v === 'pending') return effect.reason === 'not_effective' ? { label: '未実効（再起動・再読込待ち）', tone: 'orange' } : { label: '効果を測定中', tone: 'gray' };
  return LABEL[v] ? { label: LABEL[v][0], tone: LABEL[v][1] } : null;
}
// 判定が改善・悪化のとき、改善・悪化した指標だけを「空きメモリ +12pt」の形で並べる。小数1桁（絶対値で丸め、符号は別に付ける）
const r1 = (x) => Math.round(x * 10) / 10;
function effectSummary(effect) {
  const parts = [];
  // 実効待ち・測定中の差は、操作の効果としては見せない
  if (effect?.verdict !== 'improved' && effect?.verdict !== 'worsened') return '';
  for (const m of Array.isArray(effect?.metrics) ? effect.metrics : []) {
    const def = METRICS.find((d) => d.key === m?.key);
    if (!def || (m.change !== 'improved' && m.change !== 'worsened') || !Number.isFinite(m.delta)) continue;
    parts.push(`${def.label} ${m.delta < 0 ? '-' : '+'}${r1(Math.abs(m.delta))}${def.unit}`);
  }
  return parts.join('・');
}

// 実行記録の画面用。効果が無い記録は effect_view も null
const withEffectView = (a) => {
  const label = a?.effect ? effectLabel(a.effect) : null;
  return { ...a, effect_view: label ? { ...label, summary: effectSummary(a.effect) } : null };
};

module.exports = { judgeEffect, effectLabel, effectSummary, withEffectView, METRICS, MIN_AFTER, VERDICTS };
