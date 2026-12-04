// 保存済みの時間ベースライン（lib/saved-baseline.js）から所見を作る。副作用なし。
// ベースラインが未成熟・読めない・平常内のときは所見を出さない（誤報を避ける）。tune-core の baseline_findings と同じ判定。
'use strict';
const METRICS = ['cpu', 'mem', 'commit'];
const LABEL = { cpu: 'CPU 使用率', mem: 'メモリ使用率', commit: 'コミット（仮想メモリ）使用率' };
const CATEGORY = { cpu: 'cpu', mem: 'memory', commit: 'memory' };
const STATES = new Set(['elevated', 'rising', 'elevated_and_rising']);
// 小数1桁。正の値だけを表示するので、四捨五入の向きは JS と Rust で揃う
const r1 = (x) => Math.round(x * 10) / 10;
const RISING_ADVICE = '使用量の推移も増え続けているならメモリリークの疑いがあるので、増えているプロセスを確かめ、そのアプリの再起動や更新で戻るかを見る（自動では何もしない）。使用量が横ばいなら、いつもは下がる時間帯に下がっていないだけのこともある。';
const count = (x) => (Number.isSafeInteger(x) && x >= 0 ? x : null);

function fromReport(report) {
  const metric = report?.metric;
  if (!METRICS.includes(metric) || !STATES.has(report.state)) return null;
  const elevated = report.state !== 'rising';
  const rising = report.state !== 'elevated';
  const hours = count(report.evidence?.elevated_hours);
  const trend = report.evidence?.trend || {};
  const slope = trend.slope_pp_per_hour, change = trend.change_pp;
  const days = count(report.coverage?.history_days), history = count(report.coverage?.history_hours);
  if (elevated && hours === null) return null;
  if (rising && (metric === 'cpu' || !Number.isFinite(slope) || !Number.isFinite(change) || slope <= 0 || change <= 0)) return null;
  if (days === null || history === null) return null;
  const parts = [];
  if (elevated) parts.push(`直近6時間のうち${hours}時間が、同じ曜日・時間帯（UTC・4時間枠）の平常の90パーセンタイルより15ポイント以上高い`);
  if (rising) parts.push(`平常の中央値との差が直近24時間で +${r1(change)} ポイント（傾きの中央値 毎時 +${r1(slope)} ポイント）`);
  const advice = [];
  if (elevated) advice.push('いつもと違う処理・更新・常駐が動いていないか、プロセスの上位を確かめる。学習やビルドなど予定した負荷なら問題ない。');
  if (rising) advice.push(RISING_ADVICE);
  // rising は「平常の中央値との差」の増加。使用量が横ばいでも平常が下がる時間帯なら差は広がるので、使用量の増加とは書かない
  const title = elevated && rising ? `${LABEL[metric]}がいつもより高く、平常との差も広がっている`
    : elevated ? `${LABEL[metric]}がいつもの同じ時間帯より高い` : `${LABEL[metric]}の平常との差が1日かけて広がっている`;
  return {
    id: `baseline-${metric}`,
    severity: rising ? 'warn' : 'info',
    category: CATEGORY[metric],
    title,
    detail: `${parts.join('。')}。過去${days}日・${history}時間の記録と比べた結果。`,
    advice: advice.join(''),
    baseline: { metric, state: report.state, elevated_hours: hours, slope_pp_per_hour: rising ? slope : null, change_pp: rising ? change : null, history_days: days, history_hours: history },
  };
}

// reports: metric ごとの readBaseline の結果。順序は METRICS に揃える
function findingsFromReports(reports) {
  const list = Array.isArray(reports) ? reports : [];
  const out = [];
  for (const metric of METRICS) {
    const f = fromReport(list.find((r) => r?.metric === metric));
    if (f) out.push(f);
  }
  return out;
}

// db.metricsBaseline で3指標を読み、所見にする。読めない指標は所見を出さない
function baselineFindings(db, nodeId, now = Date.now()) {
  const reports = [];
  for (const metric of METRICS) {
    try { reports.push(db.metricsBaseline(nodeId, metric, now)); } catch { /* 読めない指標は判定しない */ }
  }
  return findingsFromReports(reports);
}

module.exports = { baselineFindings, findingsFromReports, METRICS };
