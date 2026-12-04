'use strict';
// 保存ベースラインからの所見。共有 fixture（tune-core の tests/baseline_findings.rs と同じ）で JS と Rust の判定を揃える。
const test = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const retention = require('../lib/metrics-retention');
const { readBaseline } = require('../lib/saved-baseline');
const { baselineFindings, findingsFromReports } = require('../lib/baseline-findings');
const fixture = require('../crates/tune-core/tests/fixtures/baseline-findings.json');
const H = 3600000, D = 24 * H;

for (const c of fixture.reports) {
  test(`reports → findings: ${c.name}`, () => {
    assert.deepEqual(findingsFromReports(c.reports), c.expect);
  });
}

function savedDb(s) {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE metrics_minute(node_id TEXT,minute INTEGER,n INTEGER,v TEXT,src TEXT,PRIMARY KEY(node_id,minute)) WITHOUT ROWID;');
  retention.initialize(db);
  const end = fixture.end;
  db.prepare('UPDATE metrics_retention_state SET sealed_before=?,last_now=?').run(end, end);
  const put = db.prepare("INSERT INTO metrics_history VALUES ('fixture','hour',?,?)");
  const days = s.days ?? 28;
  // profile: 直近24時間の各時刻と同じ時刻（日をまたいで同じ位置）の平常の値。無ければ base で一定
  const slot = (at) => ((((at - (end - D)) / H) % 24) + 24) % 24;
  for (let at = end - days * D; at < end - D; at += H) {
    const v = s.profile ? s.profile[slot(at)] : s.base;
    put.run(at, JSON.stringify({ [fixture.metric]: [v * 60, 60, v] }));
  }
  s.recent.forEach((v, i) => { if (v !== null) put.run(end - D + i * H, JSON.stringify({ [fixture.metric]: [v * 60, 60, v] })); });
  return { raw: db, metricsBaseline: (node, metric, now) => readBaseline(db, node, metric, now) };
}

for (const s of fixture.saved) {
  test(`saved time series → findings: ${s.name}`, () => {
    const db = savedDb(s);
    const before = db.raw.prepare('SELECT total_changes() AS n').get().n;
    const found = baselineFindings(db, 'fixture', fixture.end + H / 2);
    assert.deepEqual(found.map((f) => f.id), s.expect_ids);
    if (s.expect_state) assert.equal(found[0].baseline.state, s.expect_state);
    if (s.expect_title) assert.equal(found[0].title, s.expect_title);
    assert.equal(db.raw.prepare('SELECT total_changes() AS n').get().n, before, 'reading the baseline must not write');
    db.raw.close();
  });
}

test('an unreadable baseline gives no finding instead of failing the analysis', () => {
  const db = { metricsBaseline() { throw new Error('locked'); } };
  assert.deepEqual(baselineFindings(db, 'fixture', fixture.end), []);
});

test('other nodes and missing storage give no finding', () => {
  const s = fixture.saved.find((x) => x.name === 'step_up_elevated');
  const db = savedDb(s);
  assert.deepEqual(baselineFindings(db, 'other', fixture.end + H / 2), []);
  db.raw.exec('DROP TABLE metrics_history');
  assert.deepEqual(baselineFindings(db, 'fixture', fixture.end + H / 2), []);
  db.raw.close();
});
