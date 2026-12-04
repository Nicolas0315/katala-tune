'use strict';
// #35 操作の効果判定と、その保存（lib/action-effect.js・lib/db.js）。
// 判定は tune-core の action_effect と共有 fixture で揃える。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { judgeEffect, MIN_AFTER, VERDICTS } = require('../lib/action-effect');
const { openDb } = require('../lib/db');

const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '../crates/tune-core/tests/fixtures/action-effect.json'), 'utf8'));
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kt-effect-'));

test('fixture の各場面で判定が期待どおり', () => {
  assert.ok(fixture.cases.length >= 10);
  for (const c of fixture.cases) {
    assert.deepEqual(judgeEffect({ before: c.before, after: c.after, effective: c.effective }), c.expected, c.name);
  }
});

test('fixture は5つの判定をすべて含む', () => {
  const seen = new Set(fixture.cases.map((c) => c.expected.verdict));
  for (const v of VERDICTS) assert.ok(seen.has(v), v);
});

test('引数が無くても投げずに実効待ちを返す', () => {
  const r = judgeEffect();
  assert.equal(r.verdict, 'pending');
  assert.equal(r.reason, 'settling');
  assert.equal(r.metrics.length, 4);
  assert.equal(MIN_AFTER, 2);
});

const ok = (db, id, at = 1) => {
  db.addAction({ id, at, node_id: 'n1', type: 'power-plan', params: { plan: 'x' }, label: 'L', ok: null, output: '' });
  assert.equal(db.finishAction(id, { ok: true, output: 'done', undo: null }), true);
};
const improved = fixture.cases.find((c) => c.name === 'memory_freed_is_improved').expected;
const worsened = fixture.cases.find((c) => c.name === 'one_worse_outweighs_one_better').expected;

test('効果は成功した操作にだけ残り、開き直しても読める', () => {
  const dir = tmp();
  let db = openDb(dir);
  ok(db, 'a1');
  db.addAction({ id: 'f1', at: 2, node_id: 'n1', type: 'power-plan', params: {}, label: 'L', ok: false, output: 'x' });
  db.addAction({ id: 'i1', at: 3, node_id: 'n1', type: 'power-plan', params: {}, label: 'L', ok: null, output: '' });
  assert.equal(db.recordEffect('a1', improved, 1000), true);
  assert.equal(db.recordEffect('f1', improved, 1000), false, '失敗した操作には残さない');
  assert.equal(db.recordEffect('i1', improved, 1000), false, '未完了の操作には残さない');
  assert.equal(db.recordEffect('none', improved, 1000), false);
  db.close?.();
  db = openDb(dir);
  const byId = Object.fromEntries(db.actions().map((a) => [a.id, a]));
  assert.deepEqual(byId.a1.effect, { verdict: 'improved', reason: null, metrics: improved.metrics, measured_at: 1000 });
  assert.equal(byId.f1.effect, null);
  assert.equal(byId.i1.effect, null);
});

test('古い測定で新しい判定を上書きしない', () => {
  const db = openDb(tmp());
  ok(db, 'a1');
  assert.equal(db.recordEffect('a1', worsened, 2000), true);
  assert.equal(db.recordEffect('a1', improved, 1000), false);
  assert.equal(db.actions()[0].effect.verdict, 'worsened');
  assert.equal(db.recordEffect('a1', improved, 3000), true);
  assert.equal(db.actions()[0].effect.verdict, 'improved');
});

test('不正な判定・時刻は保存しない', () => {
  const db = openDb(tmp());
  ok(db, 'a1');
  for (const [e, at] of [[{ verdict: 'great' }, 1], [null, 1], [improved, -1], [improved, 1.5], [improved, Number.MAX_SAFE_INTEGER + 1]]) {
    assert.throws(() => db.recordEffect('a1', e, at), TypeError);
  }
  assert.equal(db.actions()[0].effect, null);
});

test('壊れた効果の記録は無しとして読み、一覧は壊さない', () => {
  const dir = tmp();
  let db = openDb(dir);
  ok(db, 'a1');
  ok(db, 'a2', 2);
  db.close?.();
  const raw = new DatabaseSync(path.join(dir, 'katala-tune.db'));
  raw.prepare('UPDATE tune_actions SET effect = ? WHERE id = ?').run('{not json', 'a1');
  raw.prepare('UPDATE tune_actions SET effect = ? WHERE id = ?').run('{"verdict":"great"}', 'a2');
  raw.close();
  db = openDb(dir);
  for (const a of db.actions()) assert.equal(a.effect, null, a.id);
  assert.equal(db.recordEffect('a1', improved, 5), true, '壊れた記録は新しい判定で置き換える');
  assert.equal(db.actions().find((a) => a.id === 'a1').effect.verdict, 'improved');
});

test('表示の文言と要約は fixture どおり（tune-gpui と同じ）', () => {
  const { effectLabel, effectSummary, withEffectView } = require('../lib/action-effect');
  for (const c of fixture.cases) {
    assert.deepEqual(effectLabel(c.expected), c.label, c.name);
    assert.equal(effectSummary(c.expected), c.summary, c.name);
  }
  assert.equal(effectLabel(null), null);
  assert.equal(effectLabel({ verdict: 'great' }), null);
  assert.deepEqual(withEffectView({ id: 'x', effect: null }), { id: 'x', effect: null, effect_view: null });
  const e = fixture.cases[0].expected;
  assert.deepEqual(withEffectView({ id: 'x', effect: e }).effect_view, { label: '効果あり', tone: 'green', summary: fixture.cases[0].summary });
});

// renderer/app.js の effectChip を切り出して描く（wsl-renderer.test.js と同じやり方）
function chip(view) {
  const source = fs.readFileSync(path.join(__dirname, '../renderer/app.js'), 'utf8');
  const code = source.slice(source.indexOf('const EFFECT_TONES ='), source.indexOf('\nasync function renderActions('));
  const vm = require('node:vm');
  const context = vm.createContext({
    view,
    esc: (v) => String(v).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'),
    UI: { chip: (s, tone) => `[${tone}:${s}]` },
  });
  return vm.runInContext(`${code}\neffectChip(view)`, context);
}

test('実行記録の画面に効果のチップと要約が出る', () => {
  assert.equal(chip(null), '');
  assert.equal(chip({ label: '効果あり', tone: 'green', summary: '空きメモリ +12pt' }), '[green:効果あり]<span class="muted">空きメモリ +12pt</span>');
  assert.equal(chip({ label: '未実効（再起動・再読込待ち）', tone: 'orange', summary: '' }), '[orange:未実効（再起動・再読込待ち）]');
  assert.equal(chip({ label: '悪化', tone: 'evil', summary: '<b>' }), '[gray:悪化]<span class="muted">&lt;b&gt;</span>');
});
