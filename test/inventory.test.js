'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { normalizeItems, normName, matrix } = require('../lib/inventory');
const dogu = require('../lib/dogu');
const { openDb } = require('../lib/db');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kt-inv-'));

test('棚卸しの結果を種類と名前で一意にし、空の名前を捨てる', () => {
  const items = normalizeItems([
    { source: 'brew', name: 'ripgrep', version: '14.1.0', explicit: true },
    { source: 'brew', name: 'ripgrep', version: '14.1.0' },
    { source: 'app', name: 'Example App', version: 3, id: 'com.example.app' },
    { source: 'brew', name: '  ' },
    { source: 'npm', name: 'tool', version: '' },
  ]);
  assert.equal(items.length, 3);
  assert.deepEqual(items[1], { source: 'app', name: 'Example App', version: '3', explicit: true, extra: { id: 'com.example.app' } });
  assert.equal(items[2].version, null);
});

test('名前の正規化（アーキテクチャ・版・記号を落とす）', () => {
  assert.equal(normName('Visual Studio Code.app'), 'visualstudiocode');
  assert.equal(normName('Example Tool (x64)'), 'exampletool');
  assert.equal(normName('Example Tool 2.4.1'), 'exampletool');
  assert.equal(normName('秀丸エディタ'), '秀丸エディタ');
});

test('機体×道具の表で版の違い（drift）を出す', () => {
  const rows = [
    { node_id: 'a', source: 'brew', name: 'jq', version: '1.7', explicit: true },
    { node_id: 'b', source: 'brew', name: 'jq', version: '1.8', explicit: true },
    { node_id: 'a', source: 'brew', name: 'libfoo', version: '1', explicit: false },
    { node_id: 'b', source: 'cask', name: 'gone', version: '1', explicit: true, removed_at: 5 },
  ];
  const m = matrix(rows);
  assert.equal(m.length, 1);
  assert.equal(m[0].node_count, 2);
  assert.equal(m[0].drift, true);
  assert.equal(matrix(rows, { explicitOnly: false }).length, 2);
});

test('棚卸しの保存: 初回は記録しない、以降は追加・削除・版の変化・再追加を記録する', () => {
  const db = openDb(tmp());
  const it = (name, version) => ({ source: 'brew', name, version, explicit: true, extra: null });
  assert.deepEqual(db.saveInventory('n1', [it('a', '1'), it('b', '1')], 1000), { added: 0, removed: 0, updated: 0, total: 2, baseline: true, skipped: [] });
  assert.equal(db.inventoryEvents().length, 0);
  const c = db.saveInventory('n1', [it('a', '2'), it('c', '1')], 2000);
  assert.deepEqual({ ...c }, { added: 1, removed: 1, updated: 1, total: 2, baseline: false, skipped: [] });
  assert.deepEqual(db.inventory({ node_id: 'n1' }).map((r) => `${r.name}@${r.version}`), ['a@2', 'c@1']);
  assert.equal(db.inventory({ node_id: 'n1', includeRemoved: true }).find((r) => r.name === 'b').removed_at, 2000);
  db.saveInventory('n1', [it('a', '2'), it('b', '1'), it('c', '1')], 3000);
  const b = db.inventory({ node_id: 'n1' }).find((r) => r.name === 'b');
  assert.equal(b.removed_at, null);
  assert.equal(b.first_seen, 3000);
  assert.deepEqual(db.inventoryEvents().map((e) => `${e.kind}:${e.name}`), ['added:b', 'removed:b', 'added:c', 'updated:a']);
  assert.equal(db.saveInventory('n2', [it('a', '1')], 4000).baseline, true);
});

test('Do-gu: マスターの slug・名前・別表記で照合し、デッキの下書きを作る', () => {
  const tools = [
    { slug: 'visual-studio-code', name: 'Visual Studio Code', category: 'editor' },
    { slug: 'ripgrep', name: 'ripgrep', category: 'cli' },
    { slug: 'node-js', name: 'Node.js', category: 'language' },
    { slug: 'secret-tool', name: 'Secret Tool', category: 'other' },
  ];
  const match = dogu.makeMatcher(tools);
  assert.equal(match({ name: 'Visual Studio Code' }), 'visual-studio-code');
  assert.equal(match({ name: 'code' }), 'visual-studio-code');
  assert.equal(match({ name: 'node' }), 'node-js');
  assert.equal(match({ name: '@scope/ripgrep' }), 'ripgrep');
  assert.equal(match({ name: 'unknown-thing' }), null);

  const rows = [
    { node_id: 'a', source: 'app', name: 'Visual Studio Code', version: '1', explicit: true },
    { node_id: 'b', source: 'winreg', name: 'Microsoft Visual Studio Code (User)', version: '1', explicit: true },
    { node_id: 'a', source: 'brew', name: 'ripgrep', version: '14', explicit: true },
    { node_id: 'a', source: 'cask', name: 'secret-tool', version: '1', explicit: true },
    { node_id: 'a', source: 'brew', name: 'unknown-thing', version: '1', explicit: true },
  ];
  const m = matrix(rows, { matchSlug: match });
  assert.equal(m.find((g) => g.slug === 'visual-studio-code').node_count, 2);
  const draft = dogu.deckDraft(m, tools, ['secret-tool']);
  assert.deepEqual(draft.map((d) => d.slug), ['ripgrep', 'visual-studio-code']);
  assert.deepEqual(dogu.deckPayload(['ripgrep', 'ripgrep', 'gh']), { items: [{ tool: { slug: 'ripgrep' } }, { tool: { slug: 'gh' } }] });
});

test('Do-gu の API キー: 環境変数 → 保存場所の順で探し、無ければ null', () => {
  const home = tmp();
  assert.equal(dogu.apiKey({}, home, 'darwin'), null);
  fs.mkdirSync(path.join(home, '.config', 'do-gu'), { recursive: true });
  fs.writeFileSync(path.join(home, '.config', 'do-gu', 'api_key'), 'k-config\n');
  assert.equal(dogu.apiKey({}, home, 'darwin'), 'k-config');
  fs.mkdirSync(path.join(home, '.local', 'share', 'do-gu'), { recursive: true });
  fs.writeFileSync(path.join(home, '.local', 'share', 'do-gu', 'api_key'), 'k-share');
  assert.equal(dogu.apiKey({}, home, 'darwin'), 'k-share');
  assert.equal(dogu.apiKey({ DO_GU_API_KEY: ' k-env ' }, home, 'darwin'), 'k-env');
});

test('Do-gu: 同じ名前の道具が重なったら公式サイトとアイコンのあるほう、単体の CLI の claude は Claude Code', () => {
  const tools = [
    { slug: 'visual-studio-code', name: 'Visual Studio Code', category: 'editor', website_url: null, icon_url: '/i.png' },
    { slug: 'vscode', name: 'Visual Studio Code', category: 'editor', website_url: 'https://code.example', icon_url: '/j.png' },
    { slug: 'claude', name: 'Claude', category: 'ai-chat' },
    { slug: 'claude-code', name: 'Claude Code', category: 'agent-harness' },
  ];
  const match = dogu.makeMatcher(tools);
  assert.equal(match({ source: 'app', name: 'Visual Studio Code' }), 'vscode');
  assert.equal(match({ source: 'app', name: 'Claude' }), 'claude');
  assert.equal(match({ source: 'bin', name: 'claude' }), 'claude-code');
});

test('棚卸しの保存: 取り方が失敗した種類は削除と見なさず、0 件の機体も初回は1回だけ', () => {
  const db = openDb(tmp());
  const it = (source, name) => ({ source, name, version: '1', explicit: true, extra: null });
  db.saveInventory('n1', [it('brew', 'a'), it('app', 'X')], 1000);
  const c = db.saveInventory('n1', [it('app', 'X')], 2000, { skipSources: ['brew'] });
  assert.deepEqual([c.removed, c.skipped], [0, ['brew']]);
  assert.equal(db.inventory({ node_id: 'n1' }).find((r) => r.name === 'a').removed_at, null);
  assert.equal(db.saveInventory('n1', [it('app', 'X')], 3000).removed, 1);
  // 初回が 0 件でも、次の回の追加は記録する
  assert.equal(db.saveInventory('empty', [], 1000).baseline, true);
  const d = db.saveInventory('empty', [it('brew', 'new')], 2000);
  assert.deepEqual([d.baseline, d.added], [false, 1]);
});

test('版のずれは機体どうしで比べ、同じ機体の中の書き方の違いは数えない', () => {
  const row = (node_id, source, version) => ({ node_id, source, name: 'Tool', version, explicit: true });
  assert.equal(matrix([row('a', 'cask', '1.2,34'), row('a', 'app', '1.2')])[0].drift, false);
  assert.equal(matrix([row('a', 'cask', '1.2,34'), row('a', 'app', '1.2'), row('b', 'app', '1.2')])[0].drift, false);
  assert.equal(matrix([row('a', 'app', '1.2'), row('b', 'app', '1.3')])[0].drift, true);
});

test('Do-gu の登録: 下書きにある slug だけを通し、確認の前後で変わったら送らない', () => {
  const draft = [{ slug: 'jq', name: 'jq', category: 'cli' }, { slug: 'gh', name: 'gh', category: 'cli' }];
  const a = dogu.planPublish(draft, ['jq', 'gh', 'not-in-draft', 'jq']);
  assert.deepEqual(a.pick, ['gh', 'jq']);
  assert.equal(dogu.planPublish(draft, ['nope']).refused, '送る道具がない');
  assert.equal(dogu.samePlan(a, dogu.planPublish(draft, ['gh', 'jq'])), true);
  // 確認のあいだに jq が除外された
  assert.equal(dogu.samePlan(a, dogu.planPublish(draft.filter((d) => d.slug !== 'jq'), ['jq', 'gh'])), false);
});

test('版のずれは先頭の数字の並びで比べる（OS ごとの接尾辞は数えない）', () => {
  const row = (node_id, version) => ({ node_id, source: 'winreg', name: 'Git', version, explicit: true });
  assert.equal(matrix([row('a', '2.51.0'), row('b', '2.51.0.windows.1')])[0].drift, false);
  assert.equal(matrix([row('a', '2.51.0'), row('b', '2.50.1.windows.1')])[0].drift, true);
  assert.equal(matrix([row('a', 'v1.2'), row('b', 'v1.2')])[0].drift, false);
});

test('Do-gu の登録の実行記録の ID は、同じミリ秒に重なっても一意（Rust 版と同じ <ms>-dogu-<pid>-<連番> の形）', () => {
  const a = dogu.publishActionId(1700000000000);
  const b = dogu.publishActionId(1700000000000);
  assert.notEqual(a, b);
  assert.match(a, new RegExp(`^1700000000000-dogu-${process.pid}-\\d+$`));
  // Electron 版の登録（main.js）もこの ID を使う（${Date.now()}-dogu のままだと同じミリ秒の2回目の記録が重なる）
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
  const handler = main.slice(main.indexOf("ipcMain.handle('dogu-publish'"));
  assert.match(handler.slice(0, handler.indexOf('\n});')), /id: dogu\.publishActionId\(at\)/);
  assert.doesNotMatch(main, /`\$\{Date\.now\(\)\}-dogu`/);
});

test('Mac inventory uses one native command and refuses to save invalid or obsolete reports', async () => {
  const { inventoryNode } = require('../lib/inventory');
  const report = { schema:'katala_inventory.v1', os:'macos', implementation:'rust', items:[], failed_sources:['bin'], errors:['unavailable'] };
  for (const local of [true,false]) {
    for (const [code, raw, expected] of [[0,report,null],[2,report,'native_cli_update_required'],[0,{},'inventory_collection_failed'],[0,null,'native_cli_update_required']]) {
      const calls=[];
      const row=await inventoryNode({id:'fixture',alias:'test',os:'macos',local}, {
        run: async (cmd,args,options) => { calls.push([cmd,args,options]); return {code,out:raw ? JSON.stringify(raw) : '',err:raw ? '' : '使い方: tune <paths|probe>'}; },
      });
      assert.equal(calls.length,1);
      const [program,args,options]=calls[0];
      if (local) {
        assert.equal(program,require('node:path').join(require('node:os').homedir(),'.katala-tune','bin','tune'));
        assert.deepEqual(args,['inventory-local']);
      } else {
        assert.equal(program,'ssh');
        assert.equal(args.at(-1),'exec ~/.katala-tune/bin/tune inventory-local');
      }
      assert.equal(options.input,undefined);
      assert.equal(row.ok,expected===null);
      if (expected) { assert.equal(row.error,expected); assert.equal(row.items,undefined); }
      else { assert.deepEqual(row.failedSources,['bin']); assert.equal(row.implementation,'rust'); }
    }
  }
});
