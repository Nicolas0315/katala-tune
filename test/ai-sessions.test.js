'use strict';
// 旧版と Rust 収集器を架空のホームで動かす。本文が出ないこと・数え方・続きからの読み込みを確かめる
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');

const PROBE = fs.readFileSync(path.join(__dirname, 'fixtures', 'reference', 'ai_sessions.py'), 'utf8');
const PY = ['python3', 'python'].find((c) => spawnSync(c, ['--version']).status === 0);
const SECRET = ['TOP', 'SECRET', 'PROMPT'].join('-');
const MAX_LINE_BYTES = 1024 * 1024;

function run(home, state = {}) {
  const src = PROBE.replace('KT_STATE = {}', `KT_STATE = ${JSON.stringify(state)}`);
  const r = spawnSync(PY, ['-X', 'utf8', '-'], { input: src, env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  if (process.env.KATALA_TEST_AI_CLI) {
    const actual = native(home, { op: 'collect', state });
    const accounting = ({ version, elapsed_s, implementation, collector_sha256, ...fields }) => fields;
    assert.deepEqual(accounting(actual), accounting(out));
  }
  return { raw: r.stdout, out };
}

function native(home, request) {
  assert.equal(path.dirname(home), os.tmpdir());
  assert.ok(path.basename(home).startsWith('kt-ai-'));
  const result = spawnSync(process.env.KATALA_TEST_AI_CLI, ['ai-sessions-local'], {
    input: JSON.stringify(request), env: { ...process.env, HOME: home, USERPROFILE: home },
    encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes(SECRET));
  const report = JSON.parse(result.stdout);
  assert.equal(report.implementation, 'rust');
  assert.match(report.collector_sha256, /^[a-f0-9]{64}$/);
  return report;
}

const jl = (rows) => rows.map((r) => JSON.stringify(r)).join('\n') + '\n';

function fixture() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-ai-'));
  const proj = path.join(home, '.claude', 'projects', '-work-demo');
  fs.mkdirSync(path.join(proj, 's1', 'subagents'), { recursive: true });
  const base = { sessionId: 's1', cwd: path.join(home, 'work', 'demo'), version: '9.9.9', entrypoint: 'cli' };
  const usage = { input_tokens: 10, output_tokens: 5, cache_read_input_tokens: 100, cache_creation_input_tokens: 7, output_tokens_details: { thinking_tokens: 2 } };
  fs.writeFileSync(path.join(proj, 's1.jsonl'), jl([
    { ...base, type: 'user', timestamp: '2026-10-01T00:00:00Z', message: { role: 'user', content: SECRET } },
    // 同じ応答が2行に分かれる（usage は ID ごとに1回だけ数える）
    { ...base, type: 'assistant', timestamp: '2026-10-01T00:00:01Z', message: { id: 'm1', model: 'model-a', usage, content: [{ type: 'text', text: SECRET }] } },
    { ...base, type: 'assistant', timestamp: '2026-10-01T00:00:02Z', message: { id: 'm1', model: 'model-a', usage, content: [{ type: 'tool_use', id: 't1', name: 'Bash', input: { command: SECRET } }] } },
    { ...base, type: 'user', timestamp: '2026-10-01T00:00:03Z', message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', is_error: true, content: SECRET }] } },
    { type: 'pr-link', sessionId: 's1', prUrl: 'https://github.com/example/repo/pull/1', timestamp: '2026-10-01T00:00:04Z' },
  ]));
  fs.writeFileSync(path.join(proj, 's1', 'subagents', 'agent-x.jsonl'), jl([
    { ...base, sessionId: 'sub', type: 'user', timestamp: '2026-10-01T00:00:05Z', message: { role: 'user', content: SECRET } },
  ]));
  const cdx = path.join(home, '.codex', 'sessions', '2026', '10', '01');
  fs.mkdirSync(cdx, { recursive: true });
  const tok = (i, o) => ({ timestamp: '2026-10-01T01:00:02Z', type: 'event_msg', payload: { type: 'token_count', info: { total_token_usage: { input_tokens: i, cached_input_tokens: 50, output_tokens: o, reasoning_output_tokens: 3 } } } });
  fs.writeFileSync(path.join(cdx, 'rollout-a.jsonl'), jl([
    { timestamp: '2026-10-01T01:00:00Z', type: 'session_meta', payload: { id: 'c1', cwd: path.join(home, 'work'), cli_version: '1.2.3', originator: 'cli', source: { subagent: { thread_spawn: { parent_thread_id: 'c0' } } } } },
    { timestamp: '2026-10-01T01:00:01Z', type: 'turn_context', payload: { model: 'model-b' } },
    { timestamp: '2026-10-01T01:00:01Z', type: 'event_msg', payload: { type: 'task_started' } },
    { timestamp: '2026-10-01T01:00:01Z', type: 'response_item', payload: { type: 'function_call', name: 'shell', arguments: SECRET } },
    tok(100, 10), tok(200, 20),
    // 古い版の書式など、形の違う行は飛ばす（ファイル全体を読めなくしない）
    { timestamp: '2026-10-01T01:00:02Z', type: 'response_item', payload: 'oops', note: '"type":"function_call",' },
    { timestamp: '2026-10-01T01:00:02Z', type: 'event_msg', payload: { type: 'token_count', info: 'not-an-object' } },
    { timestamp: '2026-10-01T01:00:03Z', type: 'event_msg', payload: { type: 'task_complete', error: 'boom' } },
  ]));
  // Identical mtimes exercise the previous full-path tie break on every filesystem.
  for (const file of [path.join(proj, 's1.jsonl'), path.join(proj, 's1', 'subagents', 'agent-x.jsonl')]) {
    fs.utimesSync(file, 1790812800, 1790812800);
  }
  return { home, proj, cdx };
}

test('AI セッション: 本文を出さずに数・トークン・モデル・PR を出す', { skip: !PY && 'python が無い' }, () => {
  const { home } = fixture();
  const { raw, out } = run(home);
  assert.ok(!raw.includes(SECRET), '本文が出力に含まれている');
  assert.equal(out.truncated, false);
  assert.deepEqual(out.errors, [], '形の違う行でファイル全体を読めなくしない');
  const c = out.sessions.find((s) => s.file === 'claude:-work-demo/s1.jsonl');
  assert.equal(c.cwd, path.join('~', 'work', 'demo'));
  assert.deepEqual([c.prompts, c.assistant_msgs, c.tool_calls, c.tool_errors, c.model, c.version], [1, 0, 0, 0, 'model-a', '9.9.9']);
  assert.deepEqual(out.claude_usage[0].usage, [10, 5, 100, 7, 2]);
  assert.deepEqual(out.claude_tools[0].name, 'Bash');
  assert.deepEqual(out.claude_errors[0].id, 't1');
  assert.deepEqual(c.prs, ['https://github.com/example/repo/pull/1']);
  assert.equal(out.sessions.find((s) => s.file.endsWith('agent-x.jsonl')).parent_id, 's1');
  const x = out.sessions.find((s) => s.tool === 'codex');
  assert.deepEqual([x.session_id, x.parent_id, x.model, x.prompts, x.tool_calls, x.turn_errors, x.tokens_mode], ['c1', 'c0', 'model-b', 1, 1, 1, 'max']);
  assert.deepEqual(x.tokens, { in: 150, out: 20, cache_read: 50, cache_write: 0, reasoning: 3 });
});

test('AI セッション: 続きの位置から差分だけ読み、変わっていないファイルは読まない', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const first = run(home).out;
  const again = run(home, { files: first.cursors }).out;
  assert.equal(again.files_changed, 0);
  assert.equal(again.sessions.length, 0);
  fs.appendFileSync(path.join(proj, 's1.jsonl'), jl([{ type: 'user', sessionId: 's1', timestamp: '2026-10-02T00:00:00Z', message: { role: 'user', content: SECRET } }]) + '{"type":"user","partial');
  const next = run(home, { files: { ...first.cursors }, claude_replay: [] }).out;
  const s = next.sessions.find((r) => r.file === 'claude:-work-demo/s1.jsonl');
  assert.deepEqual([s.mode, s.prompts], ['add', 1]);
  // 書きかけの行の手前までしか進めない
  assert.equal(next.cursors['claude:-work-demo/s1.jsonl'], fs.statSync(path.join(proj, 's1.jsonl')).size - '{"type":"user","partial'.length);
});

test('AI セッション: Claude の同じ応答ID更新と後続 tool_result を poll 間で差分として数える', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'poll.jsonl');
  const base = { sessionId: 'poll', cwd: path.join(home, 'work'), version: '1' };
  fs.writeFileSync(file, jl([{ ...base, type: 'assistant', timestamp: '2026-10-06T00:00:00Z', message: { id: 'm-poll', usage: { input_tokens: 10 }, content: [{ type: 'tool_use', id: 't-poll', name: 'Bash' }] } }]));
  const first = run(home).out;
  const key = 'claude:-work-demo/poll.jsonl';
  fs.appendFileSync(file, jl([
    { ...base, type: 'assistant', timestamp: '2026-10-06T00:01:00Z', message: { id: 'm-poll', usage: { input_tokens: 15 }, content: [] } },
    { ...base, type: 'user', timestamp: '2026-10-06T00:01:01Z', message: { content: [{ type: 'tool_result', tool_use_id: 't-poll', is_error: true, content: SECRET }] } },
  ]));
  const second = run(home, { files: first.cursors, claude_replay: [] }).out;
  const s = second.sessions.find((r) => r.file === key);
  assert.equal(s.mode, "add");
  assert.deepEqual([s.assistant_msgs, s.tool_calls, s.tool_errors, s.tokens.in], [0, 0, 0, 0]);
  assert.deepEqual(second.claude_usage[0].usage, [15, 0, 0, 0, 0]);
  assert.equal(second.claude_errors[0].id, 't-poll');
  assert.ok(!JSON.stringify(second).includes(SECRET));
});

test('AI セッション: 旧バイトcursorはClaude状態を持たないため一度だけreplaceで移行する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'legacy.jsonl');
  fs.writeFileSync(file, jl([{ type: 'assistant', sessionId: 'legacy', timestamp: '2026-10-07T00:00:00Z', message: { id: 'm-legacy', usage: { input_tokens: 10 }, content: [] } }]));
  const first = run(home).out;
  fs.appendFileSync(file, jl([{ type: 'assistant', sessionId: 'legacy', timestamp: '2026-10-07T00:01:00Z', message: { id: 'm-legacy', usage: { input_tokens: 15 }, content: [] } }]));
  const second = run(home, { files: first.cursors, claude_replay: ['claude:-work-demo/legacy.jsonl'] }).out;
  const s = second.sessions.find((r) => r.file === 'claude:-work-demo/legacy.jsonl');
  assert.deepEqual([s.mode, s.assistant_msgs, s.tokens.in], ['replace', 0, 0]);
  assert.deepEqual(second.claude_usage[0].usage, [15, 0, 0, 0, 0]);
});

test('AI セッション: 時間ごとの使用量・残りの量・消えたファイル・ホームを ~ にした鍵', { skip: !PY && 'python が無い' }, () => {
  const { home } = fixture();
  // Claude Code のプロジェクト名に入ったホーム（英数字以外を - にしたもの）は ~ にする
  const enc = home.replace(/[^A-Za-z0-9]/g, '-');
  const own = path.join(home, '.claude', 'projects', `${enc}-work-app`);
  fs.mkdirSync(own, { recursive: true });
  fs.writeFileSync(path.join(own, 's2.jsonl'), jl([{ type: 'user', sessionId: 's2', cwd: path.join(home, 'work', 'app'), timestamp: '2026-10-03T00:00:00Z', message: { role: 'user', content: SECRET } }]));
  const { raw, out } = run(home, { files: { 'claude:gone/old.jsonl': 10 } });
  assert.ok(!raw.includes(SECRET));
  assert.ok(!raw.includes(enc), 'ホームのパスが鍵に残っている');
  assert.ok(out.sessions.some((s) => s.file === 'claude:~-work-app/s2.jsonl'));
  assert.deepEqual(out.gone, ['claude:gone/old.jsonl']);
  assert.equal(out.bytes_pending, out.bytes_read);
  const h = (iso) => String(Math.floor(Date.parse(iso) / 3600000));
  const c = out.sessions.find((s) => s.file === 'claude:-work-demo/s1.jsonl');
  // [入力, 出力, キャッシュ読み, キャッシュ書き, 推論, ツール呼び出し, 指示]
  assert.deepEqual(c.hours[h('2026-10-01T00:00:00Z')], [0, 0, 0, 0, 0, 0, 1]);
  const x = out.sessions.find((s) => s.tool === 'codex');
  // Codex は累計（その時間の終わりまで）。ツール呼び出しと指示は数
  assert.deepEqual(x.hours[h('2026-10-01T01:00:00Z')], [150, 20, 50, 0, 3, 1, 1]);
});

test('AI セッション: 1MiBを超える完結行を捨てて直後の正常行を読む', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'huge.jsonl');
  const normal = JSON.stringify({ type: 'user', sessionId: 'huge', timestamp: '2026-10-04T00:00:00Z', message: { role: 'user', content: SECRET } });
  fs.writeFileSync(file, Buffer.concat([Buffer.alloc(MAX_LINE_BYTES + 1, 0x78), Buffer.from('\n' + normal + '\n')]));

  const { out } = run(home);
  const key = 'claude:-work-demo/huge.jsonl';
  const session = out.sessions.find((s) => s.file === key);
  assert.equal(session.prompts, 1, '巨大行の直後の完結した正常行を数える');
  assert.equal(out.cursors[key], fs.statSync(file).size, '完結した巨大行は安全に読み捨てて進める');
  assert.ok(out.errors.some((e) => e.includes('1048576 bytes; metadata unavailable')), '巨大行で欠けたメタデータを出す');
});

test('AI セッション: partial の巨大行は cursor を進めず、完結後に同じ行境界から再読する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'partial-huge.jsonl');
  const key = 'claude:-work-demo/partial-huge.jsonl';
  fs.writeFileSync(file, Buffer.alloc(MAX_LINE_BYTES + 1, 0x79));

  const first = run(home).out;
  assert.equal(first.cursors[key], 0, '改行の無い巨大行の途中へ cursor を置かない');
  assert.equal(first.truncated, true, '完結していない巨大行は次回に持ち越す');
  fs.appendFileSync(file, '\n' + JSON.stringify({ type: 'user', sessionId: 'partial', timestamp: '2026-10-05T00:00:00Z', message: { role: 'user', content: SECRET } }) + '\n');

  const next = run(home, { files: first.cursors }).out;
  const session = next.sessions.find((s) => s.file === key);
  assert.equal(session.prompts, 1, '完結後は巨大行を先頭から捨て、直後の正常行を数える');
  assert.equal(next.cursors[key], fs.statSync(file).size, '再読後は完結行の境界へ進める');
  assert.ok(next.errors.some((e) => e.includes('metadata unavailable')));
});

test('AI セッション: 全ファイル共有のmetadata予算は行境界で進み、次pollで回復する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'budget.jsonl');
  const rows = Array.from({ length: 4100 }, (_, i) => ({ type: 'assistant', sessionId: 'budget', timestamp: '2026-10-08T00:00:00Z', message: { id: `m-${i}`, usage: { input_tokens: 1 }, content: [] } }));
  fs.writeFileSync(file, jl(rows));
  const one = run(home).out;
  const key = 'claude:-work-demo/budget.jsonl';
  assert.equal(one.truncated, true);
  assert.ok(one.cursors[key] > 0 && one.cursors[key] < fs.statSync(file).size);
  assert.ok(one.claude_usage.length <= 4096);
  // 巻き戻した行は区間の指紋に入れない（区間は続きの位置までのバイト列そのもの）
  const s1 = one.sessions.find((x) => x.file === key);
  assert.deepEqual([s1.span.end, s1.span.sha256], [one.cursors[key], crypto.createHash('sha256').update(fs.readFileSync(file).subarray(0, one.cursors[key])).digest('hex')]);
  const two = run(home, { files: one.cursors }).out;
  assert.equal(two.cursors[key], fs.statSync(file).size);
  assert.ok(two.claude_usage.length > 0);
  assert.equal(two.sessions.find((x) => x.file === key).span.start, one.cursors[key]);
});

test('AI セッション: 不変サイズの旧Claude cursorも replay 指示で replace する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'unchanged-legacy.jsonl');
  fs.writeFileSync(file, jl([{ type: 'assistant', sessionId: 'legacy', timestamp: '2026-10-08T01:00:00Z', message: { id: 'm', usage: { input_tokens: 3 }, content: [] } }]));
  const first = run(home).out;
  const key = 'claude:-work-demo/unchanged-legacy.jsonl';
  const replay = run(home, { files: first.cursors, claude_replay: [key] }).out;
  assert.equal(replay.sessions.find((s) => s.file === key).mode, 'replace');
  assert.deepEqual(replay.claude_usage[0].usage, [3, 0, 0, 0, 0]);
});

test('AI セッション: 複数ファイルのUTF-8 metadata byte予算で欠測せず再開する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  fs.rmSync(path.join(home, '.codex'), { recursive: true });
  fs.rmSync(path.join(proj, 's1'), { recursive: true });
  fs.rmSync(path.join(proj, 's1.jsonl'));
  const expected = new Set();
  const files = [];
  for (let f = 0; f < 2; f++) {
    const file = path.join(proj, `bytes-${f}.jsonl`);
    const rows = [];
    for (let i = 0; i < 500; i++) {
      const id = `${f}-${i}-${'中'.repeat(80)}`;
      expected.add(id);
      rows.push({ type: 'assistant', sessionId: `bytes-${f}`, timestamp: '2026-10-08T01:00:00Z', message: { id, usage: { input_tokens: 1 }, content: [{ type: 'tool_use', id, name: '工'.repeat(40) }] } });
      rows.push({ type: 'user', timestamp: '2026-10-08T01:00:01Z', message: { content: SECRET } });
    }
    fs.writeFileSync(file, jl(rows));
    fs.utimesSync(file, 100 + f, 100 + f);
    files.push([`claude:-work-demo/bytes-${f}.jsonl`, fs.statSync(file).size]);
  }
  const messages = new Set(), tools = new Set();
  let cursors = {}, prompts = 0, polls = 0;
  for (; polls < 6; polls++) {
    const { raw, out } = run(home, { files: cursors, claude_replay: [] });
    assert.ok(!raw.includes(SECRET));
    assert.deepEqual(out.errors, [], '通常の行を予算不足だけで欠測にしない');
    const metadata = { claude_usage: out.claude_usage, claude_tools: out.claude_tools, claude_errors: out.claude_errors };
    assert.ok(Buffer.byteLength(JSON.stringify(metadata)) <= 512 * 1024, '全ファイル通算のbyte上限');
    assert.ok(Object.values(metadata).reduce((n, x) => n + x.length, 0) <= 4096);
    out.claude_usage.forEach(e => { assert.ok(!messages.has(e.id), '行の二重読み'); messages.add(e.id); });
    out.claude_tools.forEach(e => tools.add(e.id));
    prompts += out.sessions.reduce((n, s) => n + s.prompts, 0);
    cursors = { ...cursors, ...out.cursors };
    if (!out.truncated) { polls++; break; }
  }
  assert.ok(polls >= 2 && polls < 6, '予算で区切り次回に進む');
  assert.deepEqual(messages, expected);
  assert.deepEqual(tools, expected);
  assert.equal(prompts, 1000, 'checkpointでセッション数も巻き戻す');
  files.forEach(([key, size]) => assert.equal(cursors[key], size));
});

test('AI セッション: 単独の過大metadataは欠測を明示し直後の正常行に進む', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const key = 'claude:-work-demo/oversized-events.jsonl';
  const file = path.join(proj, 'oversized-events.jsonl');
  fs.writeFileSync(file, jl([
    { type: 'assistant', message: { id: 'too-many', content: Array.from({ length: 4097 }, (_, i) => ({ type: 'tool_use', id: `t${i}`, name: 'Bash', input: SECRET })) } },
    { type: 'assistant', message: { id: 'after', usage: { input_tokens: 2 }, content: [] } },
  ]));
  const { out, raw } = run(home);
  assert.ok(!raw.includes(SECRET));
  assert.ok(out.errors.some(e => e.includes(key) && e.includes('metadata unavailable')));
  assert.equal(out.cursors[key], fs.statSync(file).size);
  assert.ok(out.claude_usage.some(e => e.file === key && e.id === 'after'));
  assert.ok(!out.claude_usage.some(e => e.id === 'too-many'));
  assert.ok(!out.claude_tools.some(e => e.file === key));
});

test('AI セッション: IDとツール名をUTF-8 byteで検証し欠測を明示する', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const file = path.join(proj, 'utf8-limits.jsonl');
  fs.writeFileSync(file, jl([
    { type: 'assistant', message: { id: 'é'.repeat(128), content: [{ type: 'tool_use', id: 'ok', name: '工'.repeat(42) }] } },
    { type: 'assistant', message: { id: 'é'.repeat(129), content: [{ type: 'tool_use', id: 'bad-name', name: '工'.repeat(43) }] } },
  ]));
  const { out } = run(home);
  const key = 'claude:-work-demo/utf8-limits.jsonl';
  assert.equal(out.claude_usage.filter(e => e.file === key).length, 1);
  assert.equal(out.claude_tools.filter(e => e.file === key).length, 1);
  assert.ok(out.errors.some(e => e.includes(key) && e.includes('metadata unavailable')));
});

// ---- 出どころの台帳（区間の指紋・続きの検算・検算モード）と、ファイルをまたぐ重複を除くための応答ごとの量 ----

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const nl = (b) => b.toString('utf8').split('\n').length - 1;

test('AI セッション: 区間の指紋・行数と、応答ごとのモデル・1 時間のキャッシュ書き', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const base = { sessionId: 's1', cwd: path.join(home, 'work', 'demo'), version: '9.9.9' };
  const usage = { input_tokens: 3, output_tokens: 4, cache_read_input_tokens: 5, cache_creation_input_tokens: 9, cache_creation: { ephemeral_1h_input_tokens: 6, ephemeral_5m_input_tokens: 3 } };
  // 同じ応答がサブエージェントのファイルにも出る（DB が応答 ID ごとに重複を除く）。高速モードは別のモデル名で数える
  const rows = [
    { ...base, type: 'assistant', timestamp: '2026-10-01T00:00:06Z', message: { id: 'rid-1', model: 'model-a', usage, content: [{ type: 'text', text: SECRET }] } },
    { ...base, type: 'assistant', timestamp: '2026-10-01T00:00:07Z', message: { id: 'rid-2', model: 'model-a', usage: { ...usage, speed: 'fast', inference_geo: 'us' }, content: [] } },
  ];
  fs.writeFileSync(path.join(proj, 's1', 'subagents', 'agent-y.jsonl'), jl(rows) + 'not json\n');
  fs.appendFileSync(path.join(proj, 's1.jsonl'), jl(rows));
  const { raw, out } = run(home);
  assert.ok(!raw.includes(SECRET));
  for (const file of ['claude:-work-demo/s1.jsonl', 'claude:-work-demo/s1/subagents/agent-y.jsonl']) {
    const ev = out.claude_usage.filter((e) => e.file === file && e.id.startsWith('rid-'));
    assert.deepEqual(ev.map((e) => [e.id, e.usage, e.cw1h, e.model]), [['rid-1', [3, 4, 5, 9, 0], 6, 'model-a'], ['rid-2', [3, 4, 5, 9, 0], 6, 'model-a@fast@us']]);
  }
  // 区間: 開始〜終了のバイト列の SHA-256・行数・数えた行・形の違う行（本文は出さない）
  const sub = out.sessions.find((s) => s.file.endsWith('agent-y.jsonl'));
  const file = fs.readFileSync(path.join(proj, 's1', 'subagents', 'agent-y.jsonl'));
  assert.deepEqual({ ...sub.span, anchor: undefined }, { start: 0, end: file.length, sha256: sha(file), lines: 3, used: 2, skipped: 1, anchor: undefined });
  assert.deepEqual(sub.span.anchor, [file.length, sha(file)]);
  const main = out.sessions.find((s) => s.file === 'claude:-work-demo/s1.jsonl');
  const m = fs.readFileSync(path.join(proj, 's1.jsonl'));
  assert.deepEqual([main.span.sha256, main.span.lines, main.span.skipped], [sha(m), nl(m), 0]);
  assert.equal(out.version, PROBE.match(/^KT_VERSION = "([^"]+)"/m)[1]);
});

test('AI セッション: 上限を超える行も区間の指紋に含める（本文は保持しない）', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const p = path.join(proj, 's1.jsonl');
  fs.appendFileSync(p, JSON.stringify({ type: 'user', timestamp: '2026-10-01T00:00:09Z', message: { content: 'x'.repeat(MAX_LINE_BYTES + 10) } }) + '\n');
  const { out } = run(home);
  const s = out.sessions.find((x) => x.file === 'claude:-work-demo/s1.jsonl');
  const bytes = fs.readFileSync(p);
  assert.deepEqual([s.span.end, s.span.sha256, s.span.lines, s.span.skipped], [bytes.length, sha(bytes), nl(bytes), 1]);
});

test('AI セッション: 続きは位置の手前の指紋で検算し、合わなければ最初から読み直す', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const p = path.join(proj, 's1.jsonl');
  const key = 'claude:-work-demo/s1.jsonl';
  const first = run(home).out;
  const s1 = first.sessions.find((s) => s.file === key);
  const anchors = { [key]: s1.span.anchor };
  const more = jl([{ type: 'user', sessionId: 's1', timestamp: '2026-10-02T00:00:00Z', message: { role: 'user', content: SECRET } }]);
  fs.appendFileSync(p, more);
  // 手前が同じ → 続き（add）。区間は前回の終了から
  const next = run(home, { files: first.cursors, anchors }).out.sessions.find((s) => s.file === key);
  assert.deepEqual([next.mode, next.rewound, next.span.start, next.span.lines, next.span.sha256], ['add', null, s1.span.end, 1, sha(Buffer.from(more))]);
  // 手前を書き換えた（同じ長さ）→ 最初から読み直す
  const buf = fs.readFileSync(p);
  buf[s1.span.end - 5] = buf[s1.span.end - 5] === 0x41 ? 0x42 : 0x41;
  fs.writeFileSync(p, buf);
  fs.appendFileSync(p, more);
  const again = run(home, { files: first.cursors, anchors }).out.sessions.find((s) => s.file === key);
  assert.deepEqual([again.mode, again.rewound, again.span.start], ['replace', 'anchor', 0]);
  // 短くなった → 最初から
  fs.writeFileSync(p, more);
  const shrunk = run(home, { files: first.cursors, anchors }).out.sessions.find((s) => s.file === key);
  assert.deepEqual([shrunk.mode, shrunk.rewound], ['replace', 'shrunk']);
});

test('AI セッション: 検算モードは区間を読み直して指紋だけを返す（取り込まない）', { skip: !PY && 'python が無い' }, () => {
  const { home, proj } = fixture();
  const p = path.join(proj, 's1.jsonl');
  const size = fs.statSync(p).size;
  const items = [['claude:-work-demo/s1.jsonl', 0, size], ['claude:-work-demo/s1.jsonl', 10, size + 99], ['claude:gone/x.jsonl', 0, 5], ['claude:../escape', 0, 1]];
  const src = PROBE.replace('KT_VERIFY = []', `KT_VERIFY = ${JSON.stringify(items)}`);
  const r = spawnSync(PY, ['-'], { input: src, env: { ...process.env, HOME: home, USERPROFILE: home }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!r.stdout.includes(SECRET));
  const v = JSON.parse(r.stdout);
  if (process.env.KATALA_TEST_AI_CLI) assert.deepEqual(native(home, {op: 'verify', items}).verify, v.verify);
  assert.equal(v.sessions, undefined, '取り込みはしない');
  assert.deepEqual(v.verify.map((x) => x.state), ['ok', 'short', 'gone', 'gone']);
  assert.equal(v.verify[0].sha256, sha(fs.readFileSync(p)));
  assert.equal(v.verify[0].lines, nl(fs.readFileSync(p)));
});

// ---- Codex の残り枠（probes/codex_limits.py）。偽の codex で app-server の受け答えを確かめる ----

const LIMITS = fs.readFileSync(path.join(__dirname, 'fixtures/reference/codex_limits.py'), 'utf8');

function fakeCodex(mode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-codex-'));
  const bin = path.join(dir, 'codex');
  fs.writeFileSync(bin, `#!/usr/bin/env python3
import json, sys
MODE = ${JSON.stringify(mode)}
n = 0
assert sys.argv[1:] == ["app-server"], sys.argv
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "initialize":
        print(json.dumps({"id": m["id"], "result": {"userAgent": "fake", "codexHome": "/SECRET-HOME"}}), flush=True)
    elif m.get("method") == "account/rateLimits/read":
        n += 1
        print(json.dumps({"method": "account/rateLimits/updated", "params": {"rateLimits": {}}}), flush=True)
        if MODE == "error":
            print(json.dumps({"id": m["id"], "error": {"code": -32600, "message": "chatgpt authentication required to read rate limits"}}), flush=True)
            continue
        if MODE == "empty" or (MODE == "empty-then-full" and n == 1):
            res = {"rateLimits": {"primary": None, "secondary": None}}
        else:
            res = {"rateLimits": {"limitId": "codex", "planType": "SECRET-PLAN", "credits": {"balance": "SECRET-BALANCE"},
                                  "primary": {"usedPercent": 25, "windowDurationMins": 300, "resetsAt": 1900000000},
                                  "secondary": {"usedPercent": 61, "windowDurationMins": 10080, "resetsAt": 1900500000}},
                   "rateLimitResetCredits": {"availableCount": 2}}
        print(json.dumps({"id": m["id"], "result": res}), flush=True)
`);
  fs.chmodSync(bin, 0o755);
  return dir;
}

function limits(dir, src = LIMITS) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-home-'));
  const r = spawnSync(PY, ['-'], { input: src, env: { ...process.env, HOME: home, PATH: `${dir}${path.delimiter}${process.env.PATH}` }, encoding: 'utf8', timeout: 40000 });
  assert.equal(r.status, 0, r.stderr);
  return { raw: r.stdout, out: JSON.parse(r.stdout) };
}

const NO_FAKE = (!PY || process.platform === 'win32') && '偽の codex は macOS / Linux だけ';

test('Codex の残り枠: 窓の長さ・使用率・リセット時刻だけを出す（起動直後の空は 1 回だけ読み直す）', { skip: NO_FAKE }, () => {
  const { raw, out } = limits(fakeCodex('empty-then-full'));
  for (const s of ['SECRET-HOME', 'SECRET-PLAN', 'SECRET-BALANCE', 'availableCount', 'fake']) assert.ok(!raw.includes(s), `${s} が出ている`);
  assert.deepEqual([out.codex, out.empty, out.error], [true, false, null]);
  assert.deepEqual(out.windows, [{ mins: 300, used_pct: 25, resets_at: 1900000000 }, { mins: 10080, used_pct: 61, resets_at: 1900500000 }]);
});

test('Codex の残り枠: 空のまま・失敗・codex が無い', { skip: NO_FAKE }, () => {
  const empty = limits(fakeCodex('empty')).out;
  assert.deepEqual([empty.empty, empty.windows, empty.error], [true, [], null]);
  const err = limits(fakeCodex('error')).out;
  assert.match(err.error, /authentication required/);
  // よくある置き場所も見ないようにして、PATH に codex が無い状態を作る
  const none = LIMITS.replace(/cands = \[[\s\S]*?\]\n/, 'cands = []\n');
  assert.notEqual(none, LIMITS);
  // PATH には python だけを置いた空のディレクトリ（本物の codex を見つけて呼ばない）
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-nocodex-'));
  const exe = spawnSync(PY, ['-c', 'import sys; print(sys.executable)'], { encoding: 'utf8' }).stdout.trim();
  fs.symlinkSync(exe, path.join(dir, PY));
  const r = spawnSync(path.join(dir, PY), ['-'], { input: none, env: { ...process.env, PATH: dir, HOME: dir }, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).codex, false);
});
