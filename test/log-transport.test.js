'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { syncNode, mergeLogons } = require('../lib/logs');
const { windowsRemoteTransport, windowsLogonsTransport } = require('./fixtures/reference/windows-log-transport.cjs');

const sourceNames = ['win_system', 'win_application', 'neonmonitor'];
const node = { id: 'example-node', alias: 'example-node', os: 'windows', network: false };
const data = { probe: 'win_logs', implementation: 'rust', sources: Object.fromEntries(sourceNames.map(s => [s, { cursor: '10', rows: [], dropped: 0 }])) };
const ok = { code: 0, out: JSON.stringify(data), err: '' };

test('Windows log body travels on SSH stdin while bootstrap command stays fixed', () => {
  const script = Buffer.from('# synthetic\n'.repeat(2048));
  const small = windowsRemoteTransport({}, Buffer.from('Write-Output 1\n'));
  const large = windowsRemoteTransport({ win_system: '-9007199254740991' }, script);
  assert.equal(large.command, small.command);
  assert.ok(Buffer.byteLength(large.command) < 8191);
  assert.doesNotMatch(large.command, /printf|\|/);
  const frame = large.input.split('\n');
  assert.deepEqual(frame.slice(0, 6), ['KTLOG1', 'events', '-9007199254740991', '0', '0', String(script.length)]);
  assert.equal(Buffer.from(frame[7], 'base64').compare(script), 0);
  assert.equal(frame[6], require('node:crypto').createHash('sha256').update(script).digest('hex'));
  // The bootstrap reads exactly 8 lines and never waits for stdin EOF, which can stall behind Git Bash.
  assert.equal(frame.length, 9);
  assert.equal(frame[8], '');
  assert.equal(windowsLogonsTransport({ win_security: '9223372036854775807:9223372036854775807' }, script).command, large.command);
});

test('Windows log bootstrap silences progress records before running the body', () => {
  const { command } = windowsRemoteTransport({}, Buffer.from('Write-Output 1\n'));
  const lines = Buffer.from(command.split(' ').pop(), 'base64').toString('utf16le').split('\n');
  assert.ok(lines.slice(0, 3).includes('$ProgressPreference="SilentlyContinue"'));
  assert.ok(lines.some((l) => l.includes('$i.ReadLine()')));
  assert.ok(!lines.some((l) => l.includes('ReadToEnd')));
});

test('Windows log transport rejects empty body and normalizes BOM/CRLF', () => {
  assert.throws(() => windowsRemoteTransport({}, Buffer.alloc(0)), /Invalid Windows log transport request/);
  const lf = windowsRemoteTransport({}, Buffer.from('param()\nWrite-Output 1\n'));
  assert.deepEqual(windowsRemoteTransport({}, Buffer.from('\uFEFFparam()\r\nWrite-Output 1\r\n')), lf);
});

test('nonzero/timeout with valid JSON cannot advance log cursors', async () => {
  for (const result of [{ ...ok, code: 255 }, { ...ok, code: null, err: 'timeout 90000ms' }]) {
    const calls = [];
    const db = { cursor: () => ({ cursor: '5' }), cursorError: (...a) => calls.push(['error', ...a]),
      cursorOk: (...a) => calls.push(['ok', ...a]), insertLogs: () => { throw Error('unverified rows'); } };
    let runs = 0;
    const fake = async () => { runs++; return result; };
    const module = { exports: {} };
    require('node:vm').runInNewContext(require('node:fs').readFileSync(require.resolve('../lib/logs'), 'utf8'), {
      module, exports: module.exports, __dirname: require('node:path').dirname(require.resolve('../lib/logs')), Buffer,
      require: name => name === './collect' ? { ...require('../lib/collect'), run: fake } : name === './windows-log-transport' ? { ...require('../lib/windows-log-transport'), runWindowsLogs: async () => { throw Error('Real SSH forbidden'); } } : require(require.resolve(name, { paths: [require('node:path').dirname(require.resolve('../lib/logs'))] })),
    });
    const summary = await module.exports.syncNode(db, node, { runWindows: fake });
    assert.equal(runs, 1);
    assert.ok(summary.error);
    assert.equal(calls.filter(c => c[0] === 'error').length, 3);
    assert.equal(calls.filter(c => c[0] === 'ok').length, 0);
  }
});

test('failed Security transport preserves verified event sources without accepting Security JSON', () => {
  const sec = { code: 255, out: JSON.stringify({ probe: 'win_logons', implementation: 'rust', sources: { win_security: { cursor: '9', rows: [], dropped: 0 } } }), err: 'synthetic disconnect' };
  const merged = JSON.parse(mergeLogons(ok, sec).out);
  assert.deepEqual(merged.sources.win_system, data.sources.win_system);
  assert.ok(merged.sources.win_security.error);
  assert.equal(merged.sources.win_security.cursor, undefined);
});

const { runWindowsLogs } = require('../lib/windows-log-transport');
const payload = Buffer.from('x'.repeat(20000));
test('finite log runner writes complete stdin and reads both EOFs', async () => {
  const script = 'process.stdin.resume();let n=0;process.stdin.on("data",b=>n+=b.length);process.stdin.on("end",()=>{process.stdout.write(JSON.stringify({bytes:n,text:"日本語"}));process.stderr.write("warning");});';
  const result = await runWindowsLogs(process.execPath, ['-e', script], { input: payload, timeoutMs: 5000 });
  assert.equal(result.code, 0);
  assert.deepEqual(JSON.parse(result.out), { bytes: payload.length, text: '日本語' });
  assert.equal(result.err, 'warning');
});

test('finite log runner rejects valid JSON followed by nonzero and timeout', async () => {
  for (const [script, timeoutMs] of [
    ['process.stdin.resume();process.stdin.on("end",()=>{process.stdout.write("{}");process.exitCode=7;});', 5000],
    ['process.stdin.resume();process.stdout.write("{}");setInterval(()=>{},1000);', 100],
  ]) {
    const result = await runWindowsLogs(process.execPath, ['-e', script], { input: 'fixture', timeoutMs });
    assert.deepEqual(result, { code: null, out: '', err: 'Windows log transport failed' });
  }
});

// Deterministic stream faults: no external program or SSH may be spawned here.
function pipeFixture(mode) {
  const { EventEmitter } = require('node:events');
  const child = new EventEmitter();
  child.kill = () => true;
  for (const stream of ['stdin', 'stdout', 'stderr']) child[stream] = Object.assign(new EventEmitter(), { destroy() {} });
  child.stdin.end = (_input, callback) => queueMicrotask(() => {
    if (mode === 'write-error') { callback(Error('fixture')); return; }
    callback();
    child.stdout.emit('data', Buffer.from('{}'));
    if (mode === 'stdout-limit') child.stdout.emit('data', Buffer.alloc(4 * 1024 * 1024 + 1));
    if (mode === 'stderr-limit') child.stderr.emit('data', Buffer.alloc(64 * 1024 + 1));
    if (mode === 'invalid-utf8') child.stdout.emit('data', Buffer.from([255]));
    if (mode.endsWith('-error')) child[mode.split('-')[0]].emit('error', Error('fixture'));
    child.stdout.emit('end');
    if (mode !== 'stderr-no-eof') child.stderr.emit('end');
    child.emit('exit', 0);
    if (mode !== 'no-close') child.emit('close', 0);
  });
  return child;
}
test('finite log runner refuses pipe failures, output overflow and missing EOF', async () => {
  for (const mode of ['write-error', 'stdout-error', 'stderr-error', 'stdout-limit', 'stderr-limit', 'invalid-utf8', 'stderr-no-eof', 'no-close']) {
    const result = await runWindowsLogs('fixture', [], { input: 'fixture', timeoutMs: 20 }, () => pipeFixture(mode));
    assert.deepEqual(result, { code: null, out: '', err: 'Windows log transport failed' }, mode);
  }
});

test('verified logs keep DB idempotency; failed transport preserves stored cursor', async t => {
  const { openDb } = require('../lib/db');
  const fs = require('node:fs');
  const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(), 'kt-log-'));
  const db = openDb(dir);
  t.after(() => { db.db.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const row = { uid: '10', ts: 1800000000000, message: 'synthetic', level: 'info', provider: 'Display', event_id: null };
  const result = { ...ok, out: JSON.stringify({ ...data, sources: { ...data.sources, win_system: { cursor: '10', rows: [row], dropped: 0 } } }) };
  assert.equal((await syncNode(db, node, { runWindows: async () => result })).sources.win_system.inserted, 1);
  assert.equal((await syncNode(db, node, { runWindows: async () => result })).sources.win_system.inserted, 0);
  assert.ok((await syncNode(db, node, { runWindows: async () => ({ ...result, code: 255 }) })).error);
  assert.equal(db.cursor(node.id, 'win_system').cursor, '10');
  assert.ok(db.cursor(node.id, 'win_system').last_error);
});

test('Windows Git Bash executes >8191-byte bodies and rejects corrupt or truncated stdin', { skip: process.platform !== 'win32' && !process.env.KATALA_TEST_PWSH && 'Windows Git Bash + PS5.1 or explicit local PowerShell fixture' }, async t => {
  const fs = require('node:fs');
  const path = require('node:path');
  const bash = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Git', 'bin', 'bash.exe');
  const executable = process.platform === 'win32' ? bash : process.env.KATALA_TEST_PWSH;
  assert.ok(fs.existsSync(executable), 'A local PowerShell test runtime is required');
  const script = Buffer.from('param([long]$SysCursor,[long]$AppCursor,[long]$NeonCursor)\n' + '# padding\n'.repeat(2000) + '[Console]::WriteLine("{`"text`":`"日本語`",`"cursor`":"+$SysCursor+"}")\n');
  const transport = windowsRemoteTransport({ win_system: '42' }, script);
  const args = command => process.platform === 'win32' ? ['-c', command] : command.split(' ').slice(1);
  const execute = input => runWindowsLogs(executable, args(transport.command), { input, timeoutMs: 30000 });
  await t.test('complete frame exits while stdin remains open', async t => {
    const { spawn } = require('node:child_process');
    const { once } = require('node:events');
    const child = spawn(executable, args(transport.command), { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    t.after(() => { child.stdin.destroy(); if (child.exitCode === null) child.kill('SIGKILL'); });
    const closed = once(child, 'close');
    const output = [];
    child.stdout.on('data', chunk => output.push(chunk));
    child.stderr.resume();
    child.stdin.on('error', () => {});
    const timer = setTimeout(() => child.kill('SIGKILL'), 30000);
    t.after(() => clearTimeout(timer));
    child.stdin.write(transport.input);
    const [code, signal] = await closed;
    assert.equal(signal, null, 'frame processing must finish without stdin EOF');
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(Buffer.concat(output).toString('utf8')), { text: '日本語', cursor: 42 });
  });
  const result = await execute(transport.input);
  assert.equal(result.code, 0, result.err);
  assert.deepEqual(JSON.parse(result.out), { text: '日本語', cursor: 42 });
  const fields = transport.input.split('\n');
  const changed = (i, v) => { const a = [...fields]; a[i] = v; return a.join('\n'); };
  for (const [name, input] of [
    ['empty', ''], ['missing-final-quantum', transport.input.slice(0, -5)], ['partial-quantum', transport.input.slice(0, -2)],
    ['missing-line', fields.slice(0, 7).join('\n')], ['extra-byte', changed(7, fields[7] + 'A')], ['empty-body', changed(7, '')], ['bad-hash', changed(6, '0'.repeat(64))], ['bad-cursor', changed(2, '42;Write-Output bad')],
    ['bad-length', changed(5, '0')], ['bad-kind', changed(1, 'other')], ['invalid-base64', changed(7, '!')],
  ]) await t.test(name, async () => assert.equal((await execute(input)).code, null));
  // 8 行のフレームだけを読み、EOF は待たない。後ろに続くデータは読まれず、実行もされない
  for (const tail of ['A', '\n', 'Write-Output bad\n']) {
    const r = await execute(transport.input + tail);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(JSON.parse(r.out), { text: '日本語', cursor: 42 });
  }
  for (const body of [Buffer.from('param(\n'), Buffer.from([255]), Buffer.from('param()\n[Console]::WriteLine("{}")\nexit 7')]) {
    const t = windowsRemoteTransport({}, body);
    assert.equal((await runWindowsLogs(executable, args(t.command), { input: t.input, timeoutMs: 30000 })).code, null);
  }
  const logons = windowsLogonsTransport({ win_security: '9223372036854775807:9223372036854775807' }, Buffer.from('param([long]$SecCursor,[long]$SecTime)\n[Console]::WriteLine("$SecCursor`n$SecTime")'));
  const security = await runWindowsLogs(executable, args(logons.command), { input: logons.input, timeoutMs: 30000 });
  assert.equal(security.code, 0);
  assert.equal(security.out.trim().replace(/\r/g, ''), '9223372036854775807\n9223372036854775807');
});

test('completion observed after deadline is refused even before timer dispatch', async () => {
  const fs = require('node:fs');
  const vm = require('node:vm');
  const filename = require.resolve('../lib/windows-log-transport');
  const realRequire = require('node:module').createRequire(filename);
  let now = 0;
  const child = pipeFixture('unused');
  child.stdin.end = (_input, cb) => queueMicrotask(() => {
    cb(); child.stdout.emit('data', Buffer.from('{}'));
    child.stdout.emit('end'); child.stderr.emit('end');
    now = 11;
    child.emit('close', 0);
  });
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(filename, 'utf8'), {
    module, __dirname: require('node:path').dirname(filename), Buffer, TextDecoder, setTimeout, clearTimeout,
    require: name => name === 'node:perf_hooks' ? { performance: { now: () => now } } : realRequire(name),
  });
  const result = await module.exports.runWindowsLogs('fixture', [], { input: 'fixture', timeoutMs: 10 }, () => child);
  assert.equal(result.code, null);
  assert.equal(result.out, '');
});

test('fetch launches independent native modes and honors disabled Security collection', async () => {
  for (const network of [false, true]) {
    const calls = [];
    const db = { cursor: () => ({ cursor: '5' }), cursorError() {}, cursorOk() {}, insertLogs: () => 0 };
    await syncNode(db, { ...node, network }, { runWindows: async (cmd, args, options) => {
      calls.push({ cmd, args, options });
      assert.equal(cmd, 'ssh');
      assert.equal(args.at(-2), node.alias);
      assert.equal(options.input, '');
      assert.match(args.at(-1), /^exec ~\/\.katala-tune\/bin\/tune-agent\.exe logs-(events|logons) [0-9 -]+$/);
      assert.equal(options.timeoutMs, 90000);
      return args.at(-1).includes('logs-logons')
        ? { code: 0, out: JSON.stringify({ probe: 'win_logons', implementation: 'rust', sources: { win_security: { cursor: '10', rows: [], dropped: 0 } } }), err: '' } : ok;
    } });
    assert.equal(calls.length, network ? 2 : 1);
    if (network) assert.notEqual(calls[0].args.at(-1), calls[1].args.at(-1));
  }
});

test('Security failure keeps its prior DB cursor while verified event cursors advance', async t => {
  const fs = require('node:fs');
  const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(), 'kt-log-sec-'));
  const db = require('../lib/db').openDb(dir);
  t.after(() => { db.db.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  db.cursorOk(node.id, 'win_security', '5', 0, 0);
  const summary = await syncNode(db, { ...node, network: true }, { runWindows: async (_cmd, args) => args.at(-1).includes('logs-logons')
    ? { code: 255, out: JSON.stringify({ sources: { win_security: { cursor: '99', rows: [] } } }), err: 'synthetic disconnect' } : ok });
  assert.equal(summary.sources.win_system.inserted, 0);
  assert.equal(db.cursor(node.id, 'win_system').cursor, '10');
  assert.equal(db.cursor(node.id, 'win_security').cursor, '5');
  assert.equal(db.cursor(node.id, 'win_security').last_error, 'synthetic disconnect');
});
