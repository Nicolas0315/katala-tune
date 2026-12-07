'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');

// Replace the process boundary before loading the collectors. Even a regression
// can only record a request and receive synthetic stdout.
const spawn = test.mock.method(require('node:child_process'), 'spawn', () => {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.stdin.on('finish', () => {
    child.stdout.end(JSON.stringify({ probe: 'windows', items: [] }));
    child.stderr.end();
    child.emit('close', 0);
  });
  return child;
});
const { probeAll, probeExchange, probeNode } = require('../lib/collect');
const { loadConfig } = require('../lib/nodes');
const { inventoryNode } = require('../lib/inventory');
const { auditNode } = require('../lib/hygiene');
const { syncNode } = require('../lib/logs');

const helper = {
  schema: 'katala-tune/action-helper/v2', source_sha: 'a'.repeat(40),
  tune_sha256: 'b'.repeat(64), manifest_sha256: 'c'.repeat(64), run_id: 1, attempt: 1,
};
const windows = { id: 'test-windows', alias: 'probe.invalid', os: 'windows', action_helper: helper };
const cmd = { ...windows, ssh_shell: 'CmD' };
const refusal = /cmd-non-neutral-command/;

test('remote Windows cmd declaration blocks snapshot collection before SSH is started', async () => {
  spawn.mock.resetCalls();
  const [result] = await probeAll([cmd]);
  assert.equal(spawn.mock.callCount(), 0);
  assert.equal(result.ok, false);
  assert.match(result.error, refusal);
  assert.equal(result.data, undefined);
  const exchange = await probeExchange(cmd, helper.tune_sha256, false, false, false);
  assert.match(exchange.err, refusal);
  assert.equal(spawn.mock.callCount(), 0);
});

test('probe reports cmd refusal before helper validation and after ledger exclusion', async () => {
  spawn.mock.resetCalls();
  const noHelper = { ...cmd, action_helper: undefined };
  const retired = await probeNode({ ...noHelper, status: 'retired' });
  assert.equal(retired.skipped, true);
  assert.equal(retired.reason, 'excluded');
  const result = await probeNode(noHelper);
  assert.equal(spawn.mock.callCount(), 0);
  assert.equal(result.ok, false);
  assert.match(result.error, refusal);
});

test('selected alias inherits cmd from the full ledger even when OS and alias casing differ', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-cmd-collector-'));
  try {
    const file = path.join(dir, 'nodes.json');
    fs.writeFileSync(file, JSON.stringify({ nodes: [
      { ...windows, id: 'test-declared-bash', ssh_shell: 'bash' },
      { id: 'test-mixed-os', alias: windows.alias, os: 'macos' },
      { ...cmd, alias: 'PROBE.invalid' },
    ] }));
    const selected = loadConfig(file).nodes.filter((node) => node.id !== cmd.id);
    assert.equal(selected.length, 2);
    spawn.mock.resetCalls();
    const results = await probeAll(selected);
    const mixed = selected.find((node) => node.os === 'macos');
    const logs = await syncNode({ cursor() {}, cursorError() {} }, mixed);
    assert.equal(spawn.mock.callCount(), 0);
    for (const result of results) {
      assert.equal(result.ok, false);
      assert.match(result.error, refusal);
      assert.equal(result.data, undefined);
    }
    assert.match(logs.error, refusal);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

for (const [name, collect] of [['inventory', inventoryNode], ['repo hygiene', auditNode]]) {
  test(`remote Windows cmd declaration blocks shell-dependent ${name}`, async () => {
    spawn.mock.resetCalls();
    const result = await collect(cmd);
    assert.equal(spawn.mock.callCount(), 0);
    assert.equal(result.ok, false);
    assert.match(result.error, refusal);
  });
}

test('local Windows and configured or default Git Bash still collect snapshots', async () => {
  spawn.mock.resetCalls();
  const results = await probeAll([windows, { ...windows, ssh_shell: 'bash' }, { ...cmd, local: true }]);
  assert.deepEqual(results.map((result) => result.ok), [true, true, true]);
  assert.deepEqual(spawn.mock.calls.map(({ arguments: [program] }) => program === 'ssh'), [true, true, false]);
  assert.equal(path.basename(spawn.mock.calls[2].arguments[0]), 'tune.exe');
});

test('shell-neutral Windows event log collection remains available for cmd', async () => {
  spawn.mock.resetCalls();
  const db = { cursor() {}, cursorOk() {}, insertLogs: () => 0 };
  let calls = 0;
  const result = await syncNode(db, { ...cmd, network: false }, {
    runWindows: async (program, args) => {
      calls++;
      assert.equal(program, 'ssh');
      assert.match(args.at(-1), /^powershell\.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand [A-Za-z0-9+/=]+$/);
      const launch = Buffer.from(args.at(-1).split(' ').at(-1), 'base64').toString('utf16le');
      assert.match(launch, /^\$ProgressPreference='SilentlyContinue';/);
      assert.match(launch, /tune-agent\.exe/);
      assert.match(launch, /logs-events 0 0 0/);
      const source = { rows: [], cursor: '1', dropped: 0 };
      return { code: 0, out: JSON.stringify({ probe: 'win_logs', implementation: 'rust', sources: { win_system: source, win_application: source, neonmonitor: source } }), err: '' };
    },
  });
  assert.equal(calls, 1);
  assert.equal(result.error, undefined);
  assert.equal(spawn.mock.callCount(), 0);
});
