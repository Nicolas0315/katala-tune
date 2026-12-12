'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { packageInstaller } = require('../scripts/package-gpui-windows');

const sha = value => createHash('sha256').update(value).digest('hex');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gpui-nsis-test-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, 'CI artifact');
  const outDir = path.join(root, 'installer output');
  fs.mkdirSync(source);
  fs.mkdirSync(outDir);
  const entries = [['katala-tune-gpui.exe', 'gui'], ['tune.exe', 'diagnostic-cli'], ['tune-agent.exe', 'native-sampler']];
  const files = entries.map(([file, role]) => {
    fs.writeFileSync(path.join(source, file), role);
    return { file, role, bytes: Buffer.byteLength(role), sha256: sha(role) };
  });
  const raw = JSON.stringify({
    schema: 'katala_gpui_preview.v2', version: '0.7.0-rc.1', revision: 'a'.repeat(40), sourceTree: 'b'.repeat(40),
    platform: 'win32', architecture: 'x64', build: { profile: 'release', target: 'x86_64-pc-windows-msvc' },
    ci: {
      repository: 'example/project', workflowRef: 'example/project/.github/workflows/gpui-preview.yml@refs/pull/1/merge',
      workflowSha: 'a'.repeat(40), eventName: 'pull_request', runId: '123', runAttempt: '1',
    },
    files,
  });
  fs.writeFileSync(path.join(source, 'manifest.json'), raw);
  return { source, outDir, makensis: path.join(root, 'NSIS compiler fixture'), manifestSha256: sha(raw) };
}

test('embeds exactly the pinned Windows payload and emits the installer hash', async t => {
  const options = fixture(t);
  fs.writeFileSync(path.join(options.source, 'untrusted-extra.exe'), 'extra');
  const receipt = await packageInstaller(options, (compiler, args, { cwd }) => {
    assert.equal(compiler, options.makensis);
    assert.equal(path.dirname(cwd), fs.realpathSync(options.outDir));
    assert.equal(fs.readFileSync(path.join(cwd, 'pin.nsh'), 'utf8'), `!define GPUI_PACKAGE_PIN "${options.manifestSha256}"\n`);
    assert.deepEqual(args, ['gpui-preview.nsi']);
    assert.deepEqual(fs.readdirSync(cwd).sort(), ['gpui-preview.nsi', 'katala-tune-gpui.exe', 'launch-gpui-preview.cmd', 'manifest.json', 'pin.nsh', 'tune-agent.exe', 'tune.exe']);
    assert.equal(sha(fs.readFileSync(path.join(cwd, 'manifest.json'))), options.manifestSha256);
    assert.equal(fs.readFileSync(path.join(cwd, 'tune-agent.exe'), 'utf8'), 'native-sampler');
    fs.writeFileSync(path.join(cwd, 'katala-tune-gpui-preview-x64-setup.exe'), 'synthetic installer');
  });
  assert.equal(receipt.sha256, sha('synthetic installer'));
  assert.equal(receipt.manifestSha256, options.manifestSha256);
  assert.equal(receipt.revision, 'a'.repeat(40));
  assert.equal(fs.readFileSync(receipt.installer, 'utf8'), 'synthetic installer');
  await assert.rejects(packageInstaller(options, () => assert.fail('must not compile for an occupied output')), /already exists/);
  assert.equal(fs.readFileSync(receipt.installer, 'utf8'), 'synthetic installer');
});

test('rejects bad pins or altered executables before invoking the compiler', async t => {
  const options = fixture(t);
  const forbid = () => assert.fail('must not invoke compiler');
  await assert.rejects(packageInstaller({ ...options, manifestSha256: 'c'.repeat(64) }, forbid), /differs from the supplied pin/);
  fs.appendFileSync(path.join(options.source, 'tune.exe'), '+changed');
  await assert.rejects(packageInstaller(options, forbid), /diagnostic-cli\/integrity/);
  assert.deepEqual(fs.readdirSync(options.outDir), []);
});

test('leaves no packaging output or staging directory if the compiler fails', async t => {
  const options = fixture(t);
  await assert.rejects(packageInstaller(options, (_compiler, _args, { cwd }) => {
    fs.writeFileSync(path.join(cwd, 'katala-tune-gpui-preview-x64-setup.exe'), 'partial compiler output');
    throw new Error('fixture compiler failure');
  }), /fixture compiler failure/);
  assert.deepEqual(fs.readdirSync(options.outDir), []);
});
