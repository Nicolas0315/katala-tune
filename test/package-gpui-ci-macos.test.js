'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { createArtifact } = require('../scripts/ci-gpui-artifact');
const { packageArtifact } = require('../scripts/package-gpui-ci-macos');

function fixture(t, cpu = 0x0100000c) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'gpui-macos-bundle-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const release = path.join(root, 'target', 'release');
  fs.mkdirSync(release, { recursive: true });
  const files = ['katala-tune-gpui', 'tune', 'tune-agent'];
  const bytes = Buffer.alloc(32);
  bytes.writeUInt32LE(0xfeedfacf, 0);
  bytes.writeUInt32LE(cpu, 4);
  bytes.writeUInt32LE(2, 12);
  for (const file of files) fs.writeFileSync(path.join(release, file), bytes);
  fs.writeFileSync(path.join(root, 'package.json'), '{"version":"0.7.0-rc.1"}');
  const env = {
    GITHUB_SHA: 'a'.repeat(40), GITHUB_REPOSITORY: 'example/project',
    GITHUB_WORKFLOW_REF: 'example/project/.github/workflows/gpui-preview.yml@refs/pull/7/merge',
    GITHUB_WORKFLOW_SHA: 'c'.repeat(40), GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1',
  };
  createArtifact({ root, env, platform: 'darwin', arch: 'arm64', run: (_exe, args) => {
    if (args.join(' ') === 'rev-parse HEAD') return env.GITHUB_SHA;
    if (args.join(' ') === 'rev-parse HEAD^{tree}') return 'b'.repeat(40);
    if (args.join(' ') === 'diff --quiet HEAD --') return '';
    throw new Error('Unexpected fixture command.');
  } });
  const source = path.join(root, 'dist', 'gpui-preview');
  const rawManifest = fs.readFileSync(path.join(source, 'manifest.json'));
  const manifestSha256 = createHash('sha256').update(rawManifest).digest('hex');
  return { source, rawManifest, manifestSha256, outDir: path.join(root, 'output'), files, bytes };
}

test('publishes all pinned executables and their original manifest after bundle verification', t => {
  const f = fixture(t);
  const calls = [];
  const result = packageArtifact(f, args => {
    assert.ok(!fs.existsSync(path.join(f.outDir, 'Katala Tune GPUI CI Preview.app')));
    calls.push(args);
  });
  assert.deepEqual(calls.map(args => path.basename(args.at(-1))), [...f.files, ...Array(2).fill(path.basename(result.bundle)), ...f.files]);
  assert.deepEqual(calls[4].slice(0, -1), ['--verify', '--deep', '--strict']);
  assert.ok(calls.slice(5).every(args => args[0] === '--verify' && args[1] === '--strict'));
  const sha256 = createHash('sha256').update(f.bytes).digest('hex');
  assert.deepEqual(result.files, [
    { file: 'katala-tune-gpui', role: 'gui', bytes: f.bytes.length, sha256 },
    { file: 'tune', role: 'diagnostic-cli', bytes: f.bytes.length, sha256 },
    { file: 'tune-agent', role: 'native-sampler', bytes: f.bytes.length, sha256 },
  ]);
  assert.deepEqual(fs.readdirSync(f.outDir), [path.basename(result.bundle)]);
  assert.deepEqual(fs.readFileSync(path.join(result.bundle, 'Contents', 'Resources', 'source-manifest.json')), f.rawManifest);
  for (const file of f.files) {
    assert.deepEqual(fs.readFileSync(path.join(result.bundle, 'Contents', 'MacOS', file)), f.bytes);
  }
  assert.match(fs.readFileSync(path.join(result.bundle, 'Contents', 'Info.plist'), 'utf8'), /org\.katala\.tune\.gpui\.ci-preview/);
  assert.throws(() => packageArtifact(f, () => assert.fail('must not overwrite')), { code: 'EEXIST' });
});

test('rejects a wrong pin and a changed payload before reserving output', t => {
  const f = fixture(t);
  const never = () => assert.fail('must not sign');
  assert.throws(() => packageArtifact({ ...f, manifestSha256: '0'.repeat(64) }, never), /pin mismatch/);
  assert.throws(() => packageArtifact({ ...f, outDir: path.join(f.source, 'output') }, never), /outside the source/);
  fs.appendFileSync(path.join(f.source, 'tune'), 'unexpected');
  assert.throws(() => packageArtifact(f, never), /integrity/);
  assert.equal(fs.existsSync(f.outDir), false);
});

test('wrong binary architecture or failed signature verification leaves no published bundle', t => {
  const wrong = fixture(t, 0x01000007);
  assert.throws(() => packageArtifact(wrong, () => assert.fail('must not sign')), /thin arm64/);
  const right = fixture(t);
  assert.throws(() => packageArtifact(right, args => {
    if (args[0] === '--verify') throw new Error('Synthetic verify failure.');
  }), /Synthetic verify failure/);
  for (const f of [wrong, right]) {
    assert.ok(fs.readdirSync(f.outDir).every(name => name.startsWith('.katala-gpui-stage-')));
  }
});
