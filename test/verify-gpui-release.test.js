'use strict';
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, sign } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');
const { verifyGpuiRelease } = require('../scripts/verify-gpui-release');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gpui-release-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const pkg = Buffer.from('synthetic installer');
  const source = path.join(dir, 'release');
  const publicKey = path.join(dir, 'release.pub');
  const manifestPath = path.join(source, 'manifest.json');
  const signaturePath = path.join(source, 'manifest.json.minisig');
  const { privateKey, publicKey: key } = generateKeyPairSync('ed25519');
  const keyId = Buffer.from('fixture!');
  const boxed = bytes => bytes.toString('base64');
  const publicText = [
    'untrusted comment: synthetic public key',
    boxed(Buffer.concat([Buffer.from('Ed'), keyId, key.export({ format: 'der', type: 'spki' }).subarray(-32)])),
    '',
  ].join('\n');
  const manifest = {
    schema: 'katala_gpui_release.v1', version: '0.7.0-rc.10', channel: 'preview',
    platform: 'win32', architecture: 'x64', file: 'KatalaTune_0.7.0-rc.10_x64-setup.exe',
    bytes: pkg.length, sha256: createHash('sha256').update(pkg).digest('hex'),
  };
  const packagePath = path.join(source, manifest.file);
  fs.mkdirSync(source);
  fs.writeFileSync(publicKey, publicText);
  fs.writeFileSync(packagePath, pkg);
  function signManifest(changes = {}, wrapped = false) {
    // The whitespace is deliberate: the signed input is the original bytes.
    const bytes = Buffer.from(JSON.stringify({ ...manifest, ...changes }, null, 2) + '\n');
    const detached = sign(null, createHash('blake2b512').update(bytes).digest(), privateKey);
    const trusted = 'timestamp:0\tfile:manifest.json';
    const text = [
      'untrusted comment: synthetic signature',
      boxed(Buffer.concat([Buffer.from('ED'), keyId, detached])),
      'trusted comment: ' + trusted,
      boxed(sign(null, Buffer.concat([detached, Buffer.from(trusted)]), privateKey)),
      '',
    ].join('\n');
    fs.writeFileSync(manifestPath, bytes);
    fs.writeFileSync(signaturePath, wrapped ? boxed(Buffer.from(text)) : text);
  }
  signManifest();
  return {
    pkg, packagePath, manifestPath, publicText, signManifest,
    options: { source, publicKey, platform: 'win32', architecture: 'x64', channel: 'preview', currentVersion: '0.7.0-rc.9' },
  };
}

test('verifies a local package signed by an explicitly selected key', t => {
  const f = fixture(t);
  const result = verifyGpuiRelease(f.options);
  assert.equal(result.status, 'signature-verified');
  assert.equal(result.version, '0.7.0-rc.10');
  assert.equal(result.manifestSha256, createHash('sha256').update(fs.readFileSync(f.manifestPath)).digest('hex'));
  f.signManifest({}, true);
  fs.writeFileSync(f.options.publicKey, Buffer.from(f.publicText).toString('base64'));
  assert.equal(verifyGpuiRelease(f.options).file, result.file);
  fs.writeFileSync(f.options.publicKey, f.publicText);
  const cli = [path.join(__dirname, '../scripts/verify-gpui-release.js'),
    '--source', f.options.source, '--public-key', f.options.publicKey, '--platform', f.options.platform,
    '--architecture', f.options.architecture, '--channel', f.options.channel, '--current-version', f.options.currentVersion];
  const output = spawnSync(process.execPath, cli, { encoding: 'utf8' });
  assert.equal(output.status, 0, output.stderr);
  assert.deepEqual(JSON.parse(output.stdout), result);
  const duplicate = spawnSync(process.execPath, [...cli, '--channel', 'stable'], { encoding: 'utf8' });
  assert.equal(duplicate.status, 1);
  assert.equal(duplicate.stdout, '');
});

test('rejects changed signed bytes, changed packages, and a different trust root', t => {
  const f = fixture(t);
  fs.appendFileSync(f.manifestPath, ' ');
  assert.throws(() => verifyGpuiRelease(f.options), /signature: does not verify/);
  f.signManifest();
  const changed = Buffer.from(f.pkg);
  changed[0] ^= 1;
  fs.writeFileSync(f.packagePath, changed);
  assert.throws(() => verifyGpuiRelease(f.options), /package integrity mismatch/);
  fs.writeFileSync(f.packagePath, f.pkg);
  f.signManifest({ bytes: f.pkg.length + 1 });
  assert.throws(() => verifyGpuiRelease(f.options), /package integrity mismatch/);
  f.signManifest();
  const wrongKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  fs.writeFileSync(f.options.publicKey, 'untrusted comment: another synthetic key\n'
    + Buffer.concat([Buffer.from('Edfixture!'), wrongKey]).toString('base64'));
  assert.throws(() => verifyGpuiRelease(f.options), /signature: does not verify/);
});

test('rejects a public key stored inside the canonical release directory', t => {
  const f = fixture(t);
  const bundled = path.join(f.options.source, 'keys');
  fs.mkdirSync(bundled);
  fs.writeFileSync(path.join(bundled, 'release.pub'), f.publicText);
  assert.throws(() => verifyGpuiRelease({ ...f.options, publicKey: path.join(bundled, 'release.pub') }), /outside the release directory/);

  const alias = path.join(path.dirname(f.options.publicKey), 'bundled-key-alias');
  fs.symlinkSync(bundled, alias, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => verifyGpuiRelease({ ...f.options, publicKey: path.join(alias, 'release.pub') }), /outside the release directory/);
});

test('enforces the signed target, channel, version order, and safe package naming', t => {
  const f = fixture(t);
  const verify = changes => verifyGpuiRelease({ ...f.options, ...changes });
  for (const currentVersion of ['0.7.0-rc.10+other', '0.7.0-rc.11', '0.7.0', '0.8.0-dev']) {
    assert.throws(() => verify({ currentVersion }), /not newer/);
  }
  for (const version of ['00.7.0-rc.10', '0.07.0-rc.10', '0.7.0-rc.09', '0.7.0-rc.10\n']) {
    f.signManifest({ version });
    assert.throws(() => verify(), /invalid release version/);
  }
  for (const file of ['../outside.exe', 'folder/inside.exe', 'folder\\inside.exe', 'file:stream.exe', 'NUL.exe', 'setup.exe\n']) {
    f.signManifest({ file });
    assert.throws(() => verify(), /package filename/);
  }
  f.signManifest({ architecture: 'arm64' });
  assert.throws(() => verify(), /target mismatch/);
  f.signManifest({ channel: 'stable' });
  assert.throws(() => verify({ channel: 'stable' }), /channel mismatch/);
  f.signManifest({ channel: 'stable', version: '0.7.0' });
  assert.equal(verify({ channel: 'stable', currentVersion: '0.7.0-rc.99' }).version, '0.7.0');
  f.signManifest({ schema: 'katala_gpui_preview.v2' });
  assert.throws(() => verify(), /manifest schema/);
  f.signManifest({ bytes: 0 });
  assert.throws(() => verify(), /size or digest/);
  f.signManifest();
  const actual = path.join(f.options.source, 'other.exe');
  fs.renameSync(f.packagePath, actual);
  fs.linkSync(actual, f.packagePath);
  assert.throws(() => verify(), /package\/metadata/);
});
