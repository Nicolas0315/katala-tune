#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { readChecked } = require('./inspect-gpui-artifact');
const { parsePublicKey, verifySignature } = require('./verify-release');
const { SEMVER } = require('./version');

const SCHEMA = 'katala_gpui_release.v1';
const MANIFEST = 'manifest.json';
const SIGNATURE = 'manifest.json.minisig';
const MAX_PACKAGE = 256 * 1024 * 1024;
const CHANNELS = new Set(['stable', 'preview']);
const TARGETS = new Set(['darwin/arm64', 'darwin/x64', 'win32/x64']);

function versionParts(version) {
  const valid = typeof version === 'string' && version.length <= 128 && !/[\r\n]/.test(version) && SEMVER.exec(version);
  if (!valid) throw new Error('invalid release version');
  return { numbers: valid.slice(1, 4).map(BigInt), prerelease: valid[4]?.split('.') };
}

function compareVersions(a, b) {
  const order = (first, second) => first === second ? 0 : first > second ? 1 : -1;
  for (let i = 0; i < 3; i++) {
    const difference = order(a.numbers[i], b.numbers[i]);
    if (difference) return difference;
  }
  if (!a.prerelease || !b.prerelease) return order(Number(!a.prerelease), Number(!b.prerelease));
  for (let i = 0; i < Math.min(a.prerelease.length, b.prerelease.length); i++) {
    const first = a.prerelease[i];
    const second = b.prerelease[i];
    const firstNumeric = /^[0-9]+$/.test(first);
    const secondNumeric = /^[0-9]+$/.test(second);
    if (firstNumeric !== secondNumeric) return firstNumeric ? -1 : 1;
    const difference = firstNumeric ? order(BigInt(first), BigInt(second)) : order(first, second);
    if (difference) return difference;
  }
  return order(a.prerelease.length, b.prerelease.length);
}

function validateManifest(manifest, { channel, platform, architecture }, current) {
  const fields = ['schema', 'version', 'channel', 'platform', 'architecture', 'file', 'bytes', 'sha256'];
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)
      || Object.keys(manifest).length !== fields.length || !fields.every(field => Object.hasOwn(manifest, field))
      || manifest.schema !== SCHEMA) throw new Error('invalid release manifest schema');

  const candidate = versionParts(manifest.version);
  if (manifest.channel !== channel || (channel === 'preview') !== Boolean(candidate.prerelease)) throw new Error('release channel mismatch');
  if (manifest.platform !== platform || manifest.architecture !== architecture) throw new Error('release target mismatch');
  if (compareVersions(candidate, current) <= 0) throw new Error('release is not newer than the installed version');

  const { file, bytes, sha256 } = manifest;
  const suffix = platform === 'win32' ? /\.exe$/ : /\.(?:dmg|app\.tar\.gz)$/;
  if (typeof file !== 'string' || file.length > 128 || /[\r\n]/.test(file)
      || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(file) || !suffix.test(file)
      || /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])\./i.test(file)) throw new Error('invalid release package filename');
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_PACKAGE
      || typeof sha256 !== 'string' || sha256.length !== 64 || !/^[a-f0-9]{64}$/.test(sha256)) throw new Error('invalid release package size or digest');
}

function verifyGpuiRelease({ source, publicKey, channel, platform, architecture, currentVersion }) {
  if (typeof source !== 'string' || !path.isAbsolute(source)
      || typeof publicKey !== 'string' || !path.isAbsolute(publicKey)
      || !CHANNELS.has(channel) || !TARGETS.has(`${platform}/${architecture}`)) throw new Error('invalid GPUI release verification arguments');
  const current = versionParts(currentVersion);
  const directory = fs.realpathSync(source);
  const keyDirectory = fs.realpathSync(path.dirname(publicKey));
  const keyLocation = path.relative(directory, keyDirectory);
  if (!path.isAbsolute(keyLocation) && keyLocation !== '..' && !keyLocation.startsWith(`..${path.sep}`)) {
    throw new Error('trusted public key must be outside the release directory');
  }

  // Also accept native Minisign text files, whose contents the existing
  // verifier expects to receive wrapped in standard Base64.
  const loadBox = (directory, file, role) => {
    const { raw } = readChecked(directory, file, role, 16 * 1024, true);
    return raw.toString('ascii').startsWith('untrusted comment: ') ? raw.toString('base64') : raw.toString('utf8');
  };
  const pub = parsePublicKey(loadBox(keyDirectory, path.basename(publicKey), 'public-key'));
  const signature = loadBox(directory, SIGNATURE, 'signature');
  const manifestFile = readChecked(directory, MANIFEST, 'manifest', 64 * 1024, true);
  verifySignature(manifestFile.raw, signature, pub);

  const manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifestFile.raw));
  validateManifest(manifest, { channel, platform, architecture }, current);
  const artifact = readChecked(directory, manifest.file, 'package', manifest.bytes);
  if (artifact.bytes !== manifest.bytes || artifact.sha256 !== manifest.sha256) throw new Error('release package integrity mismatch');
  return { status: 'signature-verified', manifestSha256: manifestFile.sha256, ...manifest };
}

if (require.main === module) {
  try {
    const { values } = parseArgs({
      options: {
        source: { type: 'string', multiple: true },
        'public-key': { type: 'string', multiple: true },
        channel: { type: 'string', multiple: true },
        platform: { type: 'string', multiple: true },
        architecture: { type: 'string', multiple: true },
        'current-version': { type: 'string', multiple: true },
      },
    });
    if (Object.keys(values).length !== 6 || Object.values(values).some(value => value.length !== 1)) throw new Error('specify every option exactly once');
    console.log(JSON.stringify(verifyGpuiRelease({
      source: values.source[0],
      publicKey: values['public-key'][0],
      channel: values.channel[0],
      platform: values.platform[0],
      architecture: values.architecture[0],
      currentVersion: values['current-version'][0],
    })));
  } catch (error) {
    console.error(`GPUI release verification failed: ${error.message}`);
    process.exitCode = 1;
  }
}
module.exports = { verifyGpuiRelease };
