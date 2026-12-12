#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { parseArgs } = require('node:util');
const { inspectArtifact } = require('./inspect-gpui-artifact');

const TITLE = 'Katala Tune GPUI CI Preview';
const BUNDLE_ID = 'org.katala.tune.gpui.ci-preview';
const EXECUTABLE = 'katala-tune-gpui';
const ICON = path.join(__dirname, '..', 'build', 'icon.icns');

function appPlist({ version, revision }) {
  // The artifact inspector has already restricted both interpolated fields.
  const versionCore = version.split(/[-+]/, 1)[0];
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>${TITLE}</string>
  <key>CFBundleDisplayName</key><string>${TITLE}</string>
  <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
  <key>CFBundleExecutable</key><string>${EXECUTABLE}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>icon.icns</string>
  <key>CFBundleShortVersionString</key><string>${versionCore}</string>
  <key>CFBundleVersion</key><string>${versionCore}</string>
  <key>KatalaTuneVersion</key><string>${version}</string>
  <key>KatalaTuneRevision</key><string>${revision}</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
</dict></plist>
`;
}

function checkMachO(file) {
  const fd = fs.openSync(file, 'r');
  const header = Buffer.alloc(32);
  try {
    if (fs.readSync(fd, header) !== header.length
        || header.readUInt32LE(0) !== 0xfeedfacf
        || header.readUInt32LE(4) !== 0x0100000c
        || header.readUInt32LE(12) !== 2) {
      throw new Error('Payload is not a thin arm64 Mach-O executable.');
    }
  } finally {
    fs.closeSync(fd);
  }
}

function signedFile(file) {
  const hash = createHash('sha256');
  const buffer = Buffer.alloc(1024 * 1024);
  const fd = fs.openSync(file, 'r');
  let bytes = 0;
  try {
    for (;;) {
      const count = fs.readSync(fd, buffer);
      if (count === 0) break;
      hash.update(buffer.subarray(0, count));
      bytes += count;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { bytes, sha256: hash.digest('hex') };
}

function packageArtifact({ source, outDir, manifestSha256 }, codesign = args => (
  execFileSync('/usr/bin/codesign', args, { stdio: ['ignore', 2, 'inherit'] })
)) {
  if (![source, outDir].every(value => typeof value === 'string' && path.isAbsolute(value) && !value.includes('\0'))
      || typeof manifestSha256 !== 'string' || manifestSha256.length !== 64 || !/^[a-f0-9]+$/.test(manifestSha256)) {
    throw new Error('Pass absolute --source and --out-dir paths and a lower-case --manifest-sha256.');
  }
  const options = { source, platform: 'darwin', architecture: 'arm64' };
  const receipt = inspectArtifact(options);
  if (receipt.manifestSha256 !== manifestSha256) throw new Error('Manifest SHA-256 pin mismatch.');
  const normalizedOutput = path.resolve(outDir);
  const parent = fs.realpathSync(path.dirname(normalizedOutput));
  const dir = path.join(parent, path.basename(normalizedOutput));
  const relative = path.relative(receipt.source, dir);
  if (!relative || (!path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep))) {
    throw new Error('Output must be outside the source artifact directory.');
  }

  // Reserve a fresh output namespace before copying anything. Only the staging
  // name is visible until the complete, checked bundle is renamed into place.
  fs.mkdirSync(dir, { mode: 0o700 });
  const staging = fs.mkdtempSync(path.join(dir, '.katala-gpui-stage-'));
  const stagedApp = path.join(staging, TITLE + '.app');
  const contents = path.join(stagedApp, 'Contents');
  const binaries = path.join(contents, 'MacOS');
  const resources = path.join(contents, 'Resources');
  fs.mkdirSync(binaries, { recursive: true });
  fs.mkdirSync(resources);
  for (const { file } of receipt.files) {
    fs.copyFileSync(path.join(receipt.source, file), path.join(binaries, file), fs.constants.COPYFILE_EXCL);
  }
  const stagedManifest = path.join(binaries, 'manifest.json');
  fs.copyFileSync(path.join(receipt.source, 'manifest.json'), stagedManifest, fs.constants.COPYFILE_EXCL);
  const staged = inspectArtifact({ ...options, source: binaries });
  if (staged.manifestSha256 !== manifestSha256) throw new Error('Staged manifest SHA-256 pin mismatch.');
  // The original manifest describes unsigned inputs. Keep it as provenance
  // alongside the signed files without implying their hashes are unchanged.
  fs.renameSync(stagedManifest, path.join(resources, 'source-manifest.json'));
  fs.copyFileSync(ICON, path.join(resources, 'icon.icns'), fs.constants.COPYFILE_EXCL);
  fs.writeFileSync(path.join(contents, 'Info.plist'), appPlist(staged.manifest), { flag: 'wx' });
  for (const { file } of staged.files) {
    const binary = path.join(binaries, file);
    checkMachO(binary);
    fs.chmodSync(binary, 0o755);
    codesign(['--force', '--sign', '-', '--timestamp=none', binary]);
  }
  codesign(['--force', '--sign', '-', '--timestamp=none', stagedApp]);
  codesign(['--verify', '--deep', '--strict', stagedApp]);
  const files = staged.files.map(({ file, role }) => {
    const binary = path.join(binaries, file);
    codesign(['--verify', '--strict', binary]);
    return { file, role, ...signedFile(binary) };
  });
  const bundle = path.join(dir, path.basename(stagedApp));
  fs.renameSync(stagedApp, bundle);
  fs.rmdirSync(staging); // This empty directory was reserved by this invocation.
  return { bundle, manifestSha256, revision: staged.manifest.revision, signing: 'ad-hoc', files };
}

if (require.main === module) {
  try {
    if (process.platform !== 'darwin' || process.arch !== 'arm64' || Number(process.versions.node.split('.')[0]) !== 24) {
      throw new Error('Packaging requires arm64 Node 24 on macOS.');
    }
    const { values } = parseArgs({ options: {
      source: { type: 'string', multiple: true },
      'out-dir': { type: 'string', multiple: true },
      'manifest-sha256': { type: 'string', multiple: true },
    } });
    if (Object.keys(values).length !== 3 || Object.values(values).some(value => value.length !== 1)) {
      throw new Error('Specify all three options exactly once.');
    }
    console.log(JSON.stringify(packageArtifact({
      source: values.source[0],
      outDir: values['out-dir'][0],
      manifestSha256: values['manifest-sha256'][0],
    })));
  } catch (error) {
    console.error(`GPUI macOS packaging failed: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { packageArtifact };
