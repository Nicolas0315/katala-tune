#!/usr/bin/env node
'use strict';

// Compile a local Preview installer from an explicitly pinned CI artifact.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { inspectArtifact } = require('./inspect-gpui-artifact');

const installer = 'katala-tune-gpui-preview-x64-setup.exe';
const script = 'gpui-preview.nsi';
const shaPattern = /^[a-f0-9]{64}$/;

function check(options) {
  if (!options || !['source', 'outDir', 'makensis'].every(key => (
    typeof options[key] === 'string' && path.isAbsolute(options[key]) && !options[key].includes('\0')
  )) || typeof options.manifestSha256 !== 'string' || !shaPattern.test(options.manifestSha256)) {
    throw new Error('Pass absolute --source, --out-dir and --makensis paths and a lower-case --manifest-sha256.');
  }
}

function inspect(source, expected) {
  const receipt = inspectArtifact({ source, platform: 'win32', architecture: 'x64' });
  if (receipt.manifestSha256 !== expected) throw new Error('GPUI artifact manifest SHA-256 differs from the supplied pin.');
  return receipt;
}

async function packageInstaller(options, compile = execFileSync) {
  check(options);
  const receipt = inspect(options.source, options.manifestSha256);
  const outDir = fs.realpathSync(options.outDir);
  const output = path.join(outDir, installer);
  if (fs.existsSync(output)) throw new Error('The installer already exists in the output directory.');
  const staging = fs.mkdtempSync(path.join(outDir, '.katala-gpui-nsis-'));
  try {
    // Recheck the actual staged bytes before NSIS embeds any binary.
    for (const name of ['manifest.json', ...receipt.files.map(entry => entry.file)]) {
      fs.copyFileSync(path.join(receipt.source, name), path.join(staging, name), fs.constants.COPYFILE_EXCL);
    }
    inspect(staging, options.manifestSha256);
    for (const name of [script, 'launch-gpui-preview.cmd']) {
      fs.copyFileSync(path.join(__dirname, '..', 'packaging', name), path.join(staging, name), fs.constants.COPYFILE_EXCL);
    }
    fs.writeFileSync(path.join(staging, 'pin.nsh'), `!define GPUI_PACKAGE_PIN "${receipt.manifestSha256}"\n`, { flag: 'wx' });
    compile(options.makensis, [script], { cwd: staging, stdio: ['ignore', 2, 'inherit'], windowsHide: true });
    const built = path.join(staging, installer);
    const stat = fs.lstatSync(built);
    if (!stat.isFile() || stat.size < 1) throw new Error('NSIS did not produce an installer file.');
    const hash = createHash('sha256');
    for await (const bytes of fs.createReadStream(built)) hash.update(bytes);
    fs.copyFileSync(built, output, fs.constants.COPYFILE_EXCL);
    return { installer: output, sha256: hash.digest('hex'), manifestSha256: receipt.manifestSha256, revision: receipt.manifest.revision };
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function argumentsFor(argv) {
  const keys = { '--source': 'source', '--out-dir': 'outDir', '--makensis': 'makensis', '--manifest-sha256': 'manifestSha256' };
  const options = {};
  for (let i = 0; i < argv.length; i += 2) {
    const key = Object.hasOwn(keys, argv[i]) && keys[argv[i]];
    if (!key || Object.hasOwn(options, key) || argv[i + 1] === undefined) throw new Error('Unknown, duplicate, or missing packaging argument.');
    options[key] = argv[i + 1];
  }
  return options;
}

if (require.main === module) {
  Promise.resolve().then(() => packageInstaller(argumentsFor(process.argv.slice(2)))).then(receipt => console.log(JSON.stringify(receipt)), err => {
    console.error(err.message);
    process.exitCode = 1;
  });
}

module.exports = { packageInstaller };
