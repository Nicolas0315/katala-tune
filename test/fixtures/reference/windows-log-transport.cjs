// Windows log transport only. Keep controller/probe runner contracts separate.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const MAX_SCRIPT = 1024 * 1024;
const INVALID = 'Invalid Windows log transport request';

function windowsScriptTransport(script, kind, cursors) {
  const body = script.subarray(script.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])) ? 3 : 0);
  const normalized = Buffer.from(body.toString('latin1').replace(/\r\n/g, '\n'), 'latin1');
  if (!normalized.length || normalized.length > MAX_SCRIPT) throw Error(INVALID);
  if (!['events', 'logons'].includes(kind) || cursors.length !== 3) throw Error(INVALID);
  for (const cursor of cursors) {
    if (!/^(0|-?[1-9][0-9]{0,18})$/.test(cursor)) throw Error(INVALID);
    const value = BigInt(cursor);
    if (kind === 'events' ? value < -9007199254740991n || value > 9007199254740991n : value < 0n || value > 9223372036854775807n) throw Error(INVALID);
  }
  if (kind === 'logons' && cursors[2] !== '0') throw Error(INVALID);
  const bootstrap = fs.readFileSync(path.join(__dirname, 'win_logs_bootstrap.ps1'), 'utf8').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').trim();
  const command = `powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(bootstrap, 'utf16le').toString('base64')}`;
  if (Buffer.byteLength(command) >= 8191) throw Error('Windows log bootstrap exceeds 8191 bytes');
  const input = ['KTLOG1', kind, ...cursors, String(normalized.length), crypto.createHash('sha256').update(normalized).digest('hex'), normalized.toString('base64'), ''].join('\n');
  return { command, bootstrap, input };
}

function cursorArg(value) {
  const parsed = Number.parseInt(value ?? '0', 10);
  return Number.isSafeInteger(parsed) ? String(parsed) : '0';
}

function securityCursorArgs(value) {
  const m = /^(\d+)(?::(\d+))?$/.exec(String(value ?? '0').trim());
  if (!m) return ['0', '0'];
  try {
    const recordId = BigInt(m[1]);
    const at = BigInt(m[2] || 0);
    const max = 9223372036854775807n;
    return recordId <= max && at <= max ? [recordId.toString(), at.toString()] : ['0', '0'];
  } catch { return ['0', '0']; }
}

function windowsRemoteTransport(cursors, script) {
  const c = (source) => cursorArg(cursors[source]);
  return windowsScriptTransport(script, 'events', [c('win_system'), c('win_application'), c('neonmonitor')]);
}

// ログオンの記録は設定・権限・失敗を独立して扱うため別のスクリプトに保つ。
function windowsLogonsTransport(cursors, script) {
  const [recordId, at] = securityCursorArgs(cursors.win_security);
  return windowsScriptTransport(script, 'logons', [recordId, at, '0']);
}

module.exports = { windowsRemoteTransport, windowsLogonsTransport };
