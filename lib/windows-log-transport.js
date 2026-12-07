// Windows log transport only. Keep controller/probe runner contracts separate.
'use strict';
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const MAX_STDOUT = 4 * 1024 * 1024;
const MAX_STDERR = 64 * 1024;
const FAILURE = 'Windows log transport failed';
// Only complete successful exchanges may supply parser input. No partial output
// escapes on timeout, pipe failure, nonzero exit, or missing EOF after root exit.
function runWindowsLogs(cmd, args, { input, timeoutMs = 90000 } = {}, spawnChild = spawn) {
  return new Promise((resolve) => {
    const deadline = performance.now() + timeoutMs;
    let child;
    try { child = spawnChild(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true }); }
    catch { resolve({ code: null, out: '', err: FAILURE }); return; }
    let done = false, written = false, stdoutEof = false, stderrEof = false;
    const out = [], err = [];
    let outBytes = 0, errBytes = 0;
    const finish = (success) => {
      if (done) return;
      success &&= performance.now() <= deadline;
      done = true;
      clearTimeout(timer);
      if (!success) child.kill('SIGKILL');
      child.stdin.destroy(); child.stdout.destroy(); child.stderr.destroy();
      try {
        const decode = new TextDecoder('utf-8', { fatal: true });
        resolve(success ? { code: 0, out: decode.decode(Buffer.concat(out)), err: decode.decode(Buffer.concat(err)) } : { code: null, out: '', err: FAILURE });
      } catch { resolve({ code: null, out: '', err: FAILURE }); }
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    const fail = () => finish(false);
    child.on('error', fail);
    child.stdin.on('error', fail);
    child.stdout.on('error', fail); child.stderr.on('error', fail);
    child.stdout.on('data', b => { outBytes += b.length; if (outBytes > MAX_STDOUT) fail(); else out.push(b); });
    child.stderr.on('data', b => { errBytes += b.length; if (errBytes > MAX_STDERR) fail(); else err.push(b); });
    child.stdout.on('end', () => { stdoutEof = true; });
    child.stderr.on('end', () => { stderrEof = true; });
    child.on('close', code => finish(code === 0 && written && stdoutEof && stderrEof));
    child.stdin.end(input, error => { if (error) fail(); else written = true; });
  });
}
module.exports = { runWindowsLogs, FAILURE };
