'use strict';
const { spawnSync } = require('node:child_process');

// Command Line Tools include the macOS SDK but can omit the offline Metal tools.
function gpuiBuildFeatures(platform = process.platform, run = spawnSync) {
  if (platform !== 'darwin') return [];
  const found = tool => run('xcrun', ['--sdk', 'macosx', '--find', tool], { stdio: 'ignore' }).status === 0;
  return ['metal', 'metallib'].every(found) ? [] : ['--features', 'gpui/runtime_shaders'];
}
if (require.main === module) {
  const [command, ...args] = process.argv.slice(2);
  const result = spawnSync('cargo', [command, ...gpuiBuildFeatures(), ...args], { stdio: 'inherit' });
  if (result.error) console.error(result.error.message);
  process.exitCode = result.status ?? 1;
}
module.exports = { gpuiBuildFeatures };
