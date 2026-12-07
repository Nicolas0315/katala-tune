'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { gpuiBuildFeatures } = require('../scripts/gpui-cargo');

test('non-macOS uses the default features without probing', () => {
  assert.deepEqual(gpuiBuildFeatures('win32', () => assert.fail('unexpected probe')), []);
});
for (const [metal, metallib] of [[0, 0], [1, 0], [0, 1], [null, 0], [0, null]]) {
  test(`Metal tool status ${metal}/${metallib} selects the supported shader path`, () => {
    const found = (cmd, args) => {
      assert.equal(cmd, 'xcrun');
      assert.deepEqual(args.slice(0, 3), ['--sdk', 'macosx', '--find']);
      assert.ok(['metal', 'metallib'].includes(args[3]));
      return { status: args[3] === 'metal' ? metal : metallib };
    };
    assert.deepEqual(gpuiBuildFeatures('darwin', found), metal === 0 && metallib === 0 ? [] : ['--features', 'gpui/runtime_shaders']);
  });
}
