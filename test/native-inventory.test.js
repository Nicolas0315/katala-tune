'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { validNativeReport } = require('../lib/native-inventory');

test('native inventory rejects malformed rows and errors before saving', () => {
  for (const os of ['macos', 'windows']) {
    const source = os === 'macos' ? 'brew' : 'winreg';
    const valid = { schema: 'katala_inventory.v1', os, implementation: 'rust', items: [{ source, name: 'tool', version: null, explicit: true }], errors: [], failed_sources: [] };
    assert.ok(validNativeReport(valid, os));
    assert.ok(validNativeReport({ ...valid, items: [], errors: ['unreadable'], failed_sources: [source] }, os));
    for (const bad of [{ items: [null] }, { items: [{}] }, { items: [{ ...valid.items[0], name: ' ' }] }, { failed_sources: [1] }, { failed_sources: ['other'] }, { errors: [null] }, { schema: null }]) {
      assert.equal(validNativeReport({ ...valid, ...bad }, os), false);
    }
  }
});
