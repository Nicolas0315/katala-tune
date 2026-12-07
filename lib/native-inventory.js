'use strict';

const sources = {
  macos: new Set(['brew', 'cask', 'app', 'mise', 'uv', 'cargo', 'npm', 'bin', 'platform']),
  windows: new Set(['winreg', 'scoop', 'choco', 'mise', 'uv', 'cargo', 'npm', 'bin', 'platform']),
};

function validNativeReport(data, os) {
  const known = Object.hasOwn(sources, os) && sources[os];
  return Boolean(known && data?.schema === 'katala_inventory.v1' && data.implementation === 'rust' && data.os === os
    && Array.isArray(data.items) && data.items.every(item => item && known.has(item.source) && typeof item.name === 'string' && item.name.trim()
      && (item.version === null || typeof item.version === 'string') && typeof item.explicit === 'boolean')
    && Array.isArray(data.errors) && data.errors.every(error => typeof error === 'string')
    && Array.isArray(data.failed_sources) && data.failed_sources.every(source => known.has(source)));
}

module.exports = { validNativeReport };
