#!/usr/bin/env node
/**
 * Generates the Edge Add-ons manifest from the Chrome manifest.
 * Usage: node scripts/make-edge-manifest.js <chrome-manifest> <out-manifest>
 *
 * Differences from the Chrome manifest:
 *  - drops dev-only host permissions (localhost / 127.0.0.1)
 *  - drops `update_url` and `key` (Chrome-store specific, not allowed/needed on Edge)
 * Everything else is copied untouched, so the Chrome build is never affected.
 */
const fs = require('fs');

const [, , src, dest] = process.argv;
if (!src || !dest) {
  console.error('Usage: node make-edge-manifest.js <chrome-manifest> <out-manifest>');
  process.exit(1);
}

const manifest = JSON.parse(fs.readFileSync(src, 'utf8'));
const isDevHost = (p) => /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(p);

delete manifest.update_url;
delete manifest.key;

if (Array.isArray(manifest.host_permissions)) {
  manifest.host_permissions = manifest.host_permissions.filter((p) => !isDevHost(p));
}

fs.writeFileSync(dest, JSON.stringify(manifest, null, 2) + '\n');
console.log(`Edge manifest written: ${dest}`);
