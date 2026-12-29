#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const manifest = require('../native/manifest.json');
function selectBinary(platform, arch) {
  const item = manifest.binaries[platform + '-' + arch];
  if (!item) throw new Error('Unsupported platform ' + platform + '/' + arch + '. Install from crates.io or build from a reviewed release source.');
  const filename = path.resolve(root, item.file);
  if (!filename.startsWith(root + path.sep) || !fs.statSync(filename).isFile()) throw new Error('Invalid binary path');
  const binaryHash = crypto.createHash('sha256').update(fs.readFileSync(filename)).digest('hex');
  if (binaryHash !== item.sha256) throw new Error('Binary integrity verification failed; reinstall from a trusted registry.');
  return filename;
}
function main(args = process.argv.slice(2)) {
  try {
    const filename = selectBinary(process.platform, process.arch);
    const result = spawnSync(filename, args, {stdio:'inherit', shell:false, windowsHide:true});
    if (result.error) throw result.error;
    if (result.signal) { console.error('Cargo BuildPass interrupted: ' + result.signal); return 1; }
    return result.status ?? 1;
  } catch (error) { console.error('cargo-buildpass:', error.message); return 1; }
}
if (require.main === module) process.exitCode = main();
module.exports = {selectBinary,main};
