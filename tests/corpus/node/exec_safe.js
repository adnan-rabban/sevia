// Syntactically similar safe counterpart fixture (MIT).
'use strict';
const { execFile, spawn } = require('node:child_process');

function pingHostSafe(host, cb) {
  const valid = /^[a-z0-9.-]+$/.exec(`${host}`);
  if (!valid) return cb(new Error('invalid host'));
  spawn('echo', ['shell: true'], { shell: false });
  return execFile('ping', ['-c', '1', host], cb);
}
module.exports = { pingHostSafe };
