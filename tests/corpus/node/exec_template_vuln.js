// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';
const { exec } = require('node:child_process');

function pingHost(req, cb) {
  exec(`ping ${req.query.h}`, cb);
}
module.exports = { pingHost };
