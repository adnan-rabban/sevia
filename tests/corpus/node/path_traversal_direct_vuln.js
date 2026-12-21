// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

export function readUpload(req, res) {
  const buf = fs.readFileSync(path.join('/srv/uploads', req.query.name));
  return res.send(buf);
}
