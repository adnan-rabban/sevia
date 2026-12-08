// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

const jwt = require('jsonwebtoken');

function readClaimsUnverified(req) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  return jwt.decode(token);
}

module.exports = { readClaimsUnverified };
