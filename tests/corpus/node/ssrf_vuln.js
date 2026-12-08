// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

async function relayCallback(req) {
  return fetch(req.query.callbackUrl);
}

module.exports = { relayCallback };
