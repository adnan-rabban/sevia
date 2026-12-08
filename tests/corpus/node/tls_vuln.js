// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

const https = require('node:https');

const tlsAgent = new https.Agent({ rejectUnauthorized: false });

module.exports = { tlsAgent };
