// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

const jwtSecret = process.env.JWT_SECRET || 'demo-insecure-jwt-secret-not-a-real-key';

module.exports = { jwtSecret };
