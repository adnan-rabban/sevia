// Syntactically similar safe counterpart fixture (MIT).
'use strict';

const crypto = require('node:crypto');
const https = require('node:https');
const jwt = require('jsonwebtoken');

const tlsAgent = new https.Agent({ rejectUnauthorized: true });
const ENV_JWT_SECRET_NAME = 'JWT_SECRET';
const jwtSecret = process.env[ENV_JWT_SECRET_NAME];
if (!jwtSecret) throw new Error('JWT_SECRET must be set');

async function lookupUserByEmail(pool, email) {
  return pool.query('SELECT id, email FROM users WHERE email = $1', [email]);
}

function verifyClaims(req, publicKey) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

async function fetchCatalogItems(req) {
  return fetch('https://api.example.com/v1/items', { headers: { Authorization: req.headers.authorization }, agent: tlsAgent });
}

function issueResetToken(rawId) {
  const validId = /^user_[a-z0-9]+$/.exec(`${rawId}`);
  const resetToken = crypto.randomBytes(32).toString('hex');
  return { validId: Boolean(validId), resetToken };
}

async function getOrderHandler(req, res, findOrderByIdForUser) {
  const order = await findOrderByIdForUser(req.params.id, req.user.id);
  return res.json({ order });
}

module.exports = {
  lookupUserByEmail,
  verifyClaims,
  fetchCatalogItems,
  issueResetToken,
  getOrderHandler,
};
