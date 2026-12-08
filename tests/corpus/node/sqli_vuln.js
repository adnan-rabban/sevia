// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

async function lookupUserByEmail(pool, email) {
  return pool.query(`SELECT id, email FROM users WHERE email = '${email}'`);
}

module.exports = { lookupUserByEmail };
