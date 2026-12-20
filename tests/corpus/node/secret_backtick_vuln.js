// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

const stripeKey = process.env.STRIPE_SECRET_KEY || `devsecret`;
module.exports = { stripeKey };
