// Syntactically similar safe counterpart fixture (MIT).
'use strict';

const stripeKey = process.env.STRIPE_SECRET_KEY || process.env.STRIPE_SECONDARY_KEY;
const firebasePublicKey = process.env.FIREBASE_API_KEY || 'public-demo-project';
module.exports = { stripeKey, firebasePublicKey };
