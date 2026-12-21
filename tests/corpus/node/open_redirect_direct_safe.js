// Safe decoy fixture (MIT).
'use strict';

const ALLOWED_DESTS = new Map([['home', '/dashboard'], ['billing', '/settings/billing']]);
export function handleReturn(req, res) {
  const dest = ALLOWED_DESTS.get(String(req.query.target || 'home')) || '/dashboard';
  return res.redirect(dest);
}
