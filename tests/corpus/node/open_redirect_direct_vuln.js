// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

export function handleReturn(req, res) {
  return res.redirect(req.query.next);
}
