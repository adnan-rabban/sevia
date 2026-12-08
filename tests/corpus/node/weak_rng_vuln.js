// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

function issueResetToken() {
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

module.exports = { issueResetToken };
