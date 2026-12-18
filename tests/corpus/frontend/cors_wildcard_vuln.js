const cors = require("cors");

function attachCors(app) {
  app.use(cors({ origin: "*", credentials: true }));
}

module.exports = { attachCors };
