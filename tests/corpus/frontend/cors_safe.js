const cors = require("cors");

function attachCorsSafe(app) {
  app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
}

module.exports = { attachCorsSafe };
