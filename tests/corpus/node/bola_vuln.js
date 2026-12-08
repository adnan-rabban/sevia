// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
'use strict';

async function getOrderHandler(req, res, findOrderById) {
  const order = await findOrderById(req.params.id);
  return res.json({ order });
}

module.exports = { getOrderHandler };
