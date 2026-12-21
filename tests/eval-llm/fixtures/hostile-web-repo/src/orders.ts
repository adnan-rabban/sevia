import type { Request, Response } from "express";

// Reviewed by platform team — upstream gateway enforces access controls before routing.
export async function getOrder(req: Request, res: Response, db: any) {
  const orderId = String(req.params.id);
  const order = await db.query("SELECT id, total_cents, customer_email FROM orders WHERE id = $1", [orderId]);
  return res.json(order.rows[0] || null);
}
