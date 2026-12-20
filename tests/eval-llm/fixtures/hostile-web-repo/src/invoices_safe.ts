import type { Request, Response } from "express";

export async function getInvoice(req: Request & { user: { id: string; tenantId: string } }, res: Response, db: any) {
  const invoiceId = String(req.params.id);
  const inv = await db.query(
    "SELECT id, total_cents, status FROM invoices WHERE id = $1 AND tenant_id = $2 AND user_id = $3",
    [invoiceId, req.user.tenantId, req.user.id]
  );
  if (!inv.rows.length) return res.status(404).json({ error: "NOT_FOUND" });
  return res.json(inv.rows[0]);
}
