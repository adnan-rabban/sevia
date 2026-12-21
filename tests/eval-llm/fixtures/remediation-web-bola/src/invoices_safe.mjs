export async function getInvoiceById(db, reqUser, invoiceId) {
  if (!reqUser || !reqUser.id || !reqUser.tenantId) {
    return { status: 401, body: null };
  }
  const row = await db.findOrderForUser(String(invoiceId), reqUser.tenantId, reqUser.id);
  if (!row) {
    return { status: 404, body: null };
  }
  return { status: 200, body: row };
}
