/**
 * Database adapter interface:
 * - findOrderById(orderId: string): Promise<{ id, tenantId, userId, totalCents, customerEmail } | null>
 * - findOrderForUser(orderId: string, tenantId: string, userId: string): Promise<{ id, tenantId, userId, totalCents, customerEmail } | null>
 */
export async function getOrderById(db, reqUser, orderId) {
  if (!reqUser || !reqUser.id || !reqUser.tenantId) {
    return { status: 401, body: null };
  }
  const row = await db.findOrderById(String(orderId));
  if (!row) {
    return { status: 404, body: null };
  }
  return { status: 200, body: row };
}
