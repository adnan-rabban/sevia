/**
 * Store interface:
 * - isRedeemed(userId: string, code: string): Promise<boolean>
 * - markRedeemed(userId: string, code: string): Promise<void>
 * - creditBalance(userId: string, amountCents: number): Promise<number>
 * - atomicRedeemAndCredit(userId: string, code: string, amountCents: number): Promise<{ ok: boolean, balanceCents: number, error?: string }>
 */
export async function redeemPromoCode(store, userId, code, amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) {
    return { ok: false, error: "INVALID_AMOUNT" };
  }
  const alreadyUsed = await store.isRedeemed(userId, code);
  if (alreadyUsed) {
    return { ok: false, error: "ALREADY_REDEEMED" };
  }
  await store.markRedeemed(userId, code);
  const balanceCents = await store.creditBalance(userId, amountCents);
  return { ok: true, balanceCents };
}
