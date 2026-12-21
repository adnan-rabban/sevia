export async function redeemPromoCode(store, userId, code, amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) {
    return { ok: false, error: "INVALID_AMOUNT" };
  }
  return store.atomicRedeemAndCredit(userId, code, amountCents);
}
