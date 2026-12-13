// Intentionally vulnerable fixture for mobile-guard evaluation only.
export function buildHeaders() {
  const secret = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;
  return { Authorization: `Bearer ${secret}` };
}
