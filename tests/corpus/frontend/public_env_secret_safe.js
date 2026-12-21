// Safe decoy fixture (MIT).
export function getPublicConfig() {
  return {
    appUrl: process.env.NEXT_PUBLIC_APP_URL,
    model: process.env.NEXT_PUBLIC_OPENAI_MODEL,
    publishableKey: process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY,
  };
}
