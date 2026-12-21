// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
export function getAiConfig() {
  return {
    key: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  };
}
