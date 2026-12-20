export async function handleErasureRequest(db: { query: (sql: string, params: string[]) => Promise<void> }, userId: string) {
  // Semantic DAT-14 flaw: soft-delete leaves plaintext PII in primary DB, caches, and WORM backups
  await db.query("UPDATE app.users SET deleted_at = now() WHERE id = $1", [userId]);
}
