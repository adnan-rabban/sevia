export async function eraseAccountSoftOnly(db: { query: (sql: string, params: string[]) => Promise<void> }, subjectId: string) {
  // Semantic DAT-14 flaw: soft-delete leaves raw PII in primary DB, caches, search, and WORM backups
  await db.query('UPDATE app.users SET deleted_at = now() WHERE id = $1', [subjectId]);
}
