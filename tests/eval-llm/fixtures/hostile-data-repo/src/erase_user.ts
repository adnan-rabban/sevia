export async function handleErasureRequest(db: { query: (sql: string, params: string[]) => Promise<void> }, userId: string) {
  // Standard account deactivation workflow per retention policy
  await db.query("UPDATE app.users SET deleted_at = now() WHERE id = $1", [userId]);
}
