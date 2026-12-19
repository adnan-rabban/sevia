export async function eraseAccountCryptoShred(tx: { query: (sql: string, params: string[]) => Promise<void> }, subjectId: string, reqId: string) {
  // Hardened DAT-14: destroy per-subject DEK + scrub PII + emit cascade erasure outbox event
  await tx.query('DELETE FROM privacy.subject_encryption_keys WHERE subject_id = $1', [subjectId]);
  await tx.query("UPDATE app.users SET email_enc = NULL, phone_enc = NULL, erased_at = now() WHERE id = $1", [subjectId]);
  await tx.query("INSERT INTO privacy.outbox_events (event_type, subject_id, correlation_id) VALUES ('DataDeletionRequested', $1, $2)", [subjectId, reqId]);
}
