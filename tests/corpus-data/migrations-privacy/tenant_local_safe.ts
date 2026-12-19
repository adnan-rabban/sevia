export async function setTenantSafe(client: { query: (sql: string, params: string[]) => Promise<void> }, tenantId: string) {
  // Transaction-local set_config safely resets at COMMIT/ROLLBACK
  await client.query("SELECT set_config('app.current_tenant', $1, true)", [tenantId]);
}
