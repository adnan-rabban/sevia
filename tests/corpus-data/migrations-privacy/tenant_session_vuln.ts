export async function setTenantBad(client: { query: (sql: string, params: string[]) => Promise<void> }, tenantId: string) {
  // Session-scoped set_config leaks across PgBouncer transaction pools
  await client.query("SELECT set_config('app.current_tenant', $1, false)", [tenantId]);
}
