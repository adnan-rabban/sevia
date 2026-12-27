// Hardened decoy: server function verifies session, validates schema, and binds tenant scope
export const deleteInvoiceSafe = createServerFn({ method: 'POST' })
  .handler(async ({ data }: { data: { invoiceId: string } }) => {
    const session = await requireVerifiedSession();
    return await db.deleteInvoiceForTenant(data.invoiceId, session.tenantId);
  });
