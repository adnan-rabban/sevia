// Intentionally vulnerable fixture: public TanStack Start server function without session check
export const deleteInvoice = createServerFn({ method: 'POST' })
  .handler(async ({ data }: { data: { invoiceId: string } }) => {
    return await db.deleteInvoiceById(data.invoiceId);
  });
