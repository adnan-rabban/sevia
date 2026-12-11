// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
public class BolaInvoiceVuln {
    public InvoiceDto loadInvoice(InvoiceRepository repo, String invoiceId) {
        // Missing tenant or owner scoping check (BOLA).
        return repo.findByPrimaryKey(invoiceId);
    }
}
