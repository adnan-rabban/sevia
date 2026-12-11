// Syntactically similar safe counterpart fixture (MIT).
import java.util.Map;

public class AppSafe {
    private static final Map<String, String> ALLOWED_SORTS = Map.of("created", "createdAt", "name", "displayName");

    public ProfileDto parseStrictProfile(String json) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        return mapper.readValue(json, ProfileDto.class);
    }

    public ObjectMapper strictJsonMapper() {
        return new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
    }

    public EvaluationContext readOnlySpelContext() {
        return SimpleEvaluationContext.forReadOnlyDataBinding().build();
    }

    public Sort buildAllowlistedSort(String sortParam) {
        return Sort.by(Sort.Direction.ASC, ALLOWED_SORTS.getOrDefault(sortParam, "createdAt"));
    }

    public Process inspectDocumentSafe(String safeFilename) throws Exception {
        return new ProcessBuilder("/usr/bin/pdfinfo", "--", safeFilename).start();
    }

    public InvoiceDto loadScopedInvoice(InvoiceRepository repo, String invoiceId, String tenantId) {
        return repo.findByIdAndTenantId(invoiceId, tenantId);
    }
}
