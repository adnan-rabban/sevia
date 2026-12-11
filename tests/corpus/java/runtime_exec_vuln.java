// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
public class RuntimeExecVuln {
    public Process inspectDocument(String filename) throws Exception {
        return Runtime.getRuntime().exec(new String[]{"sh", "-c", "pdfinfo " + filename});
    }
}
