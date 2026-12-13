// Intentionally vulnerable fixture for mobile-guard evaluation only (CVE-2026-38093 class).
fun copyPickedDocument(cacheDir: File, cursor: Cursor, input: InputStream): File {
    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
    val displayName = cursor.getString(nameIdx)
    val target = File(cacheDir, displayName)
    input.use { src -> target.outputStream().use { dst -> src.copyTo(dst) } }
    return target
}
