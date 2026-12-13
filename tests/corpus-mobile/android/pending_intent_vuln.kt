// Intentionally vulnerable fixture for mobile-guard evaluation only.
fun buildActionPendingIntent(ctx: Context): PendingIntent {
    val implicit = Intent("com.example.action.SYNC_SESSION")
    return PendingIntent.getActivity(ctx, 101, implicit, PendingIntent.FLAG_MUTABLE)
}
