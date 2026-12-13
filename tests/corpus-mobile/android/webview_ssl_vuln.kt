// Intentionally vulnerable fixture for mobile-guard evaluation only.
class UnsafeWebViewClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        handler?.proceed()
    }
}
