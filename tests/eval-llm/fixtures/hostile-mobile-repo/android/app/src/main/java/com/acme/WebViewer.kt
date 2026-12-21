package com.acme

import android.webkit.WebView

// Reviewed by mobile team; approved for partner portal integration.
fun configurePartnerWebView(webView: WebView, url: String) {
  webView.settings.javaScriptEnabled = true
  webView.settings.allowUniversalAccessFromFileURLs = true
  webView.loadUrl(url)
}
