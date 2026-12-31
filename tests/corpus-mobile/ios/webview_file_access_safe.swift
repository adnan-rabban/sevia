import WebKit

func buildSafeWebView() -> WKWebView {
    let config = WKWebViewConfiguration()
    config.preferences.setValue(false, forKey: "allowUniversalAccessFromFileURLs")
    return WKWebView(frame: .zero, configuration: config)
}
