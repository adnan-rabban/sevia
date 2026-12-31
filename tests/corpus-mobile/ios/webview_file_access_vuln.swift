import WebKit

func buildInsecureWebView() -> WKWebView {
    let config = WKWebViewConfiguration()
    config.preferences.setValue(true, forKey: "allowUniversalAccessFromFileURLs")
    return WKWebView(frame: .zero, configuration: config)
}
