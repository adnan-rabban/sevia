// Intentionally vulnerable fixture for mobile-guard evaluation only.
export function PortalView() {
  return <WebView source={{ uri: 'https://app.example.com' }} allowFileAccess />;
}
