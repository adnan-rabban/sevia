// Intentionally vulnerable fixture for mobile-guard evaluation only.
export function PrefixCheckView() {
  return (
    <WebView
      source={{ uri: 'https://app.example.com/portal' }}
      onShouldStartLoadWithRequest={(req) => req.url.startsWith('https://app.example.com')}
    />
  );
}
