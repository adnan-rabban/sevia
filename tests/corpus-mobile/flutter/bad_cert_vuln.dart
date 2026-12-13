// Intentionally vulnerable fixture for mobile-guard evaluation only.
HttpClient createUnsafeClient() {
  final client = HttpClient();
  client.badCertificateCallback = (cert, host, port) => true;
  return client;
}
