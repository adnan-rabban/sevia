// Hardened Flutter safe decoy counterparts (0 red_flags expected).
HttpClient createPinnedClient(List<int> certPemBytes) {
  final ctx = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificatesBytes(certPemBytes);
  return HttpClient(context: ctx);
}

FlutterSecureStorage createModernStorage() {
  return const FlutterSecureStorage(aOptions: AndroidOptions());
}

Future<void> saveAccessTokenSafely(String token) async {
  await const FlutterSecureStorage().write(key: 'access_token', value: token);
}

Future<bool> hasServerVerifiedEntitlement(BillingApi backendApi, String purchaseToken) {
  return backendApi.verifyPurchaseReceipt(purchaseToken);
}
