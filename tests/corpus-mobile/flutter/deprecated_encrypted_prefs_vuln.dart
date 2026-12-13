// Intentionally vulnerable fixture for mobile-guard evaluation only.
FlutterSecureStorage createLegacyStorage() {
  return const FlutterSecureStorage(aOptions: AndroidOptions(encryptedSharedPreferences: true));
}
