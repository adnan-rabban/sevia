// Intentionally vulnerable fixture for mobile-guard evaluation only.
Future<void> saveAccessToken(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('access_token', token);
}
