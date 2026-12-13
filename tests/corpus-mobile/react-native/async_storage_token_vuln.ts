// Intentionally vulnerable fixture for mobile-guard evaluation only.
export async function persistSession(refreshToken: string) {
  await AsyncStorage.setItem('refresh_token', refreshToken);
}
