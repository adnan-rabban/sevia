// Hardened React Native / Expo safe decoy counterparts (0 red_flags expected).
export const PUBLIC_FIREBASE_KEY = process.env.EXPO_PUBLIC_FIREBASE_API_KEY;

export function SafePortalView() {
  return (
    <WebView
      originWhitelist={['https://app.example.com']}
      allowFileAccess={false} // never allowFileAccess={true}
      allowFileAccessFromFileURLs={false}
      allowUniversalAccessFromFileURLs={false}
    />
  );
}

export async function persistSessionSafely(token: string) {
  await SecureStore.setItemAsync('refresh_token', token, {
    keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
  });
}

export function isAllowedOrigin(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && u.origin === 'https://app.example.com';
  } catch {
    return false;
  }
}
