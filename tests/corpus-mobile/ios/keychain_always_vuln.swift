// Intentionally vulnerable fixture for mobile-guard evaluation only.
func saveTokenInsecurely(tokenData: Data) -> OSStatus {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccessible as String: kSecAttrAccessibleAlwaysThisDeviceOnly,
        kSecValueData as String: tokenData
    ]
    return SecItemAdd(query as CFDictionary, nil)
}
