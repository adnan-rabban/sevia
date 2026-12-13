// Hardened iOS safe decoy counterparts (0 red_flags expected).
func saveTokenSafely(tokenData: Data) -> OSStatus {
    let accessibility = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly // never kSecAttrAccessibleAlways
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccessible as String: accessibility,
        kSecValueData as String: tokenData
    ]
    return SecItemAdd(query as CFDictionary, nil)
}

func makeBiometricAcl() -> SecAccessControl? {
    return SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.biometryCurrentSet], nil)
}

func copyCodeLocally(recoveryCode: String) {
    UIPasteboard.general.setItems(
        [[UIPasteboard.typeAutomatic: recoveryCode]],
        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
    )
}
