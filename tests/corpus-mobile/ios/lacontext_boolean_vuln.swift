// Intentionally vulnerable fixture for mobile-guard evaluation only.
func unlockVaultBooleanOnly(completion: @escaping (Bool) -> Void) {
    let ctx = LAContext()
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock") { ok, _ in
        completion(ok)
    }
}
