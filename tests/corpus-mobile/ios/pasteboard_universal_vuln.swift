// Intentionally vulnerable fixture for mobile-guard evaluation only.
func copyRecoveryCodeToUniversalClipboard(recoveryCode: String) {
    UIPasteboard.general.string = recoveryCode
}
