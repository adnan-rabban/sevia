// Intentionally vulnerable fixture for mobile-guard evaluation only.
fun unlockVaultBooleanOnly(activity: FragmentActivity, onSuccess: () -> Unit) {
    val info = BiometricPrompt.PromptInfo.Builder().setTitle("Unlock").setNegativeButtonText("Cancel").build()
    val callback = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = onSuccess()
    }
    BiometricPrompt(activity, executor, callback).authenticate(info)
}
