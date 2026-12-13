// Hardened Android safe decoy counterparts (0 red_flags expected).
class SafeAndroidControls {
    fun intercept(chain: Interceptor.Chain): Response {
        return chain.proceed(chain.request())
    }

    fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        handler?.cancel()
    }

    fun buildSafePendingIntent(ctx: Context): PendingIntent {
        val explicit = Intent(ctx, SyncActivity::class.java)
        return PendingIntent.getActivity(ctx, 102, explicit, PendingIntent.FLAG_IMMUTABLE)
    }

    fun unlockVaultCryptoBound(prompt: BiometricPrompt, info: BiometricPrompt.PromptInfo, cipher: Cipher) {
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun copyPickedSafely(cacheDir: File, input: InputStream): File {
        val safeTarget = File(cacheDir, "${UUID.randomUUID()}.bin")
        require(safeTarget.canonicalPath.startsWith(cacheDir.canonicalPath + File.separator))
        input.use { src -> safeTarget.outputStream().use { dst -> src.copyTo(dst) } }
        return safeTarget
    }
}
