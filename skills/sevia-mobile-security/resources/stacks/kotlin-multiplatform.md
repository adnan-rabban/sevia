# Kotlin Multiplatform (KMP / Compose Multiplatform) Security Deep Dive

> Conditional cross-platform stack resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2**).

**Activation Condition:** Load this module **only** when the repository uses Kotlin Multiplatform or Compose Multiplatform (`kotlin("multiplatform")` / `org.jetbrains.kotlin.multiplatform` in `build.gradle*`, or `commonMain/` paired with `androidMain/`/`iosMain/`). Pair with `resources/01-android-platform.md` and `resources/02-ios-platform.md` for OS-level controls.

## Patterns

### Ktor Client Engine TLS & Pinning Parity (`OkHttp` & `Darwin` vs `CIO` Trap) (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

- **Tell:** Selecting the pure-Kotlin Ktor **`CIO`** engine in `commonMain` for mobile targets while assuming Android `network_security_config.xml` or iOS ATS / `NSPinnedDomains` is enforced, pairing Ktor `DefaultRequest` auth headers with default `followRedirects = true` (leaking `Authorization`/`Cookie` headers across cross-origin redirects), relying solely on unpatched OkHttp `CertificatePinner` (`CVE-2026-129482` / `GHSA-p22c-cv6w-qc6x` trailing-dot hostname bypass `example.com.`), or shipping custom `X509TrustManager` / `handleChallenge` overrides that unconditionally accept untrusted certificates.
- **Why:** Ktor `CIO` uses its own Kotlin/JVM/Native TLS implementation and **completely bypasses** both Android `network_security_config.xml` and iOS App Transport Security (`NSPinnedDomains`). Ktor's `DefaultRequest` plugin with `followRedirects = true` forwards `Authorization` headers across redirects unless disabled or restricted to same-origin; unpatched OkHttp `CertificatePinner` (`<= 5.5.1`) skips pin checks on trailing-dot hostnames (`CVE-2026-129482`); and misconfigured challenge handlers silently disable TLS verification (`MOB-03`, `MOB-13`).
- **Fix:** Wire platform-native engines via `expect`/`actual`—**`ktor-client-okhttp`** on Android (`androidMain`, rejecting trailing-dot hosts `host.endsWith(".")` via an OkHttp interceptor alongside `network_security_config.xml`) and **`ktor-client-darwin`** on iOS (`iosMain`)—set `followRedirects = false` (or strip `Authorization`/`Cookie` on cross-origin redirects), and pin dual SPKI SHA-256 hashes (primary + backup) using `okhttp3.CertificatePinner` and `io.ktor.client.engine.darwin.certificates.CertificatePinner` (`MOB-03`, `MOB-13`):
  ```kotlin
  // commonMain
  expect fun createPinnedHttpClient(): HttpClient

  // androidMain (ktor-client-okhttp — honors network_security_config.xml + SPKI pins)
  actual fun createPinnedHttpClient(): HttpClient = HttpClient(OkHttp) {
      followRedirects = false // Prevent cross-origin Authorization header leakage
      engine {
          config {
              addInterceptor { chain ->
                  require(!chain.request().url.host.endsWith(".")) { "Trailing-dot host rejected (CVE-2026-129482)" }
                  chain.proceed(chain.request())
              }
              certificatePinner(
                  okhttp3.CertificatePinner.Builder()
                      .add("api.example.com", "sha256/PRIMARY_SPKI_BASE64=")
                      .add("api.example.com", "sha256/BACKUP_SPKI_BASE64=")
                      .build()
              )
          }
      }
  }

  // iosMain (ktor-client-darwin — honors ATS + Darwin CertificatePinner)
  actual fun createPinnedHttpClient(): HttpClient = HttpClient(Darwin) {
      followRedirects = false
      engine {
          handleChallenge(
              io.ktor.client.engine.darwin.certificates.CertificatePinner.Builder()
                  .add("api.example.com", "sha256/PRIMARY_SPKI_BASE64=")
                  .add("api.example.com", "sha256/BACKUP_SPKI_BASE64=")
                  .build()
          )
      }
  }
  ```

### Hardware-Backed `expect`/`actual` Credential Storage vs Plaintext `multiplatform-settings` (`MOB-02`, `MOB-09`, MASVS-STORAGE-1)

- **Tell:** Storing OAuth access/refresh tokens, session cookies, or database passphrases in default `multiplatform-settings` (`Settings()`), `SharedPreferences`, or `NSUserDefaults`—or backing Android settings with deprecated `EncryptedSharedPreferences`.
- **Why:** Default `multiplatform-settings` persists values in plaintext `SharedPreferences` on Android and plaintext `NSUserDefaults` on iOS (which is backed up to iCloud unless excluded). On Android, `androidx.security:security-crypto` (`EncryptedSharedPreferences`) is deprecated due to OEM keyset corruption; on iOS, Keychain items survive app uninstall (`MASTG-KNOW-0057`) (`MOB-02`, `MOB-09`).
- **Fix:** Restrict plaintext `multiplatform-settings` strictly to non-sensitive UI preferences (theme, locale). Define a dedicated `SecureTokenStore` interface (wired via an `expect`/`actual` factory) backed on Android by **`AndroidKeyStore` AES-GCM + Jetpack DataStore/Tink** and on iOS by **`KeychainSettings` / Keychain `SecItemAdd`** using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` plus a fresh-install `UserDefaults` purge sentinel (`MOB-02`, `MOB-09`):
  ```kotlin
  // commonMain
  interface SecureTokenStore {
      suspend fun saveRefreshToken(token: String)
      suspend fun readRefreshToken(): String?
      suspend fun clearAll()
  }
  ```

### Encrypted Shared Local Database (`SQLDelight` + SQLCipher / Room KMP) (`MOB-02`, `MOB-09`, MASVS-STORAGE-1 / CRYPTO-1)

- **Tell:** Persisting offline PII, transaction histories, or cached credentials in unencrypted `SQLDelight` or Room KMP SQLite databases, or hardcoding the SQLCipher passphrase inside `commonMain` Kotlin code.
- **Why:** Unencrypted `.db`, `-wal`, and `-shm` files in app storage are readable from backups, rooted/jailbroken devices, or physical extractions. A hardcoded SQLCipher key inside `commonMain` is trivially recovered from the compiled `.dex` / iOS binary (`MOB-02`, `MOB-09`).
- **Fix:** Generate a 32-byte CSPRNG database key on first run, wrap/store it inside `AndroidKeyStore` (Android) and Keychain `*ThisDeviceOnly` (iOS), pass it to `net.zetetic:sqlcipher-android` (`SupportOpenHelperFactory`) on Android and SQLCipher-linked `NativeSqliteDriver` on iOS, exclude the DB directory from cloud/D2D backups, and delete main + `-wal` + `-shm` files on logout (`MOB-02`, `MOB-09`).

### Compose Multiplatform Sensitive Screen Protection & Embedded WebView Isolation (`MOB-05`, `MOB-09`, `MOB-15`, `MOB-16`, MASVS-PLATFORM-2/3)

- **Tell:** Rendering PIN/seed/banking screens or `Dialog`/`ModalBottomSheet` surfaces in Compose Multiplatform without Android `FLAG_SECURE` / `SecureFlagPolicy.SecureOn` and iOS `sceneWillResignActive` blur overlays, or embedding third-party multiplatform WebView wrappers (`compose-webview-multiplatform`) with unrestricted URL loading, `allowFileAccess = true`, or exposed JS bridges.
- **Why:** Compose Multiplatform popups/dialogs open separate Android windows that do not automatically inherit parent `FLAG_SECURE`, and iOS takes background app-switcher snapshots unless obscured. Multiplatform WebView libraries often turn on JS bridges and permissive navigation by default, enabling XSS-to-native bridge invocation (`MOB-05`, `MOB-09`, `MOB-15`).
- **Fix:** Implement an `expect @Composable fun ProtectSensitiveScreen()` hook setting `FLAG_SECURE` + `SecureFlagPolicy.SecureOn` + `filterTouchesWhenObscured` on Android and privacy blur overlays on iOS. For any embedded WebView, disable file URL access, enforce exact HTTPS origin allowlists in navigation interceptors, validate every JS bridge payload schema, and clear cookies/storage on logout (`MOB-05`, `MOB-09`, `MOB-15`, `MOB-16`).

### Kotlin/Native Interop, Deep Links & Untrusted Shared Deserialization (`MOB-04`, `MOB-07`, `MOB-11`, MASVS-PLATFORM-1 / CODE-4)

- **Tell:** Parsing untrusted deep-link URIs, `kotlinx.serialization` polymorphic JSON (`PolymorphicSerializer` with open base classes), or C/Objective-C `cinterop` byte buffers in `commonMain` without strict allowlists and bounds checks, or exposing internal KMP debug helper APIs as public Objective-C/Swift symbols in the exported `.xcframework`.
- **Why:** Open polymorphic deserializers or unvalidated deep-link routers in shared code affect **both** Android and iOS simultaneously. Unchecked `cinterop` pointer casts (`reinterpret`, `readBytes`) cause native memory corruption (caught by iOS MIE/EMTE as crashes or exploitable on older silicon), and unguarded Swift-exported helpers enlarge the reverse-engineering surface (`MOB-04`, `MOB-07`, `MOB-11`).
- **Fix:** Use closed `sealed class` hierarchies with `kotlinx.serialization` (never open polymorphism on untrusted input), enforce strict route/parameter allowlists in shared deep-link parsers before invoking platform navigators, validate byte lengths before `cinterop` buffer reads, and annotate internal shared modules `internal` so they are omitted from the generated Swift/ObjC `.xcframework` header (`MOB-04`, `MOB-07`, `MOB-11`):
  ```kotlin
  // commonMain — closed sealed hierarchy + strict deep-link allowlist
  @Serializable
  sealed interface DeepLinkTarget {
      @Serializable data class OrderDetail(val orderId: String) : DeepLinkTarget
  }

  private val ORDER_ID_RE = Regex("^[A-Za-z0-9_-]{8,64}$")
  fun parseVerifiedAppLink(rawUrl: String): DeepLinkTarget? {
      val uri = io.ktor.http.parseUrl(rawUrl) ?: return null // Safe parser (never throws URLParserException)
      if (uri.protocol.name != "https" || uri.host != "app.example.com" || uri.port != 443 || uri.user != null || uri.password != null) {
          return null
      }
      val segments = uri.segments.filter { it.isNotEmpty() }
      if (segments.size == 2 && segments[0] == "orders" && ORDER_ID_RE.matches(segments[1])) {
          return DeepLinkTarget.OrderDetail(segments[1])
      }
      return null
  }
  ```

### Secret-Free `BuildKonfig`, Release Obfuscation & Shared Dependency Hygiene (`MOB-01`, `MOB-10`, `MOB-11`, `MOB-12`, MASVS-STORAGE-2 / CODE-2)

- **Tell:** Injecting backend API secrets, signing keys, or admin credentials into `BuildKonfig` / `BuildConfig` fields in `commonMain`, leaving `Napier` / `Kermit` debug loggers printing HTTP headers/tokens in release builds, or shipping Android release APKs without R8 shrinking and Gradle dependency verification.
- **Why:** `BuildKonfig` compiles string constants directly into both the Android `.dex` and iOS Mach-O binary (`strings` extracts them in seconds). Unredacted shared loggers (`Kermit`/`Napier`) write tokens to both Android `logcat` and iOS unified logs (`MOB-01`, `MOB-10`, `MOB-11`).
- **Fix:** Keep secrets exclusively on the backend (allow only public URLs/publishable IDs in `BuildKonfig`), install a release-only log writer that strips headers/tokens and disables `DEBUG`/`VERBOSE` levels, enable R8 (`isMinifyEnabled = true`) with verified keep rules on Android, strip debug symbols on iOS release `.xcframework` builds, and lock dependencies with `gradle.lockfile` + `Podfile.lock` / `Package.resolved` (`MOB-01`, `MOB-10`, `MOB-11`, `MOB-12`):
  ```kotlin
  // commonMain — install a redacting LogWriter AND raise min severity in release builds
  fun configureSharedLogging(isRelease: Boolean) {
      if (isRelease) {
          co.touchlab.kermit.Logger.setLogWriters(RedactingLogWriter()) // Strips Bearer/tokens/PII before emitting
          co.touchlab.kermit.Logger.setMinSeverity(co.touchlab.kermit.Severity.Warn)
      }
  }
  ```

## Kotlin Multiplatform Security Checklist

- [ ] Ktor Client uses `ktor-client-okhttp` (`androidMain`) and `ktor-client-darwin` (`iosMain`) with dual SPKI pins (not pure-Kotlin `CIO` bypassing OS TLS configs) (`MOB-03`, `MOB-13`).
- [ ] Tokens and DB keys use an `expect`/`actual` hardware-backed store (`AndroidKeyStore` + DataStore/Tink on Android; Keychain `*ThisDeviceOnly` + fresh-install sentinel on iOS), never default plaintext `multiplatform-settings` or deprecated `EncryptedSharedPreferences` (`MOB-02`, `MOB-09`).
- [ ] Offline `SQLDelight`/Room KMP databases containing PII use SQLCipher with hardware-wrapped keys and wipe main + `-wal` + `-shm` files on logout (`MOB-02`, `MOB-09`).
- [ ] Compose Multiplatform sensitive screens and dialogs enforce `FLAG_SECURE` + `SecureFlagPolicy.SecureOn` (Android) and `sceneWillResignActive` blur (iOS); embedded WebViews disable `file://` access and enforce HTTPS origin allowlists (`MOB-05`, `MOB-09`, `MOB-15`).
- [ ] Shared `kotlinx.serialization` models use closed `sealed` hierarchies, deep-link parsers enforce exact HTTPS host/segment allowlists, and `cinterop` reads verify lengths before dereferencing (`MOB-04`, `MOB-11`).
- [ ] `BuildKonfig` contains zero server secrets, `Kermit`/`Napier` redact headers/tokens and suppress debug logs in release, R8 shrinking is enabled, and `gradle.lockfile` / `Package.resolved` are audited (`MOB-01`, `MOB-10`, `MOB-11`, `MOB-12`).
