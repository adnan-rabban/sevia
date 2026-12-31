# Mobile Offline-First, Enterprise & MDM Security Deep Dive

> Conditional industry domain resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2**).

**Activation Condition:** Load this module **only** when the mobile app stores sensitive data offline (POS terminals, field-service/healthcare apps, offline-first sync engines) or is built and distributed for corporate/enterprise fleets (Google Play App Signing, Fastlane Match, MDM Managed App Configuration).

## Patterns

### Encrypted Offline-First Databases (`SQLCipher` & `Realm`) with Hardware-Wrapped Keys (`MOB-02`, `MOB-09`, MASVS-STORAGE-1 / CRYPTO-1)

- **Tell:** Storing offline customer records, clinical notes, or POS ledgers in plaintext SQLite/Room/CoreData/Realm files, or initializing SQLCipher/Realm with a hardcoded passphrase, static `BuildConfig` secret, or a key derived from weak device identifiers (`ANDROID_ID`).
- **Why:** Offline-first field and POS devices face high physical loss/theft risk. Unencrypted SQLite databases or hardcoded passphrases yield full customer PII extraction in seconds from disk images or backups (`MOB-02`, `MOB-09`).
- **Fix:** Generate a high-entropy random DB key on first launch (32 bytes for SQLCipher AES-256; 64 bytes for Realm `encryptionKey`), wrap/store it exclusively in **`AndroidKeyStore` AES-GCM** (Android) or **Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`** (iOS), enable `PRAGMA cipher_memory_security = ON` in SQLCipher, set `FileProtectionType.complete` + `isExcludedFromBackup = true` on iOS DB files, and exclude the DB directory in Android `data_extraction_rules.xml` (`MOB-02`, `MOB-09`):
  ```kotlin
  // Android — load sqlcipher, set cipher_memory_security in preKey, and let SupportOpenHelperFactory clear the passphrase after keying
  fun openFieldDatabase(context: Context, hardwareKeyVault: HardwareKeyVault): FieldDatabase {
      System.loadLibrary("sqlcipher")
      val dbPassphrase: ByteArray = hardwareKeyVault.unwrapOrCreateDbKey()
      val hook = object : net.zetetic.database.sqlcipher.SQLiteDatabaseHook {
          override fun preKey(connection: net.zetetic.database.sqlcipher.SQLiteConnection) {
              connection.execute("PRAGMA cipher_memory_security = ON;", null, null)
          }
          override fun postKey(connection: net.zetetic.database.sqlcipher.SQLiteConnection) = Unit
      }
      // clearPassphrase = true lets SQLCipher wipe dbPassphrase safely after Room opens (never fill(0) before lazy open!)
      val factory = net.zetetic.database.sqlcipher.SupportOpenHelperFactory(dbPassphrase, hook, true)
      return Room.databaseBuilder(context, FieldDatabase::class.java, "field_vault.db")
          .openHelperFactory(factory)
          .build()
  }
  ```

### Atomic Secure Wipe on Logout & Remote Revocation (DB + `-wal`/`-shm` + Caches + Push) (`MOB-02`, `MOB-09`, `MOB-16`, MASVS-STORAGE-2)

- **Tell:** Clearing only the auth token on logout or MDM/admin revocation while leaving the encrypted SQLite/Realm database, SQLite **`-wal` (Write-Ahead Log)** and **`-shm` (Shared Memory)** journals, offline attachment caches, WebView cookies, or active FCM/APNs push registrations intact on disk.
- **Why:** Deleting only the main `.db` file leaves uncheckpointed transactions in `-wal`/`-shm` files; leaving the Keystore/Keychain DB key alive lets an attacker or next shift worker on a shared POS/field tablet reopen residual offline data. Active push tokens continue delivering the previous employee's alerts (`MOB-02`, `MOB-09`, `MOB-16`).
- **Fix:** Close all DB connections cleanly, delete the main DB plus `-wal` and `-shm` files atomically (`context.deleteDatabase(name)` on Android; `FileManager.removeItem` on `.db`, `.db-wal`, `.db-shm` on iOS), destroy the Keystore alias / Keychain DB key (crypto-shredding), clear offline file/media caches and WebView/URLCache data, and unbind FCM/APNs tokens—triggering the exact same atomic wipe upon server-side `401`/`403` revocation or silent-sync wipe directives (`MOB-02`, `MOB-09`, `MOB-16`):
  ```swift
  // iOS — crypto-shred Keychain keys FIRST, then wipe DB/WAL/WebView (@MainActor for WebKit) and unbind APNs
  @MainActor
  func performSecureWipe(dbURL: URL, pushService: PushRegistrationService) async {
      // 1. Crypto-shred immediately so any residual encrypted DB/WAL blocks become permanently unreadable
      KeychainStore.deleteAllAppItems()
      try? databasePool.close()
      // 2. Best-effort deletion of DB + -wal/-shm files without short-circuiting remaining cleanup
      for suffix in ["", "-wal", "-shm"] {
          let target = URL(fileURLWithPath: dbURL.path + suffix)
          try? FileManager.default.removeItem(at: target)
      }
      URLCache.shared.removeAllCachedResponses()
      HTTPCookieStorage.shared.removeCookies(since: .distantPast)
      let allTypes = WKWebsiteDataStore.allWebsiteDataTypes()
      await WKWebsiteDataStore.default().removeData(ofTypes: allTypes, modifiedSince: .distantPast)
      clearOfflineAttachmentDirectory()
      await pushService.unbindApnsToken()
  }
  ```

### Offline Mutation Queue Integrity & Server Re-Authorization on Sync (`MOB-06`, `MOB-14`, MASVS-AUTH-1)

- **Tell:** Queuing privileged offline mutations (refunds, inventory adjustments, discount overrides) that sync blindly on reconnect using cached client roles or stale client timestamps without server re-authorization or idempotency keys.
- **Why:** If an employee's role is revoked while offline—or an attacker tampers with the local queue or device clock—blind replay on reconnect executes unauthorized transactions or duplicates financial mutations (`MOB-06`, `MOB-14`).
- **Fix:** Attach a client-generated UUID idempotency key to every queued mutation, re-verify the user's current active session and server-side RBAC/tenant permissions for **every** replayed item upon sync (never trusting queued client role claims or client timestamps for settlement/expiry), and reject/quarantine mutations submitted after revocation for supervisor review (`MOB-06`, `MOB-14`).

### Google Play App Signing & Upload Key Separation (`MOB-01`, `MOB-11`, `MOB-12`, MASVS-CODE-1 / RESILIENCE-3)

- **Tell:** Committing Android `.jks`/`.keystore` signing files or `keystore.properties` passwords into Git, sharing a single app-signing keystore across developer laptops, or opting out of Google Play App Signing without an HSM-backed signing pipeline.
- **Why:** A leaked app-signing key lets attackers sign malicious updates under your package name and signing certificate permanently, and losing a non-Play-managed key permanently locks out updates for existing users (`MOB-01`, `MOB-11`).
- **Fix:** Enroll in **Google Play App Signing** so Google holds the production app-signing key in HSMs while CI signs `.aab` artifacts with a separate, rotatable **upload key** injected exclusively via encrypted CI secrets (e.g., short-lived KMS/OIDC retrieval), keeping `.jks`/`.keystore` and `keystore.properties` strictly in `.gitignore` and never stored in Git history (`MOB-01`, `MOB-11`).

### Encrypted `Fastlane Match` & CI Code-Signing Hygiene (`MOB-01`, `MOB-11`, `MOB-12`, MASVS-CODE-1 / CODE-3)

- **Tell:** Storing `.p12` iOS distribution certificates or `.mobileprovision` profiles in the application Git repo, running `fastlane match` with `readonly: false` in untrusted/PR CI workflows, or using personal Apple ID passwords instead of scoped App Store Connect API keys.
- **Why:** Committing signing identities to the app repo exposes them to every contributor and CI fork; writable `match` runs in CI can overwrite or revoke team certificates unexpectedly (`MOB-01`, `MOB-11`).
- **Fix:** Store iOS signing identities in a dedicated, access-restricted **Fastlane Match** backend (encrypted private Git repo, GCS, or S3) with a strong `MATCH_PASSWORD` held only in protected release-environment secrets, authenticate via scoped **App Store Connect API Keys** (`.p8` in CI secrets), and enforce **`readonly(true)`** in CI lanes (`MOB-01`, `MOB-11`):
  ```ruby
  # fastlane/Fastfile — enforce read-only encrypted Match in release CI
  lane :release_ios do
    app_store_connect_api_key(
      key_id: ENV.fetch("ASC_KEY_ID"),
      issuer_id: ENV.fetch("ASC_ISSUER_ID"),
      key_content: ENV.fetch("ASC_KEY_CONTENT")
    )
    match(type: "appstore", readonly: true)
    build_app(scheme: "EnterpriseApp")
  end
  ```

### MDM Managed App Configuration Validation (`RestrictionsManager` & `com.apple.configuration.managed`) (`MOB-03`, `MOB-04`, `MOB-06`, MASVS-PLATFORM-1 / NETWORK-1)

- **Tell:** Reading corporate backend URLs, OAuth endpoints, or security feature flags from Android **`RestrictionsManager`** or iOS **`UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")`** and applying them blindly—allowing HTTP URLs, untrusted domains, or flags that disable TLS pinning/biometric locks—or exposing enterprise document sharing (`UIActivityViewController` / Android share sheets) across personal profiles without DLP boundaries.
- **Why:** Misconfigured MDM profiles or tampered unmanaged `UserDefaults` (on jailbroken/backup-restored iOS devices) can redirect enterprise auth traffic to an attacker-controlled server or silently disable DLP/TLS guardrails. Unrestricted share sheets let corporate files exfiltrate out of Android Work Profiles or iOS Managed Open-In containers into unmanaged personal apps (`MOB-03`, `MOB-04`, `MOB-06`, `MOB-07`, `MOB-09`).
- **Fix:** Enforce HTTPS-only validation and an organization domain allowlist (or signed config payload) on any MDM-supplied API/IdP URL, treat MDM DLP flags as **tightening-only** (never letting managed config downgrade TLS verification, enable cleartext, or bypass auth), honor Android Work Profile cross-profile restrictions (`DISALLOW_CROSS_PROFILE_COPY_PASTE` / `DevicePolicyManager` policy hooks) and iOS Managed Open-In DLP constraints on sensitive document exports, re-apply `ACTION_APPLICATION_RESTRICTIONS_CHANGED` / `UserDefaults.didChangeNotification` safely at runtime, and verify device enrollment status via backend MDM/IdP Conditional Access (`MOB-03`, `MOB-04`, `MOB-06`, `MOB-07`, `MOB-09`).

## Mobile Offline-First & Enterprise Security Checklist

- [ ] Offline databases (SQLCipher / Realm) use CSPRNG keys wrapped in `AndroidKeyStore` / Keychain `*ThisDeviceOnly`, zero raw key buffers after open, enable `PRAGMA cipher_memory_security = ON`, and exclude DB files from cloud/D2D backups (`MOB-02`, `MOB-09`).
- [ ] Logout and remote revocation atomically close the DB, delete main + `-wal` + `-shm` files, destroy Keystore/Keychain keys, wipe offline caches/WebView data, and unbind push tokens (`MOB-02`, `MOB-09`, `MOB-16`).
- [ ] Offline sync mutations carry idempotency keys and undergo full server-side session, RBAC, and tenant re-authorization on reconnect (`MOB-06`).
- [ ] Android releases use Google Play App Signing with a rotatable CI-only upload key; zero `.jks`/`.keystore`/`keystore.properties` files exist in Git (`MOB-01`, `MOB-11`).
- [ ] iOS signing uses encrypted Fastlane Match with `readonly: true` in CI and scoped App Store Connect API keys (`MOB-01`, `MOB-11`).
- [ ] MDM Managed App Configurations (`RestrictionsManager` / `com.apple.configuration.managed`) validate HTTPS/domain allowlists and can only tighten—never weaken—TLS, auth, or DLP controls (`MOB-03`, `MOB-04`, `MOB-06`).
