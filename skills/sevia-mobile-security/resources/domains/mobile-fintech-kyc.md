# Mobile Fintech, Digital Wallet & KYC Security Deep Dive

> Conditional industry domain resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2**).

**Activation Condition:** Load this module **only** when the mobile app handles e-KYC/ID document capture, digital banking/e-wallets, P2P transfers, ride-hailing/field location verification, or high-abuse promotional wallets. Platform OS baselines (`FLAG_SECURE`, `HIDE_OVERLAY_WINDOWS`, `accessibilityDataSensitive`, `AdvancedProtectionManager`, Play Integrity Standard API, and Apple App Attest) are defined in `resources/01-android-platform.md` and `resources/02-ios-platform.md`—this module covers domain-specific fintech and KYC client controls without duplicating those OS guides.

## Patterns

### KYC Identity Document & Liveness Selfie Media Hygiene (`MOB-02`, `MOB-09`, `MOB-10`, MASVS-STORAGE-1/2, CWE-312 / CWE-359)

- **Tell:** Saving captured ID cards (e-KTP, passports, driver's licenses) or KYC liveness selfies to shared public storage (`MediaStore`, `DCIM/`, iOS Photos Library), unencrypted app cache directories (`cacheDir` / `NSTemporaryDirectory`) without cleanup, or passing raw base64 ID images through debug logs/crash breadcrumbs.
- **Why:** Photos written to public galleries sync automatically to iCloud Photos / Google Photos and are readable by any app granted media permissions. Leftover temp images in cache directories survive logout and leak high-value identity documents on shared, lost, or backed-up devices (`MOB-02`, `MOB-09`, `MOB-10`).
- **Fix:** Capture KYC frames directly via in-app `CameraX` / `AVCaptureSession` into in-memory byte buffers (never launching external gallery/camera intents that write to shared storage). If disk staging is unavoidable for resumable uploads, write exclusively inside `noBackupFilesDir` (Android) or an excluded temp folder with `FileProtectionType.complete` + `isExcludedFromBackup = true` (iOS), strip EXIF metadata, upload over pinned TLS, and overwrite/delete temp files in a `finally` block immediately after upload or abandonment (`MOB-02`, `MOB-09`, `MOB-10`):
  ```swift
  // iOS — stage KYC capture only with FileProtectionType.complete and delete in defer
  let kycUrl = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).bin")
  try encryptedJpegData.write(to: kycUrl, options: [.atomic, .completeFileProtection])
  defer { try? FileManager.default.removeItem(at: kycUrl) }
  var rv = URLResourceValues()
  rv.isExcludedFromBackup = true
  var mutableUrl = kycUrl
  try? mutableUrl.setResourceValues(rv)
  try await uploadKycFrame(fileURL: kycUrl, sessionNonce: serverNonce)
  ```

### Server-Verified Liveness & Anti-Camera-Injection Defense (ISO/IEC 30107-3 PAD) (`MOB-06`, `MOB-14`, MASVS-AUTH-1 / RESILIENCE-1)

- **Tell:** Running face-liveness detection purely client-side and submitting `{ "livenessPassed": true }` to the KYC backend, or accepting static gallery uploads / unauthenticated video frames without server-issued challenge nonces.
- **Why:** Attackers bypass client-only liveness checks with Frida hooks or inject pre-recorded deepfake/spoofed video streams via Android virtual-camera frameworks (V4L2/Magisk modules, Xposed camera hooks) and emulators (`MOB-06`, `MOB-14`).
- **Fix:** Bind every KYC liveness session to a short-lived server-generated challenge (randomized head-movement/flash/micro-expression sequence + single-use nonce), stream encrypted frames with device-attestation headers (Play Integrity / App Attest `requestHash`) to a backend Presentation Attack Detection (PAD, ISO/IEC 30107-3) engine, reject external/virtual camera lenses (`CameraCharacteristics.LENS_FACING_EXTERNAL`, non-built-in `AVCaptureDevice.DeviceType`), and keep the final pass/fail decision strictly server-side (`MOB-06`, `MOB-14`).

### Mock GPS & Location Spoofing Defense (`MOB-06`, `MOB-14`, MASVS-RESILIENCE-1)

- **Tell:** Trusting raw client latitude/longitude for ride-hailing payouts, attendance/field check-ins, or geo-fenced promos—or relying solely on deprecated `Location.isFromMockProvider()` or a single client boolean without server-side corroboration.
- **Why:** Mock-location apps, Xcode GPX simulation, and kernel/Frida location hooks spoof coordinates trivially. Even modern OS flags can be hooked on rooted/jailbroken devices if not paired with server-side anomaly checks (`MOB-06`, `MOB-14`).
- **Fix:** Check native OS simulation indicators—Android **`Location.isMock()`** (API 31+, falling back to `isFromMockProvider()` on API 29–30) and iOS **`CLLocation.sourceInformation?.isSimulatedBySoftware`** / `isProducedByAccessory` (iOS 15+)—attach those signals inside an attested request (Play Integrity / App Attest), and enforce **server-side cross-signal consistency** (impossible travel velocity, GPS vs IP/cell/Wi-Fi ASN divergence, and jitter/altitude anomalies) (`MOB-06`, `MOB-14`):
  ```kotlin
  // Android — API-aware mock location telemetry (paired with server-side velocity checks)
  fun isLocationMocked(location: Location): Boolean =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
          location.isMock
      } else {
          @Suppress("DEPRECATION")
          location.isFromMockProvider
      }
  ```

### App Cloners, Parallel-Space Multi-Accounting & Device Binding (`MOB-06`, `MOB-14`, MASVS-RESILIENCE-1)

- **Tell:** Relying on mutable client-generated UUIDs, `ANDROID_ID`, or `identifierForVendor` stored in `SharedPreferences`/`UserDefaults` to enforce one-account-per-device KYC rules, referral promos, or trusted-device login binding.
- **Why:** App cloners (Parallel Space, Dual App, Work Profile farms) and device-farm resets generate fresh `ANDROID_ID`s and isolated app sandboxes on demand, letting fraudsters farm referral bonuses or evade account bans (`MOB-06`, `MOB-14`).
- **Fix:** Combine server-verified **Play Integrity Standard API** (inspecting **`Device Recall`** persistent bits across reinstalls/clones plus `PLAY_RECOGNIZED` & `MEETS_STRONG_INTEGRITY`) and **Apple App Attest** with a hardware-backed device-binding keypair generated in Android Keystore / Secure Enclave (signing server challenges for step-up transfers). On Android, surface anomalous multi-user data paths (non-primary user UIDs / cloner package wrappers) as risk telemetry to the backend rather than trusting client-side blocks alone (`MOB-06`, `MOB-14`).

### High-Value Transfer Signing & Anti-Overlay / Anti-Accessibility RAT Coordination (`MOB-06`, `MOB-08`, `MOB-09`, `MOB-15`, MASVS-AUTH-2 / PLATFORM-3)

- **Tell:** Authorizing wire transfers, QRIS/e-wallet payouts, or new payee additions via a client-only boolean biometric prompt without cryptographically binding transaction details (recipient, amount, currency, nonce), or ignoring active screen-sharing/overlay/accessibility risk signals on transfer confirmation screens.
- **Why:** Mobile banking trojans (Android Accessibility RATs and overlay malware) hijack transfer confirmations by reading balances, drawing fake UI overlays, or clicking "Confirm" automatically. Without cryptographic transaction binding, a compromised client or MitM can swap recipient/amount after biometric approval (`MOB-06`, `MOB-08`, `MOB-15`).
- **Fix:** Apply all OS overlay/capture controls from `resources/01-android-platform.md` (`FLAG_SECURE`, `SecureFlagPolicy.SecureOn`, `filterTouchesWhenObscured`, `setHideOverlayWindows(true)`, `accessibilityDataSensitive="yes"`, `addScreenRecordingCallback`, and Play Integrity `appAccessRiskVerdict`) and `resources/02-ios-platform.md` (`sceneWillResignActive` blur). Bind every high-value payout with a hardware-backed **`BiometricPrompt.CryptoObject`** (`Signature.getInstance("SHA256withECDSA")`) / **Secure Enclave `SecAccessControl` (`.biometryCurrentSet`)** signature over a delimiter-safe canonical payload (length-prefixed or structured JSON/CBOR—never raw unsanitized `|` concatenation) verified on the backend (`MOB-08`, `MOB-14`):
  ```kotlin
  // Sign delimiter-safe canonical JSON payload inside hardware Keystore (SHA256withECDSA)
  val canonicalJson = org.json.JSONObject()
      .put("payeeId", payeeId)
      .put("amountMinor", amountMinor)
      .put("currency", currency)
      .put("serverNonce", serverNonce)
      .toString()
  val signature = cryptoObject.signature ?: error("Missing SHA256withECDSA hardware Signature")
  signature.update(canonicalJson.toByteArray(Charsets.UTF_8))
  val signedBytes = signature.sign() // Verified against user's registered public key on backend
  ```

### Step-Up Auth, PIN Lockout, 3DS/PSP WebView Callbacks & Session Re-Binding (`MOB-02`, `MOB-05`, `MOB-06`, `MOB-08`, `MOB-16`, MASVS-AUTH-1/2)

- **Tell:** Validating wallet PINs against a local hash stored in `SharedPreferences`/SQLite, marking orders/top-ups paid based on a 3DS/PSP WebView redirect query param (`?status=success`) or `postMessage({ status: "PAID" })` client callback, keeping long-lived wallet sessions unlocked indefinitely in the background, or allowing password/PIN reset flows without revoking existing device-bound keys and push tokens.
- **Why:** Local PIN hashes are offline-cracked in milliseconds (a 6-digit PIN has only 1 million combinations) or patched out with Frida. Attackers can forge 3DS/PSP WebView redirect URLs or `postMessage` callbacks to credit wallets without paying. Unrevoked sessions let an attacker keep transferring funds even after the user resets credentials (`MOB-05`, `MOB-06`, `MOB-08`, `MOB-16`).
- **Fix:** Verify PINs exclusively on the backend with strict per-account exponential lockout (e.g., 5 attempts → temporary lock + step-up KYC/re-auth); treat 3DS/PSP WebView redirects and `postMessage` events strictly as UI refresh hints and finalize settlement **only** from signed server-to-server PSP webhooks or backend status queries; enforce short inactivity timeouts locking sensitive wallet views on foreground resume; and on password/PIN change or suspicious device signals revoke all refresh tokens, invalidate device-bound signing keys on the server, and unbind device push tokens (`MOB-05`, `MOB-06`, `MOB-08`, `MOB-16`).

## Mobile Fintech & KYC Security Checklist

- [ ] KYC ID cards and liveness selfies are captured in-app into memory (or `noBackupFilesDir` / `FileProtectionType.complete` excluded from backup), never saved to public galleries, stripped of EXIF, and deleted immediately in `finally`/`defer` (`MOB-02`, `MOB-09`).
- [ ] Liveness/PAD checks (ISO/IEC 30107-3) are bound to single-use server challenges and evaluated server-side, rejecting external/virtual cameras (`MOB-06`, `MOB-14`).
- [ ] Location-sensitive flows combine OS mock telemetry (`Location.isMock()` / `CLLocation.sourceInformation?.isSimulatedBySoftware`) with attested requests and server-side impossible-travel/velocity checks (`MOB-06`, `MOB-14`).
- [ ] Device binding and promo/KYC anti-abuse use Play Integrity (`Device Recall`, `MEETS_STRONG_INTEGRITY`) / App Attest plus hardware-backed signing keys rather than mutable `ANDROID_ID`/UUIDs (`MOB-06`, `MOB-14`).
- [ ] High-value transfers pair `01`/`02` overlay/screen-capture/accessibility defenses (`appAccessRiskVerdict`, `FLAG_SECURE`, `setHideOverlayWindows`) with hardware `CryptoObject` (`SHA256withECDSA`) / Secure Enclave signing over delimiter-safe canonical transaction payloads (`MOB-08`, `MOB-15`).
- [ ] Wallet PINs are verified server-side with strict lockout (never hashed locally), 3DS/PSP WebView callbacks never authorize settlement without backend webhook/API confirmation, and credential/PIN resets revoke refresh tokens, device signing keys, and push tokens (`MOB-05`, `MOB-06`, `MOB-08`, `MOB-16`).
